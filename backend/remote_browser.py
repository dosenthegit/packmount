"""Bounded, read-only remote source discovery; no persistent mounts or secrets."""
import json
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path

MAX_CANDIDATES = 100
BUDGET = 45
SLOTS = threading.BoundedSemaphore(2)


def parse_endpoint(source_type, value):
    value = value.strip()
    if source_type == 'smb':
        value = value.replace('\\', '/')
        if value.startswith('//'):
            value = value[2:]
        host, _, tail = value.partition('/')
        explicit = '//' + host + '/' + tail if tail.strip('/') else None
    else:
        host, sep, tail = value.partition(':/')
        explicit = host + ':/' + tail if sep else None
    # Do not let a host become a command-line option or contain a port/path.
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', host):
        raise ValueError('Enter a server hostname or IPv4 address (with an optional share/export path).')
    return host, explicit


def smb_names(output):
    return list(dict.fromkeys(line.split('|', 2)[1] for line in output.splitlines()
        if line.startswith('Disk|') and len(line.split('|', 2)) == 3 and line.split('|', 2)[1]))


def nfs_names(output):
    return list(dict.fromkeys(line.split()[0] for line in output.splitlines() if line.startswith('/') and line.split()))


# The child runs in a private mount namespace: even a timed-out kernel mount
# cannot propagate to the container/host mount table. No persistent mountpoint.
NFS_PROBE = r'''
import json, os, subprocess, sys
source, target, version, mode = sys.argv[1:]
opts = ['ro','nosuid','nodev','noexec','soft','timeo=20','retrans=1']
if version != 'auto': opts.append('vers='+version)
r = subprocess.run(['mount','-t','nfs',source,target,'-o',','.join(opts)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if r.returncode: sys.exit(1)
try:
    with os.scandir(target) as entries:
        if mode == 'list':
            import itertools
            names = [e.name for e in itertools.islice(entries, 1000) if e.is_dir(follow_symlinks=False)]
            print(json.dumps(names))
        else:
            next(entries,None)
            print('OK')
finally:
    subprocess.run(['umount',target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
'''


def discover(source_type, source_path, username, password, smb_version, nfs_version,
             run, validate, credential_root, remote_root):
    host, explicit = parse_endpoint(source_type, source_path)
    if not SLOTS.acquire(blocking=False):
        raise RuntimeError('Too many discovery requests; try again shortly.')
    deadline = time.monotonic() + BUDGET
    warnings = []
    entries = []
    checked = 0
    def cmd(args, seconds=8):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Discovery time limit reached')
        return run(args, timeout=min(seconds, remaining), check=False)
    def valid(path):
        try:
            validate(path)
            return True
        except Exception:
            return False
    try:
        if source_type == 'smb':
            credential_root.mkdir(parents=True, exist_ok=True)
            if any(c in username+password for c in '\r\n\x00'):
                raise ValueError('Invalid SMB credentials.')
            # Never include credentials in a command line or return tool output.
            with tempfile.TemporaryDirectory(prefix='browse-', dir=credential_root) as tmp:
                auth = Path(tmp)/'auth'
                fd = os.open(auth, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    f.write('username = '+(username or 'guest')+'\npassword = '+password+'\n')
                dialect = {'2.1':'SMB2_10','3.0':'SMB3_00','3.02':'SMB3_02','3.1.1':'SMB3_11'}[smb_version]
                base = ['smbclient','-A',str(auth),'--option=client min protocol='+dialect,'-m',dialect,'-t','5']
                try:
                    result = cmd(base+['-g','-L',host])
                    names = smb_names(result.stdout) if result.returncode == 0 else []
                    if result.returncode:
                        warnings.append('Server share enumeration failed. Verify the server and credentials; a known share can still be tested.')
                except (RuntimeError, TimeoutError):
                    names = []
                    warnings.append('SMB enumeration unavailable or timed out.')
                # Explicit nested source: check the disk share, never reinterpret a
                # subdirectory as a share. Manual path entry remains available.
                if explicit:
                    name = explicit[len('//'+host+'/'):].split('/')[0]
                    if name and name not in names:
                        names.insert(0,name)
                candidates = [('//'+host+'/'+name, name) for name in names if '/' not in name and '\\' not in name]
                def check(path):
                    result = cmd(base+[path,'-c','ls'])
                    return result.returncode == 0 and not re.search(r'NT_STATUS_(?!OK\b)[A-Z0-9_]+',result.stdout+'\n'+result.stderr)
                checked, incomplete = check_candidates(candidates, valid, check, entries, deadline)
        else:
            remote_root.mkdir(parents=True, exist_ok=True)
            # The directory exists in the original namespace but mounts only in
            # the child's private namespace. The outer bounded runner kills its
            # process group on timeout.
            with tempfile.TemporaryDirectory(prefix='browse-', dir=remote_root) as tmp:
                def nfs_probe(path, version, mode='check'):
                    return cmd(['unshare','--mount','--propagation','private',sys.executable,'-c',NFS_PROBE,path,tmp,version,mode], seconds=8)
                try:
                    result = cmd(['showmount','-e',host], seconds=5)
                    names = nfs_names(result.stdout) if result.returncode == 0 else []
                    if result.returncode:
                        warnings.append('Server did not advertise NFS exports via showmount.')
                except (RuntimeError, TimeoutError):
                    names = []
                    warnings.append('NFS export enumeration unavailable or timed out.')
                paths = [host+':'+name for name in names]
                if explicit and explicit not in paths:
                    paths.insert(0,explicit)
                # NFSv4-only servers can disable the MOUNT RPC service. Browse
                # the pseudo-root as a fallback; directories are not necessarily
                # distinct exports. Each candidate is separately mount-tested.
                if not names and nfs_version != '3':
                    try:
                        root = host+':/'
                        result = nfs_probe(root, '4' if nfs_version=='auto' else nfs_version, 'list')
                        if result.returncode == 0:
                            dirs = json.loads(result.stdout)
                            paths.extend([root]+[root+n for n in dirs if isinstance(n,str) and '/' not in n and n not in ('.','..')])
                            warnings.append('NFSv4 pseudo-root paths are shown when accessible; they may not be separate exports.')
                    except (RuntimeError, ValueError, TimeoutError):
                        warnings.append('NFSv4 pseudo-root discovery failed; enter a known export manually.')
                candidates = [(path,path.split(':/',1)[1] or '/') for path in dict.fromkeys(paths)]
                def check(path):
                    result = nfs_probe(path,nfs_version)
                    return result.returncode == 0 and result.stdout.strip() == 'OK'
                checked, incomplete = check_candidates(candidates, valid, check, entries, deadline)
        if incomplete:
            warnings.append('Discovery was limited by time, candidate count or unsupported paths; the list may be incomplete.')
        if not entries:
            warnings.append('No readable shares or paths were confirmed. Check access, protocol and network settings, or enter a known path manually.')
        return {'server':host,'entries':sorted(entries,key=lambda e:e['path'].casefold()),'checked':checked,'warnings':warnings}
    finally:
        SLOTS.release()


def check_candidates(candidates, valid, check, entries, deadline):
    checked = 0
    incomplete = len(candidates)>MAX_CANDIDATES
    for path, name in candidates[:MAX_CANDIDATES]:
        if time.monotonic() >= deadline:
            incomplete = True
            break
        if not valid(path):
            incomplete = True
            continue
        checked += 1
        try:
            if check(path):
                entries.append({'name':name,'path':path})
        except (RuntimeError, TimeoutError):
            incomplete = True
    return checked, incomplete
