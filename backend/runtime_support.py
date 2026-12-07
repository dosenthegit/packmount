"""Bounded subprocesses, validation and portable backup encryption for PackMount."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BACKUP_LIMIT = 16 * 1024 * 1024
# Keep references to timed-out subprocesses (e.g. uninterruptible NFS I/O).
# Never start another probe for the same key until the previous process exits.
_PENDING = {}
_PENDING_LOCK = threading.Lock()


def bounded_run(args, timeout=10, *, key=None, input_text=None, check=True):
    """Avoid an unbounded wait after timeout, including on stuck kernel I/O."""
    key = key or ('cmd', secrets.token_hex(12))
    with _PENDING_LOCK:
        for k, p in list(_PENDING.items()):
            if p.poll() is not None:
                _PENDING.pop(k, None)
        if key in _PENDING:
            raise RuntimeError(f'Previous {args[0]} command is still running')
        if len(_PENDING) >= 32:
            raise RuntimeError('Too many outstanding filesystem commands')
        try:
            process = subprocess.Popen(args, text=True, encoding='utf-8', errors='replace',
                stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={**os.environ, 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}, start_new_session=True)
        except FileNotFoundError as exc:
            raise RuntimeError(f'Command not found: {args[0]}') from exc
        _PENDING[key] = process
    try:
        stdout, stderr = process.communicate(input=input_text, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        import signal
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # Do not call wait() or communicate() here: a process in D state can
        # survive SIGKILL until the kernel returns. Reap it on a later call.
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        raise RuntimeError(f'Command timed out after {timeout}s: {args[0]}') from exc
    finally:
        if process.poll() is not None:
            with _PENDING_LOCK:
                if _PENDING.get(key) is process:
                    _PENDING.pop(key, None)
    result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check and result.returncode:
        detail = (stderr or stdout or f'exit code {result.returncode}').strip()[:2000]
        raise RuntimeError(f'Command failed: {args[0]}: {detail}')
    return result


def mount_entries():
    """Read exact mountpoints without resolving/stat-ing an unavailable NAS."""
    def unescape(value):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), value)
    entries = {}
    with open('/proc/self/mountinfo', encoding='utf-8') as stream:
        for line in stream:
            left, right = line.rstrip('\n').split(' - ', 1)
            fields = left.split()
            fs = right.split()
            entries[unescape(fields[4])] = {'type': fs[0], 'source': unescape(fs[1]), 'optional': fields[6:], 'options': fields[5]}
    return entries


def mount_options(value, source_type, *, fuse=False):
    """Allow only explicit performance options; never arbitrary mount arguments."""
    if not value:
        return []
    rules = ({'attr_timeout': (0, 3600), 'entry_timeout': (0, 3600), 'negative_timeout': (0, 3600),
              'max_read': (4096, 16777216), 'kernel_cache': None, 'auto_cache': None, 'direct_io': None}
             if fuse else {'smb': {'rsize': (4096, 16777216), 'wsize': (4096, 16777216),
                                  'actimeo': (0, 3600), 'cache': {'none', 'strict', 'loose'}},
                           'nfs': {'rsize': (4096, 1048576), 'wsize': (4096, 1048576),
                                   'timeo': (1, 600), 'retrans': (1, 20), 'nconnect': (1, 16)},
                           'local': {}}[source_type])
    result = []
    used = set()
    for raw in value.split(','):
        option = raw.strip()
        name, sep, val = option.partition('=')
        if name not in rules or name in used:
            raise ValueError(f'Unsupported or duplicate mount option: {name}')
        rule = rules[name]
        if rule is None:
            valid = not sep
        elif isinstance(rule, set):
            valid = bool(sep) and val in rule
        else:
            valid = bool(sep) and bool(re.fullmatch(r'[0-9]+', val)) and rule[0] <= int(val) <= rule[1]
        if not valid:
            raise ValueError(f'Invalid mount option: {name}')
        result.append(option)
        used.add(name)
    return result


def password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 600000)
    return 'pbkdf2-sha256$600000$' + salt.hex() + '$' + digest.hex()


def valid_password_hash(value):
    return isinstance(value, str) and bool(re.fullmatch(r'pbkdf2-sha256\$600000\$[0-9a-f]{32}\$[0-9a-f]{64}', value))


def verify_password(password, encoded):
    if not valid_password_hash(encoded):
        return False
    _, rounds, salt, digest = encoded.split('$')
    actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), int(rounds))
    return hmac.compare_digest(actual, bytes.fromhex(digest))


def token_hash(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def backup_encode(payload, password=''):
    raw = json.dumps(payload, ensure_ascii=True, separators=(',', ':')).encode('utf-8')
    if len(raw) > BACKUP_LIMIT:
        raise ValueError('Backup is too large')
    if not password:
        return raw.decode('utf-8')
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))
    encrypted = AESGCM(key).encrypt(nonce, raw, b'PackMount-backup-v1')
    return json.dumps({'format': 'packmount-encrypted-v1', 'salt': salt.hex(), 'nonce': nonce.hex(),
                       'data': base64.b64encode(encrypted).decode('ascii')}, separators=(',', ':'))


def backup_decode(content, password=''):
    if len(content.encode('utf-8')) > BACKUP_LIMIT * 2:
        raise ValueError('Backup exceeds size limit')
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise ValueError('Invalid backup')
    if payload.get('format') == 'packmount-encrypted-v1':
        if not password:
            raise ValueError('Backup password is required')
        try:
            salt, nonce = bytes.fromhex(payload['salt']), bytes.fromhex(payload['nonce'])
            if len(salt) != 16 or len(nonce) != 12:
                raise ValueError('Invalid encryption parameters')
            key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))
            raw = AESGCM(key).decrypt(nonce, base64.b64decode(payload['data'], validate=True), b'PackMount-backup-v1')
            if len(raw) > BACKUP_LIMIT:
                raise ValueError('Backup exceeds size limit')
            payload = json.loads(raw)
        except Exception as exc:
            raise ValueError('Invalid backup or incorrect password') from exc
    if not isinstance(payload, dict) or payload.get('format') != 'packmount-config-v1':
        raise ValueError('Unsupported backup format')
    return payload


def csv_safe(value):
    text = '' if value is None else str(value)
    if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')):
        return "'" + text
    return text
