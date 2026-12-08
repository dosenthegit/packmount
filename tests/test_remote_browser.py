import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from remote_browser import discover, parse_endpoint, smb_names, nfs_names


class RemoteBrowserTests(unittest.TestCase):
    def test_parse_host_and_known_path(self):
        self.assertEqual(parse_endpoint('smb',r'\\nas\Media Files'),('nas','//nas/Media Files'))
        self.assertEqual(parse_endpoint('nfs','nas:/exports/media'),('nas','nas:/exports/media'))
        self.assertEqual(parse_endpoint('smb','nas'),('nas',None))
        for host in ('-evil','nas:445','//nas;id','//nas\nfoo'):
            with self.assertRaises(ValueError): parse_endpoint('smb',host)

    def test_parsers(self):
        self.assertEqual(smb_names('Disk|Media Files|Test\nIPC|IPC$|IPC\nPrinter|p|x\nDisk|Media Files|Again'),['Media Files'])
        self.assertEqual(nfs_names('Export list for nas:\n/volume1/media 192.168.1.0/24\n/backup *\n'),['/volume1/media','/backup'])

    def test_smb_checks_access_and_removes_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); calls=[]; auth_files=[]
            def run(args,**kwargs):
                calls.append(args)
                self.assertNotIn('secret-password',' '.join(args))
                auth=Path(args[args.index('-A')+1]);auth_files.append(auth)
                self.assertEqual(auth.stat().st_mode & 0o777,0o600)
                self.assertIn('password = secret-password',auth.read_text())
                if '-L' in args: return CompletedProcess(args,0,'Disk|Media Files|x\nDisk|Denied|x\nIPC|IPC$|x','')
                return CompletedProcess(args,0,'NT_STATUS_ACCESS_DENIED' if '//nas/Denied' in args else 'file.txt','')
            result=discover('smb','//nas','reader','secret-password','3.0','auto',run,lambda p:p,root,root)
            self.assertEqual(result['entries'],[{'name':'Media Files','path':'//nas/Media Files'}])
            self.assertEqual(result['checked'],2)
            self.assertTrue(all(not p.exists() for p in auth_files))
            self.assertNotIn('secret-password',str(result))

    def test_nfs_mount_access_and_private_namespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);calls=[]
            def run(args,**kwargs):
                calls.append(args)
                if args[0]=='showmount':return CompletedProcess(args,0,'/media *\n/denied *','')
                self.assertEqual(args[:4],['unshare','--mount','--propagation','private'])
                self.assertIn('ro',args[6]); self.assertEqual(args[-2],'4.1')
                return CompletedProcess(args,0 if 'nas:/media' in args else 1,'OK' if 'nas:/media' in args else '','')
            result=discover('nfs','nas','','','3.0','4.1',run,lambda p:p,root,root)
            self.assertEqual([x['path'] for x in result['entries']],['nas:/media'])
            self.assertEqual(list(root.iterdir()),[])

    def test_nfs_v4_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def run(args,**kwargs):
                if args[0]=='showmount':return CompletedProcess(args,1,'','rpc error')
                if args[-1]=='list':return CompletedProcess(args,0,'["media","denied"]','')
                return CompletedProcess(args,1 if 'nas:/denied' in args else 0,'OK','')
            result=discover('nfs','nas','','','3.0','auto',run,lambda p:p,root,root)
            self.assertEqual([x['path'] for x in result['entries']],['nas:/','nas:/media'])
            self.assertTrue(any('pseudo-root' in w for w in result['warnings']))

    def test_known_smb_share_even_if_enumeration_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def run(args,**kwargs):
                return CompletedProcess(args,1 if '-L' in args else 0,'','')
            result=discover('smb','//nas/known','reader','secret','3.0','auto',run,lambda p:p,root,root)
            self.assertEqual(result['entries'][0]['path'],'//nas/known')
            self.assertTrue(result['warnings'])
