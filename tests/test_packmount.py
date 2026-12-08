import os, sys, tempfile, unittest, uuid, time
from subprocess import CompletedProcess
from pathlib import Path
from unittest.mock import patch
root = tempfile.TemporaryDirectory()
os.environ.update(PACKMOUNT_CONFIG_DIR=root.name+'/config', PACKMOUNT_MOUNT_ROOT=root.name+'/mounts', PACKMOUNT_REMOTE_ROOT=root.name+'/remote', PACKMOUNT_CREDENTIAL_ROOT=root.name+'/credentials', PACKMOUNT_ALLOWED_LOCAL_ROOTS=root.name+'/data', PACKMOUNT_ENABLE_SAMBA='false', PACKMOUNT_ENABLE_NFSD='false', PACKMOUNT_PASSWORD='test-password-not-default')
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'backend'))
import app
from fastapi import HTTPException
class PackMountTests(unittest.TestCase):
    def setUp(self):
        app.init_db()
        with app.db() as c:
            for table in ('shares','mounts','logs','settings'): c.execute('DELETE FROM '+table)
        app.load_settings()
        app.SERVICE_OBSERVATION.clear()
        app.OBSERVATION_TIME=0
        app.APPLIED_SHARES.clear()
        app.SHARE_APPLY_TIME.clear()
        app.FAILED_SHARE_APPLIES.clear()
    def test_api_auth_and_health(self):
        from fastapi.testclient import TestClient
        with TestClient(app.app) as client:
            self.assertEqual(client.get('/api/health').status_code,200)
            self.assertEqual(client.get('/api/monitoring').status_code,401)
            self.assertEqual(client.post('/api/login',json={'username':'admin','password':'test-password-not-default'}).status_code,200)
            self.assertEqual(client.get('/api/monitoring').status_code,200)
    def test_defaults(self):
        m=app.MountCreate(source_type='local', source_path='/data/a', mount_to='/mnt/packmount/a', mount_name='A')
        self.assertTrue(m.read_only)
        self.assertEqual(app.ShareCreate(share_type='smb',share_name='A',path='/mnt/packmount/a').permission,'ro')
    def test_path_escape(self):
        with self.assertRaises(HTTPException): app.assert_under_mount_root(app.MOUNT_ROOT/'../outside')
    def test_disabled_services(self):
        with patch.object(app,'run_cmd') as cmd:
            app.apply_all_shares()
            cmd.assert_not_called()
    def test_encryption(self):
        self.assertEqual(app.decrypt_secret(app.encrypt_secret('sample')), 'sample')
    def test_nfs_clients(self):
        self.assertEqual(app.nfs_client_specs({'allow_network':True,'allowed_clients':None}),['127.0.0.1'])
    def test_fsid_migration(self):
        with app.db() as c:
            for i in range(2):
                c.execute("INSERT INTO shares(id,share_type,share_name,path,created_at,updated_at) VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),'nfs',str(i),'/mnt/'+str(i),'x','x'))
        app.init_db()
        with app.db() as c:
            a=[r[0] for r in c.execute('SELECT fsid FROM shares ORDER BY share_name')]
            self.assertEqual(len(set(a)),2)
            c.execute('DELETE FROM shares WHERE share_name=?',('0',))
        app.init_db()
        with app.db() as c: self.assertEqual(c.execute('SELECT fsid FROM shares').fetchone()[0],a[1])
    def test_delete_failure_preserves_record(self):
        mid=str(uuid.uuid4())
        with app.db() as c:
            c.execute("INSERT INTO mounts(id,source_type,source_path,mount_to,mount_name,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",(mid,'local','/data/a',str(app.MOUNT_ROOT/'a'),'A','x','x'))
        with patch.object(app,'unmount_record',side_effect=RuntimeError('busy')):
            with self.assertRaises(HTTPException): app.delete_mount(mid,'admin')
        with app.db() as c: self.assertIsNotNone(c.execute('SELECT id FROM mounts WHERE id=?',(mid,)).fetchone())
    def test_settings_token_password_backup_and_logs(self):
        from fastapi.testclient import TestClient
        with TestClient(app.app) as client:
            self.assertEqual(client.post('/api/login',json={'username':'admin','password':'test-password-not-default'}).status_code,200)
            settings=client.get('/api/settings').json()
            settings['retry_seconds']=90
            self.assertEqual(client.put('/api/settings',json=settings).status_code,200)
            self.assertEqual(client.get('/api/settings').json()['retry_seconds'],90)
            self.assertNotIn('web_password_hash',client.get('/api/settings').json())
            token=client.post('/api/settings/monitoring-token').json()['token']
            with TestClient(app.app) as external:
                self.assertEqual(external.get('/api/monitoring',headers={'Authorization':'Bearer '+token}).status_code,200)
                self.assertEqual(external.get('/api/settings',headers={'Authorization':'Bearer '+token}).status_code,401)
            backup=client.post('/api/settings/backup',json={'password':'backup-password-test'})
            self.assertEqual(backup.status_code,200)
            self.assertEqual(client.post('/api/settings/restore',json={'content':backup.text,'password':'wrong','confirm':True}).status_code,400)
            app.add_log('ERROR','=2+2')
            self.assertIn("'=2+2",client.get('/api/logs/export?severity=ERROR').text)
            self.assertEqual(client.post('/api/logs/clear',json={'confirm':False}).status_code,400)
            self.assertEqual(client.post('/api/settings/password',json={'current_password':'test-password-not-default','new_password':'new-test-password'}).status_code,200)
            self.assertEqual(client.get('/api/settings').status_code,401)
            self.assertEqual(client.post('/api/login',json={'username':'admin','password':'new-test-password'}).status_code,200)
            self.assertEqual(client.post('/api/settings/restore',json={'content':backup.text,'password':'backup-password-test','confirm':True}).status_code,200)
            self.assertEqual(client.post('/api/login',json={'username':'admin','password':'test-password-not-default'}).status_code,200)
    def test_bounded_probe_and_options(self):
        from runtime_support import bounded_run,mount_options
        import time
        t=time.monotonic()
        with self.assertRaisesRegex(RuntimeError,'timed out'):
            bounded_run([sys.executable,'-c','import time; time.sleep(3)'],timeout=.1)
        self.assertLess(time.monotonic()-t,2)
        self.assertGreater(app.probe_path(root.name)['total_bytes'],0)
        self.assertEqual(mount_options('nconnect=4','nfs'),['nconnect=4'])
        with self.assertRaises(ValueError): mount_options('exec','nfs')
    def test_edit_clone_group_and_duplicate(self):
        from fastapi.testclient import TestClient
        data=Path(root.name)/'data';data.mkdir(exist_ok=True)
        mid=str(uuid.uuid4())
        payload=app.MountCreate(source_type='local',source_path=str(data/'a'),mount_to=str(app.MOUNT_ROOT/'a'),mount_name='A',mount_group='Media')
        record=app.build_mount_record(payload,mid);record.update(status='Stopped',desired_running=0)
        with app.db() as c: app.insert_record(c,'mounts',record)
        with TestClient(app.app) as client:
            client.post('/api/login',json={'username':'admin','password':'test-password-not-default'})
            changed=payload.model_dump();changed.update(source_path=str(data/'b'),mount_to=str(app.MOUNT_ROOT/'b'))
            response=client.put('/api/mounts/'+mid,json=changed)
            self.assertEqual(response.status_code,200,response.text)
            self.assertEqual(app.get_mount_record(mid)['source_path'],str(data/'b'))
            self.assertEqual(client.post('/api/mounts/'+mid+'/clone',json={'mount_name':'C','mount_to':str(app.MOUNT_ROOT/'c')}).status_code,200)
            self.assertGreaterEqual(client.post('/api/mounts/'+mid+'/clone',json={'mount_name':'Duplicate','mount_to':str(app.MOUNT_ROOT/'c')}).status_code,400)
            with patch.object(app,'start_record') as start:
                response=client.post('/api/mounts/bulk',json={'action':'start','group':'Media'})
                self.assertEqual(response.status_code,200,response.text)
                self.assertEqual(start.call_count,2)

    def test_frontend_status_and_logout_ui(self):
        html=(Path(__file__).resolve().parents[1]/'backend'/'static'/'index.html').read_text(encoding='utf-8')
        self.assertIn('System Status', html)
        self.assertIn('id="systemStatusBtn"', html)
        self.assertIn('id="logoutBtn"', html)
        self.assertNotIn('id="sideHealth"', html)
        self.assertNotIn('Docker: Active', html)

    def test_observed_mount_status(self):
        mid=str(uuid.uuid4())
        payload=app.MountCreate(source_type='smb',source_path='//nas/share',mount_to=str(app.MOUNT_ROOT/'a'),mount_name='A')
        record=app.build_mount_record(payload,mid);record.update(status='Mounted',health='OK',checked_at=app.now_iso(),desired_running=1)
        with app.db() as c: app.insert_record(c,'mounts',record)
        def status(dest,source):
            with patch.object(app,'mount_type',side_effect=lambda path:dest if str(path)==record['mount_to'] else source):
                return app.get_serialized_mount(mid)['status']
        self.assertEqual(status('fuse.rar2fs','cifs'),'Mounted')
        self.assertEqual(status('fuse.rar2fs',''),'Unreachable')
        self.assertEqual(status('','cifs'),'Unreachable')
        with app.db() as c: c.execute("UPDATE mounts SET checked_at='2000-01-01T00:00:00+00:00' WHERE id=?",(mid,))
        self.assertEqual(status('fuse.rar2fs','cifs'),'Checking')
        with app.db() as c: c.execute("UPDATE mounts SET status='Stopped',desired_running=0 WHERE id=?",(mid,))
        self.assertEqual(status('',''),'Stopped')
        self.assertEqual(status('fuse.rar2fs','cifs'),'Error')

    def test_remote_browse_requires_session_and_accepts_space(self):
        from fastapi.testclient import TestClient
        payload={'source_type':'smb','source_path':'//nas','username':'reader','password':'secret-value'}
        result={'entries':[{'name':'Media Files','path':'//nas/Media Files'}],'server':'nas','checked':1,'warnings':[]}
        with TestClient(app.app) as client:
            self.assertEqual(client.post('/api/remote-browse',json=payload).status_code,401)
            self.assertEqual(client.post('/api/login',json={'username':'admin','password':'test-password-not-default'}).status_code,200)
            with patch.object(app,'discover',return_value=result) as discover:
                self.assertEqual(client.post('/api/remote-browse',json=payload).json(),result)
                self.assertEqual(discover.call_args.args[3],'secret-value')
                self.assertNotIn('secret-value',str(client.post('/api/remote-browse',json={**payload,'source_type':'invalid'}).json()))
                self.assertEqual(discover.call_count,1)
            self.assertEqual(app.normalize_smb_path('//nas/Media Files'),'//nas/Media Files')

    def healthy_mount(self, kind='smb'):
        mid=str(uuid.uuid4())
        source={'smb':'//nas/media','nfs':'nas:/media','local':str(Path(root.name)/'data')}[kind]
        payload=app.MountCreate(source_type=kind, source_path=source, mount_to=str(app.MOUNT_ROOT/'audit'), mount_name='Audit')
        record=app.build_mount_record(payload,mid)
        record.update(status='Mounted',health='OK',checked_at=app.now_iso(),desired_running=1,total_bytes=100,free_bytes=50)
        with app.db() as c: app.insert_record(c,'mounts',record)
        return record

    def registered_share(self, record, kind='smb', clients=None):
        sid=str(uuid.uuid4())
        with app.db() as c:
            app.insert_record(c,'shares',dict(id=sid,share_type=kind,share_name='media',path=record['mount_to'],permission='ro',enabled=1,allow_guest=0,allow_network=1,allowed_clients=clients,created_at=app.now_iso(),updated_at=app.now_iso(),fsid=app.next_fsid(c)))
        return sid

    def test_shared_eligibility_and_monitoring(self):
        record=self.healthy_mount();sid=self.registered_share(record);remote=['cifs'];dest=['fuse.rar2fs']
        def fs(path): return dest[0] if str(path)==record['mount_to'] else remote[0]
        with patch.object(app,'mount_type',side_effect=fs),patch.object(app,'enabled',return_value=True),patch.object(app,'observe_exports'):
            app.SERVICE_OBSERVATION['smb']={'media'};app.OBSERVATION_TIME=time.monotonic()
            self.assertTrue(app.mount_available(record['mount_to']))
            self.assertEqual(app.get_serialized_mount(record['id'])['status'],'Mounted')
            self.assertEqual(app.get_serialized_share(sid)['status'],'Active')
            remote[0]=''
            self.assertFalse(app.mount_available(record['mount_to']))
            self.assertEqual(app.get_serialized_mount(record['id'])['status'],'Unreachable')
            self.assertEqual(app.monitoring('admin')['shares'][0]['status'],'Error')
            with patch.object(app,'run_cmd') as run:
                with self.assertRaises(HTTPException): app.preview_mount(record['id'],'admin')
                run.assert_not_called()
            remote[0]='cifs'
            with app.db() as c: c.execute("UPDATE mounts SET checked_at='2000-01-01T00:00:00+00:00'")
            self.assertFalse(app.mount_available(record['mount_to']))
            self.assertEqual(app.get_serialized_mount(record['id'])['status'],'Checking')
            self.assertIsNone(app.get_serialized_mount(record['id'])['free_bytes'])
            self.assertNotEqual(app.get_serialized_share(sid)['status'],'Active')
            dest[0]='ext4'
            self.assertEqual(app.get_serialized_mount(record['id'])['status'],'Error')

    def test_share_export_cache_expiration_and_acl(self):
        record=self.healthy_mount();sid=self.registered_share(record,clients='192.168.1.0/24')
        with patch.object(app,'mount_type',side_effect=lambda path:'fuse.rar2fs' if str(path)==record['mount_to'] else 'cifs'),patch.object(app,'enabled',return_value=True),patch.object(app,'observe_exports'):
            app.SERVICE_OBSERVATION['smb']={'media'};app.OBSERVATION_TIME=time.monotonic()-app.EXPORT_OBSERVATION_TTL-1
            self.assertEqual(app.get_serialized_share(sid)['status'],'Unknown')
            app.OBSERVATION_TIME=time.monotonic();app.SERVICE_OBSERVATION['smb']=set()
            self.assertEqual(app.get_serialized_share(sid)['status'],'Unknown')
            with app.db() as c: c.execute('UPDATE shares SET allowed_clients=NULL')
            self.assertEqual(app.get_serialized_share(sid)['status'],'Error')
            app.SERVICE_OBSERVATION['smb']={'media'}
            with app.db() as c: c.execute('UPDATE shares SET enabled=0')
            self.assertEqual(app.get_serialized_share(sid)['status'],'Error')

    def test_activation_logs_follow_observed_status(self):
        record=self.healthy_mount()
        payload=app.ShareCreate(share_type='smb',share_name='media',path=record['mount_to'])
        with patch.object(app,'mount_type',side_effect=lambda path:'fuse.rar2fs' if str(path)==record['mount_to'] else 'cifs'),patch.object(app,'enabled',return_value=True),patch.object(app,'apply_all_shares'),patch.object(app,'automatic_backup'),patch.object(app,'observe_exports'):
            app.SERVICE_OBSERVATION['smb']=set();app.OBSERVATION_TIME=time.monotonic()
            result=app.create_share(payload,'admin')['item']
            self.assertEqual(result['status'],'Error')
            with app.db() as c: event=c.execute('SELECT level,message FROM logs ORDER BY id DESC LIMIT 1').fetchone()
            self.assertEqual(event['level'],'ERROR');self.assertIn('not verified',event['message'])
            sid=result['id'];app.SERVICE_OBSERVATION['smb']=None
            self.assertEqual(app.verify_share_operation(sid,'Enabled')['status'],'Unknown')
            with app.db() as c: event=c.execute('SELECT level,message FROM logs ORDER BY id DESC LIMIT 1').fetchone()
            self.assertEqual(event['level'],'WARN')
            app.SERVICE_OBSERVATION['smb']={'media'}
            self.assertEqual(app.verify_share_operation(sid,'Enabled')['status'],'Active')
            with app.db() as c: event=c.execute('SELECT level,message FROM logs ORDER BY id DESC LIMIT 1').fetchone()
            self.assertEqual((event['level'],event['message']),('INFO','Enabled SMB share media'))

    def test_export_reconciliation_on_stale_and_fresh_health(self):
        record=self.healthy_mount('nfs');sid=self.registered_share(record,'nfs','192.168.1.0/24')
        with tempfile.TemporaryDirectory() as tmp,patch.object(app,'NFS_EXPORTS_PATH',Path(tmp)/'exports'),patch.object(app,'enabled',side_effect=lambda kind:kind=='nfs'),patch.object(app,'mount_type',side_effect=lambda path:'fuse.rar2fs' if str(path)==record['mount_to'] else 'nfs4'),patch.object(app,'run_cmd',return_value=CompletedProcess([],0,'','')):
            app.apply_all_shares(kinds={'nfs'})
            self.assertIn(record['mount_to'],app.NFS_EXPORTS_PATH.read_text());self.assertEqual(app.APPLIED_SHARES['nfs'],{sid})
            with app.db() as c: c.execute("UPDATE mounts SET checked_at='2000-01-01T00:00:00+00:00'")
            app.reconcile_share_eligibility()
            self.assertNotIn(record['mount_to'],app.NFS_EXPORTS_PATH.read_text());self.assertEqual(app.APPLIED_SHARES['nfs'],set())
            with app.db() as c: c.execute('UPDATE mounts SET checked_at=?',(app.now_iso(),))
            app.reconcile_share_eligibility()
            self.assertIn(record['mount_to'],app.NFS_EXPORTS_PATH.read_text());self.assertEqual(app.APPLIED_SHARES['nfs'],{sid})

    def test_nfs_observation_requires_running_service(self):
        with patch.object(app,'enabled',side_effect=lambda kind:kind=='nfs'),patch.object(app,'nfs_service_running',return_value=False),patch.object(app,'run_cmd') as run:
            app.observe_exports(force=True)
            self.assertIsNone(app.SERVICE_OBSERVATION['nfs']);run.assert_not_called()
        with patch.object(app,'enabled',side_effect=lambda kind:kind=='nfs'),patch.object(app,'nfs_service_running',return_value=True),patch.object(app,'run_cmd',return_value=CompletedProcess([],0,'/mnt/media 192.168.1.0/24(ro)\n','')):
            app.observe_exports(force=True)
            self.assertEqual(app.SERVICE_OBSERVATION['nfs'],{'/mnt/media'})

    def test_local_image_version_matches_release(self):
        base=Path(__file__).resolve().parents[1]
        version=(base/'VERSION').read_text().strip()
        self.assertIn('image: packmount:'+version+'\n',(base/'docker-compose.yml').read_text())
        self.assertEqual(app.APP_VERSION,version)

    def test_archive_path_and_diagnostics(self):
        with patch.object(app,'get_mount_record',return_value={'mount_to':'/test','source_type':'local','source_path':'/test'}),patch.object(app,'mount_available',return_value=True):
            with self.assertRaises(HTTPException): app.validate_archive('abc',app.ArchiveRequest(archive='../secret.rar'),'admin')
        report=app.diagnostic_report()
        self.assertIn('versions',report)
        self.assertNotIn('test-password-not-default',str(report))
if __name__=='__main__': unittest.main()
