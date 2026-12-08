"""Exercise the actual update shell script with disposable config and fake Docker."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args=sys.argv[1:]; scenario=os.environ['SCENARIO']; log=Path(os.environ['COMMAND_LOG']); mode=Path(os.environ['MODE_FILE'])
with log.open('a') as f: f.write(json.dumps({'args':args,'image':os.getenv('PACKMOUNT_IMAGE')})+'\n')
if args[:2]==['inspect','--format']: print('sha256:old-container-image'); sys.exit(0)
if args[0]=='tag': sys.exit(0)
if args[:2]==['compose','version']: sys.exit(0)
if args[:2]!=['compose','-f']: sys.exit(2)
cmd=args[3]
if cmd=='config': print('registry/packmount:latest')
elif cmd=='ps':
    if '-aq' in args: print('old-container')
elif cmd=='pull': sys.exit(1 if scenario=='pull-fails' else 0)
elif cmd=='down':
    previous=mode.read_text() if mode.exists() else 'old'
    if scenario=='restore-stop-fails' and previous=='new': sys.exit(1)
    mode.write_text('stopped')
    if scenario=='stop-fails' and previous=='old': sys.exit(1)
elif cmd=='up':
    if os.getenv('PACKMOUNT_IMAGE','').startswith('packmount:rollback-'):
        if scenario=='rollback-start-fails': sys.exit(1)
        mode.write_text('old')
    else:
        mode.write_text('new'); Path('config/db').write_text('migrated')
        if scenario in ('start-fails','restore-stop-fails','rollback-start-fails'): sys.exit(1)
elif cmd=='exec':
    if mode.read_text()=='new' and scenario=='health-fails': sys.exit(1)
    sys.exit(0)
elif cmd=='logs': print('simulated container log')
else: sys.exit(2)
'''

class UpdateTests(unittest.TestCase):
    def run_case(self,scenario):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); project=root/'deployment'; (project/'scripts').mkdir(parents=True); (project/'config').mkdir()
            shutil.copyfile(ROOT/'scripts/update.sh',project/'scripts/update.sh')
            (project/'config/db').write_text('original'); (project/'.env').write_text('PACKMOUNT_IMAGE=registry/packmount:latest\n'); (project/'docker-compose.ghcr.yml').write_text('services: {}\n')
            tools=root/'bin'; tools.mkdir(); (tools/'docker').write_text(DOCKER); (tools/'docker').chmod(0o755)
            (tools/'tar').write_text('#!/bin/sh\nif [ "$SCENARIO" = backup-fails ] && [ "$1" = -czf ]; then exit 1; fi\nexec /usr/bin/tar "$@"\n'); (tools/'tar').chmod(0o755)
            mode=root/'mode'; mode.write_text('old'); log=root/'commands'
            env={**os.environ,'PATH':str(tools)+':'+os.environ['PATH'],'PACKMOUNT_IMAGE':'registry/packmount:latest','PACKMOUNT_BACKUP_DIR':str(root/'backups'),'PACKMOUNT_UPDATE_HEALTH_ATTEMPTS':'1','SCENARIO':scenario,'MODE_FILE':str(mode),'COMMAND_LOG':str(log)}
            result=subprocess.run(['bash',str(project/'scripts/update.sh')],env=env,text=True,capture_output=True,timeout=20)
            commands=[json.loads(line) for line in log.read_text().splitlines()]
            return result,commands,(project/'config/db').read_text(),mode.read_text(),list((root/'backups').glob('*.tar.gz')),list(project.glob('config.failed-*'))

    def test_pull_failure_never_stops_old_container(self):
        r,c,data,mode,backups,failed=self.run_case('pull-fails')
        self.assertNotEqual(r.returncode,0);self.assertEqual(mode,'old');self.assertEqual(data,'original');self.assertFalse(any('down' in x['args'] for x in c))

    def test_backup_failure_restarts_old_without_replacing_config(self):
        r,c,data,mode,backups,failed=self.run_case('backup-fails')
        self.assertNotEqual(r.returncode,0);self.assertEqual(mode,'old');self.assertEqual(data,'original');self.assertFalse(backups);self.assertFalse(failed)
        self.assertIn('Previous image restarted',r.stderr)
        self.assertTrue(any(x['args'][:2]==['tag','sha256:old-container-image'] for x in c))

    def test_failed_stop_restarts_old(self):
        r,c,data,mode,backups,failed=self.run_case('stop-fails')
        self.assertNotEqual(r.returncode,0);self.assertEqual(mode,'old');self.assertEqual(data,'original');self.assertFalse(failed)

    def test_failed_start_and_health_restore_old_database(self):
        for scenario in ('start-fails','health-fails'):
            with self.subTest(scenario=scenario):
                r,c,data,mode,backups,failed=self.run_case(scenario)
                self.assertNotEqual(r.returncode,0);self.assertEqual(mode,'old');self.assertEqual(data,'original');self.assertEqual(len(backups),1);self.assertEqual(len(failed),1)
                self.assertTrue(any(x['image'].startswith('packmount:rollback-') and 'up' in x['args'] and '--pull' in x['args'] for x in c))

    def test_restore_refuses_to_replace_live_config(self):
        r,c,data,mode,backups,failed=self.run_case('restore-stop-fails')
        self.assertNotEqual(r.returncode,0);self.assertEqual(data,'migrated');self.assertEqual(mode,'new');self.assertEqual(len(backups),1);self.assertFalse(failed)
        self.assertIn('automatic rollback incomplete',r.stderr)

    def test_rollback_start_failure_reported(self):
        r,c,data,mode,backups,failed=self.run_case('rollback-start-fails')
        self.assertNotEqual(r.returncode,0);self.assertEqual(data,'original');self.assertEqual(len(backups),1);self.assertIn('automatic rollback incomplete',r.stderr)

    def test_successful_update_keeps_backup(self):
        r,c,data,mode,backups,failed=self.run_case('success')
        self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(data,'migrated');self.assertEqual(mode,'new');self.assertEqual(len(backups),1);self.assertFalse(failed)
