"""RC2 dependency regression: no real host package installation."""
import contextlib, tempfile, subprocess, unittest, os, json
from pathlib import Path
from unittest.mock import patch
import installer_dependencies as d
import installer_prepare as p

class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.work=self.root/'marker';self.work.mkdir(mode=0o700)
        self.bundle=self.root/'bundle';self.bundle.mkdir(mode=0o700);(self.bundle/'manifest.json').write_text('{}')
        self.before={'base':['1.0','amd64','ii ']};self.missing=['qrencode'];self.plan={'qrencode':['1.0','amd64']}
        self.pin='1'*64;self.marker={'schema':1,'role':'EDGE','status':'APPLY_IN_PROGRESS','manifest_sha256':self.pin,'baseline':d.fingerprint(self.before),'plan':self.plan}
        self.save()
        for name,value in [('WORK',self.work),('package_locks_idle',None),('verify_bundle',{'plan':self.plan})]:
            q=patch.object(d,name,value) if name=='WORK' else patch.object(d,name,return_value=value);q.start();self.addCleanup(q.stop)
    def save(self):d.atomic_json(self.work/'status.json',self.marker)
    def test_legacy_marker(self):self.assertEqual(d.legacy_marker('EDGE',self.before,self.missing),self.marker)
    def test_changed_baseline(self):
        with self.assertRaisesRegex(p.Stop,'BASELINE_CHANGED'):d.legacy_marker('EDGE',{},self.missing)
        d.verify_bundle.assert_not_called()
    def test_role(self):
        with self.assertRaises(p.Stop):d.legacy_marker('EGRESS',self.before,self.missing)
    def test_new_attempt_refused(self):
        for state in ('APPLY_IN_PROGRESS_V2','RECOVERY_APPLY_IN_PROGRESS','REPLAN_APPLY_IN_PROGRESS','DEPENDENCIES_INSTALLED'):
            self.marker['status']=state;self.save()
            with self.assertRaises(p.Stop):d.legacy_marker('EDGE',self.before,self.missing)
    def test_plan_drift(self):
        self.marker['plan']={};self.save()
        with self.assertRaisesRegex(p.Stop,'PLAN_DRIFT'):d.legacy_marker('EDGE',self.before,self.missing)
    def test_tampered_new_bundle(self):
        d.verify_bundle.side_effect=p.Stop('BUNDLE_FILE_PIN')
        with patch.object(d,'baseline',return_value=(self.before,self.missing)):
            with self.assertRaisesRegex(p.Stop,'BUNDLE_FILE_PIN'):d.apply_bundle('EDGE',self.bundle,'2'*64,previous=self.marker)
        self.assertEqual(d.read_json(self.work/'status.json'),self.marker)
    def test_package_busy(self):
        d.package_locks_idle.side_effect=p.Stop('PACKAGE_MANAGER_BUSY')
        with patch.object(d,'baseline',return_value=(self.before,self.missing)):
            with self.assertRaisesRegex(p.Stop,'PACKAGE_MANAGER_BUSY'):d.install_online('EDGE',self.root)
    def test_extra_marker_file(self):
        (self.work/'unexpected').touch()
        with self.assertRaises(p.Stop):d.legacy_marker('EDGE',self.before,self.missing)
    def test_completed_matches(self):
        self.marker.update(status='DEPENDENCIES_INSTALLED',installed=d.fingerprint(self.before));self.save()
        with patch.object(d,'baseline',return_value=(self.before,[])):d.completed_state('EDGE')
    def test_completed_drift(self):
        self.marker.update(status='DEPENDENCIES_INSTALLED',installed='0'*64);self.save()
        with patch.object(d,'baseline',return_value=(self.before,[])):
            with self.assertRaisesRegex(p.Stop,'BASELINE_CHANGED'):d.completed_state('EDGE')
    def test_recovery_success(self):
        d.verify_bundle.return_value={'plan':self.plan,'files':{}}
        raw='0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst qrencode (1.0 local [amd64])\nConf qrencode (1.0 local [amd64])\n'
        after=dict(self.before,qrencode=['1.0','amd64','ii ']);state=[self.before,self.missing]
        def apt(cfg,paths,mode):
            if mode=='simulate-local':return raw
            self.assertEqual(p.read_json(self.work/'status.json')['status'],'REPLAN_APPLY_IN_PROGRESS');state[:]=[after,[]];return ''
        with patch.object(d,'baseline',side_effect=lambda role:tuple(state)),patch.object(d,'apt_install',side_effect=apt),patch.object(d,'installed',return_value=after),patch.object(d,'command',return_value=''):
            self.assertEqual(d.apply_bundle('EDGE',self.bundle,'2'*64,previous=self.marker),1)
            status=p.read_json(self.work/'status.json');self.assertEqual(status['status'],'DEPENDENCIES_INSTALLED');self.assertEqual(status['installed'],d.fingerprint(after));self.assertEqual(status['previous_attempt'],self.marker);self.assertEqual(status['manifest_sha256'],'2'*64)
    def test_recovery_consumes_retry_before_apt(self):
        d.verify_bundle.return_value={'plan':self.plan,'files':{}}
        raw='0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst qrencode (1.0 local [amd64])\nConf qrencode (1.0 local [amd64])\n'
        def apt(cfg,paths,mode):
            if mode=='simulate-local':return raw
            self.assertEqual(p.read_json(self.work/'status.json')['status'],'REPLAN_APPLY_IN_PROGRESS')
            raise p.Stop('INJECTED')
        with patch.object(d,'baseline',return_value=(self.before,self.missing)),patch.object(d,'apt_install',side_effect=apt):
            with self.assertRaisesRegex(p.Stop,'DEPENDENCY_APPLY_INCOMPLETE_REVIEW'):d.apply_bundle('EDGE',self.bundle,'2'*64,previous=self.marker)
            with self.assertRaisesRegex(p.Stop,'DEPENDENCY_RECONCILE_REQUIRED'):d.install_online('EDGE',self.root)

class LocalApt(unittest.TestCase):
    def test_missing_locks_not_error(self):
        with patch.object(d.os,'open',side_effect=FileNotFoundError),patch.object(d.os.path,'lexists',return_value=False):
            d.package_locks_idle()
    def test_unsafe_lock_stops(self):
        with patch.object(d.os,'open',side_effect=PermissionError):
            with self.assertRaisesRegex(p.Stop,'PACKAGE_LOCK_UNTRUSTED'):d.package_locks_idle()
    def test_safe_detail(self):
        self.assertEqual(d.apt_detail(b'E: Internal Error, Pathname to install is not absolute'),'LOCAL_ARCHIVE_PATH')
        self.assertEqual(d.apt_detail(b'Could not get lock /var/lib/dpkg/lock'),'PACKAGE_MANAGER_BUSY')
        self.assertEqual(d.apt_detail(b'private-url-secret-unknown'),'APT_FAILED')

    def test_reject_online_sources(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);cfg=d.apt_config(root,False);deb=root/'x.deb';deb.write_bytes(b'fake');(root/'sources.list').write_text('unexpected')
            with patch.object(d,'command') as c:
                with self.assertRaisesRegex(p.Stop,'LOCAL_APT_SOURCES_NOT_EMPTY'):d.apt_install(cfg,[deb],'apply')
                c.assert_not_called()
    def test_real_apt_debug_dpkg_path(self):
        # Real APT solver/acquisition; debug dpkg mode prevents real dpkg execution.
        with tempfile.TemporaryDirectory(prefix='kit-apt-debug-') as t:
            root=Path(t);root.chmod(0o755);cfg=d.apt_config(root,False)
            pkg=root/'fixture';(pkg/'DEBIAN').mkdir(parents=True)
            (pkg/'DEBIAN/control').write_text('Package: kit-local-archive-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: fixture only\n')
            deb=root/'fixture.deb';subprocess.run(['/usr/bin/dpkg-deb','--build',str(pkg),str(deb)],check=True,capture_output=True)
            (root/'status').write_text('');(root/'extended_states').write_text('');(root/'log').mkdir()
            with cfg.open('a') as f:f.write(f'\nDir::State::status "{root}/status";\nDir::State::extended_states "{root}/extended_states";\nDir::Log "{root}/log";\nDebug::pkgDPkgPM "true";\n')
            before=d.fingerprint(d.installed())
            env=dict(p.ENV,APT_CONFIG=str(cfg),DEBIAN_FRONTEND='noninteractive')
            q=subprocess.run([d.APT,'--no-install-recommends','--no-upgrade','--no-remove','-y','install',str(deb)],env=env,capture_output=True,text=True,timeout=30)
            print('REAL_APT_DEBUG:',q.returncode,q.stderr.strip(),q.stdout.strip(),flush=True)
            self.assertEqual(q.returncode,0,q.stdout+q.stderr)
            self.assertIn(str(deb),q.stdout+q.stderr)
            self.assertEqual((root/'status').read_text(),'')
            self.assertEqual(d.fingerprint(d.installed()),before)
