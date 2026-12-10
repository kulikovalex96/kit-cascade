"""RC5 online replan: real synthetic DEBs; repository and apply I/O modeled."""
import tempfile, subprocess, unittest
from pathlib import Path
from unittest.mock import patch
import installer_dependencies as d
import installer_prepare as p


class OnlineReplan(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.work=self.root/'marker';self.work.mkdir(mode=0o700)
        self.dest=self.root/'kit-deps-edge';self.orig=self.root/'original';self.orig.mkdir(mode=0o700)
        self.before={'base':['1.0','amd64','ii ']};self.missing=['qrencode']
        self.plan={'libqrencode4':['4.1.2-1','amd64'],'qrencode':['4.1.2-1','amd64']}
        for n,(v,a) in self.plan.items():
            tree=self.root/n;(tree/'DEBIAN').mkdir(parents=True)
            (tree/'DEBIAN/control').write_text(f'Package: {n}\nVersion: {v}\nArchitecture: {a}\nMaintainer: Test <test@example.invalid>\nDescription: fixture only\n')
            subprocess.run(['dpkg-deb','--build',str(tree),str(self.orig/f'{n}_{v}_{a}.deb')],check=True,capture_output=True)
        self.files=d.package_files(self.orig,self.plan)
        self.manifest={'schema':1,'platform':p.host_platform().tag,'role':'EDGE','baseline':d.fingerprint(self.before),'requested':self.missing,'plan':self.plan,'files':self.files}
        self.pin=p.sha(p.canonical_json(self.manifest))
        self.marker={'schema':1,'role':'EDGE','status':'APPLY_IN_PROGRESS','manifest_sha256':'1'*64,'baseline':d.fingerprint(self.before),'plan':{n:['4.1.1-1build2',a] for n,(v,a) in self.plan.items()}}
        self.save();self.requests=[];self.new_bundle=None
        self.patches={};self.real_apply=d.apply_bundle
        for name,kw in [('WORK',{'new':self.work}),('baseline',{'return_value':(self.before,self.missing)}),('package_locks_idle',{'return_value':None}),('apt_install',{'side_effect':self.apt}),('command',{'wraps':self.command}),('apply_bundle',{'side_effect':self.apply})]:
            q=patch.object(d,name,**kw);self.patches[name]=q.start();self.addCleanup(q.stop)
    def save(self):d.atomic_json(self.work/'status.json',self.marker)
    def command(self,args,**kw):
        if args[:2]==[d.APT,'update']:return ''
        q=subprocess.run(args,capture_output=True,check=True);return q.stdout.decode()
    def apt(self,cfg,params,mode):
        self.assertIn(mode,('simulate-online','fetch'))
        self.requests.append((mode,list(params)))
        self.assertIn(list(params),[self.missing,[n+'='+v[0] for n,v in sorted(self.plan.items())]])
        if mode=='fetch':
            for f in self.orig.iterdir():(Path(cfg).parent/'archives'/f.name).write_bytes(f.read_bytes())
            return ''
        return '0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.\n'+''.join(f'Inst {n} ({v} origin [{a}])\nConf {n} ({v} origin [{a}])\n' for n,(v,a) in self.plan.items())
    def apply(self,role,root,pin,*,previous):
        self.new_bundle=root
        self.assertEqual(role,'EDGE');self.assertEqual(pin,self.pin)
        self.assertEqual(d.verify_bundle(root,pin,self.before,self.missing,'EDGE'),self.manifest)
        self.assertNotEqual(root,self.dest)
        self.assertEqual(previous,self.marker if self.work.exists() else None)
        return 2
    def untouched(self):
        self.assertEqual(d.read_json(self.work/'status.json'),self.marker)
        self.patches['apply_bundle'].assert_not_called()
        self.assertFalse(list(self.root.glob('.kit-deps-online-*')))
    def run_online(self):return d.install_online('EDGE',self.root)
    def test_new_versions_and_manifest(self):
        self.assertEqual(self.run_online(),2)
        self.assertNotEqual(self.pin,self.marker['manifest_sha256'])
        self.assertNotEqual(self.plan,self.marker['plan'])
        self.assertEqual(self.requests[0],('simulate-online',self.missing))
        self.assertFalse(self.new_bundle.exists())
        self.assertEqual(d.read_json(self.work/'status.json'),self.marker)
    def test_old_hash_not_required(self):
        self.marker['manifest_sha256']='2'*64;self.save()
        self.assertEqual(self.run_online(),2)
    def test_wrong_baseline(self):
        self.marker['baseline']='1'*64;self.save()
        with self.assertRaisesRegex(p.Stop,'BASELINE_CHANGED'):self.run_online()
        self.patches['apt_install'].assert_not_called();self.untouched()
    def test_already_attempted(self):
        self.marker['status']='REPLAN_APPLY_IN_PROGRESS';self.save()
        with self.assertRaisesRegex(p.Stop,'RECONCILE_REQUIRED'):self.run_online()
        self.patches['apt_install'].assert_not_called();self.untouched()
    def test_partial_bundle_preserved(self):
        self.dest.mkdir(mode=0o700);(self.dest/'unknown').write_text('preserve')
        self.assertEqual(self.run_online(),2);self.assertEqual((self.dest/'unknown').read_text(),'preserve')
    def test_symlink_not_followed(self):
        self.dest.symlink_to(self.root/'does-not-exist')
        self.assertEqual(self.run_online(),2);self.assertTrue(self.dest.is_symlink())
    def test_missing_package_not_planned(self):
        self.patches['apt_install'].side_effect=lambda *a:'0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'
        with self.assertRaisesRegex(p.Stop,'MISSING_PACKAGE_NOT_PLANNED'):self.run_online()
        self.untouched()
    def test_repository_failure(self):
        self.patches['apt_install'].side_effect=p.Stop('DEPENDENCY_COMMAND_FAILED_APT_GET')
        with self.assertRaisesRegex(p.Stop,'COMMAND_FAILED'):self.run_online()
        self.untouched()
    def test_lock_busy(self):
        self.patches['package_locks_idle'].side_effect=p.Stop('PACKAGE_MANAGER_BUSY')
        with self.assertRaisesRegex(p.Stop,'PACKAGE_MANAGER_BUSY'):self.run_online()
        self.patches['apt_install'].assert_not_called();self.untouched()
    def test_normal_build(self):
        (self.work/'status.json').unlink();self.work.rmdir()
        self.assertEqual(d.build('EDGE',self.dest),(self.pin,2))
        self.assertEqual(d.verify_bundle(self.dest,self.pin,self.before,self.missing,'EDGE'),self.manifest)
        self.assertFalse(self.work.exists())
    def test_fresh_online_with_old_files(self):
        (self.work/'status.json').unlink();self.work.rmdir()
        self.dest.mkdir(mode=0o700);(self.dest/'old').write_text('preserve')
        self.assertEqual(self.run_online(),2);self.assertEqual((self.dest/'old').read_text(),'preserve')
        self.assertFalse(self.new_bundle.exists())
    def test_new_plan_upgrade_forbidden(self):
        self.patches['apt_install'].side_effect=lambda *a:'1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst base [1.0] (2.0 origin [amd64])\n'
        with self.assertRaises(p.Stop):self.run_online()
        self.untouched()
    def test_new_plan_remove_forbidden(self):
        self.patches['apt_install'].side_effect=lambda *a:'0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\nRemv base [1.0]\n'
        with self.assertRaisesRegex(p.Stop,'APT_REMOVE_FORBIDDEN'):self.run_online()
        self.untouched()
    def test_marker_change_during_fetch(self):
        def change(cfg,params,mode):
            result=self.apt(cfg,params,mode)
            if mode=='fetch':self.marker['manifest_sha256']='3'*64;self.save()
            return result
        self.patches['apt_install'].side_effect=change
        with self.assertRaisesRegex(p.Stop,'MARKER_DRIFT'):self.run_online()
        self.untouched()
    def test_dpkg_dirty(self):
        self.patches['baseline'].side_effect=p.Stop('DPKG_DIRTY')
        with self.assertRaisesRegex(p.Stop,'DPKG_DIRTY'):self.run_online()
        self.patches['apt_install'].assert_not_called();self.untouched()
    def test_new_plan_drift(self):
        def drift(cfg,params,mode):
            if params!=self.missing:return '0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'
            return self.apt(cfg,params,mode)
        self.patches['apt_install'].side_effect=drift
        with self.assertRaisesRegex(p.Stop,'APT_PLAN_DRIFT'):self.run_online()
        self.untouched()

    def integrated(self,fail=False):
        # Exercise real online orchestration, package validation and journal writes.
        # APT repository transport and actual dpkg apply remain modeled.
        before=self.before;missing=self.missing;after=dict(before,**{n:[v,a,'ii '] for n,(v,a) in self.plan.items()})
        state=[before,missing];calls=[]
        self.patches['baseline'].side_effect=lambda role:tuple(state)
        self.patches['apply_bundle'].side_effect=self.real_apply
        def apt(cfg,params,mode):
            calls.append(mode)
            if mode in ('simulate-online','fetch'):return self.apt(cfg,params,mode)
            if mode=='simulate-local':
                self.assertEqual(d.package_files(Path(cfg).parent,self.plan),self.files)
                return '0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.\n'+''.join(f'Inst {n} ({v} origin [{a}])\nConf {n} ({v} origin [{a}])\n' for n,(v,a) in self.plan.items())
            self.assertEqual(mode,'apply')
            j=d.read_json(self.work/'status.json')
            self.assertEqual(j['status'],'REPLAN_APPLY_IN_PROGRESS');self.assertEqual(j['previous_attempt'],self.marker)
            self.assertEqual(j['plan'],self.plan);self.assertEqual(j['manifest_sha256'],self.pin)
            if fail:raise p.Stop('INJECTED')
            state[:]=[after,[]];return ''
        self.patches['apt_install'].side_effect=apt
        with patch.object(d,'installed',side_effect=lambda:state[0]):
            if fail:
                with self.assertRaisesRegex(p.Stop,'DEPENDENCY_APPLY_INCOMPLETE_REVIEW'):self.run_online()
                with self.assertRaisesRegex(p.Stop,'DEPENDENCY_RECONCILE_REQUIRED'):self.run_online()
                self.assertEqual(d.read_json(self.work/'status.json')['status'],'REPLAN_APPLY_IN_PROGRESS')
            else:
                self.assertEqual(self.run_online(),2);d.completed_state('EDGE')
                j=d.read_json(self.work/'status.json');self.assertEqual(j['status'],'DEPENDENCIES_INSTALLED');self.assertEqual(j['previous_attempt'],self.marker)
            self.assertEqual(calls.count('apply'),1)
            self.assertFalse(list(self.root.glob('.kit-deps-online-*')))
    def test_integrated_success(self):self.integrated()
    def test_integrated_uncertain_apply_no_retry(self):self.integrated(True)
    def test_baseline_changes_during_fetch(self):
        def change(cfg,params,mode):
            result=self.apt(cfg,params,mode)
            if mode=='fetch':self.patches['baseline'].return_value=({'base':['2.0','amd64','ii ']},self.missing)
            return result
        self.patches['apt_install'].side_effect=change
        with self.assertRaisesRegex(p.Stop,'PACKAGE_BASELINE_DRIFT'):self.run_online()
        self.untouched()
