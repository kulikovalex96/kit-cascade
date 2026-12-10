import json, os, subprocess, tempfile, unittest, uuid, contextlib
from pathlib import Path
from unittest.mock import patch, Mock
import installer_dependencies as d
import installer_acceptance as a
import installer_prepare as p
from cascade_model import Local,Peer,Edge,new_short_id
from local_tools import generate_keypair


def plan_line(n='kit-test-fixture',v='1.0',a='all'):
    return f'0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst {n} ({v} local-deb [{a}])\nConf {n} ({v} local-deb [{a}])\n'

class Plan(unittest.TestCase):
    def test_exact(self):self.assertEqual(d.parse_plan(plan_line(),{}),{'kit-test-fixture':['1.0','all']})
    def test_already_installed(self):
        with self.assertRaises(p.Stop):d.parse_plan(plan_line(),{'kit-test-fixture':['0.9','all','ii ']})
    def test_upgrade(self):
        with self.assertRaises(p.Stop):d.parse_plan(plan_line().replace('Inst kit-test-fixture (','Inst kit-test-fixture [0.9] ('),{})
    def test_remove(self):
        with self.assertRaises(p.Stop):d.parse_plan(plan_line()+'Remv something [1.0]\n',{})
    def test_missing_conf(self):
        with self.assertRaises(p.Stop):d.parse_plan(plan_line().split('Conf')[0],{})
    def test_counts(self):
        with self.assertRaises(p.Stop):d.parse_plan(plan_line().replace('0 upgraded','1 upgraded'),{})
    def test_fingerprint(self):
        self.assertEqual(d.fingerprint({'b':2,'a':1}),d.fingerprint({'a':1,'b':2}))
        self.assertNotEqual(d.fingerprint({'a':1}),d.fingerprint({'a':2}))
    def test_offline_options(self):
        with tempfile.TemporaryDirectory() as t, patch.object(d,'command',return_value='') as c:
            root=Path(t);cfg=d.apt_config(root,False);deb=root/'a.deb';deb.write_bytes(b'fixture')
            d.apt_install(cfg,[deb],'apply')
            args=c.call_args.args[0]
            self.assertNotIn('--no-download',args);self.assertIn('--no-remove',args);self.assertIn('--no-upgrade',args)
    def test_online_config(self):
        with tempfile.TemporaryDirectory() as t:
            r=Path(t);cfg=d.apt_config(r,True)
            self.assertIn('AllowUnauthenticated "false"',cfg.read_text())
            self.assertIn('signed-by=',(r/'sources.list').read_text());self.assertNotIn('trusted=yes',(r/'sources.list').read_text())
    def test_offline_config(self):
        with tempfile.TemporaryDirectory() as t:
            r=Path(t);cfg=d.apt_config(r,False)
            self.assertEqual((r/'sources.list').read_text(),'');self.assertIn(str(r/'empty'),cfg.read_text())

class RealLocalSolver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='kit07d-fixture-');cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name);cls.root.chmod(0o755);cls.bundle=cls.root/'bundle';cls.bundle.mkdir()
        for n,dep in (('kit07d-fixture-lib',''),('kit07d-fixture-app','Depends: kit07d-fixture-lib (= 1.0)\n')):
            r=cls.root/n;(r/'DEBIAN').mkdir(parents=True)
            (r/'DEBIAN/control').write_text(f'Package: {n}\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: local fixture only\n{dep}')
            subprocess.run(['/usr/bin/dpkg-deb','--build',str(r),str(cls.bundle/(n+'.deb'))],check=True,capture_output=True)
        cls.before=d.installed();cls.missing=['kit07d-fixture-app'];cls.plan={n:['1.0','all'] for n in ('kit07d-fixture-lib','kit07d-fixture-app')}
        cls.files=d.package_files(cls.bundle,cls.plan)
        cls.manifest={'schema':1,'platform':p.host_platform().tag,'role':'EDGE','baseline':d.fingerprint(cls.before),'requested':cls.missing,'plan':cls.plan,'files':cls.files}
        raw=p.canonical_json(cls.manifest);(cls.bundle/'manifest.json').write_bytes(raw);cls.pin=p.sha(raw)
    def test_real_offline_complete_closure(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);root.chmod(0o755);cfg=d.apt_config(root,False)
            raw=d.apt_install(cfg,sorted(self.bundle.glob('*.deb')),'simulate-local')
            self.assertEqual(d.parse_plan(raw,self.before),self.plan)
            self.assertEqual(d.installed(),self.before)
    def test_real_missing_dependency_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);root.chmod(0o755);cfg=d.apt_config(root,False)
            with self.assertRaises(p.Stop):d.apt_install(cfg,[self.bundle/'kit07d-fixture-app.deb'],'simulate-local')
            self.assertEqual(d.installed(),self.before)
    def test_bundle_verified(self):self.assertEqual(d.verify_bundle(self.bundle,self.pin,self.before,self.missing,'EDGE'),self.manifest)
    def test_wrong_hash(self):
        with self.assertRaises(p.Stop):d.verify_bundle(self.bundle,'0'*64,self.before,self.missing,'EDGE')
    def test_wrong_baseline(self):
        with self.assertRaises(p.Stop):d.verify_bundle(self.bundle,self.pin,{},self.missing,'EDGE')
    def test_tamper(self):
        f=self.bundle/'kit07d-fixture-app.deb';raw=f.read_bytes();f.write_bytes(raw+b'tamper')
        try:
            with self.assertRaises(p.Stop):d.verify_bundle(self.bundle,self.pin,self.before,self.missing,'EDGE')
        finally:f.write_bytes(raw)
    def test_extra_file(self):
        f=self.bundle/'foreign';f.write_text('x')
        try:
            with self.assertRaises(p.Stop):d.verify_bundle(self.bundle,self.pin,self.before,self.missing,'EDGE')
        finally:f.unlink()
    def simulate(self,fail):
        with tempfile.TemporaryDirectory() as t:
            work=Path(t)/'marker';after=dict(self.before,**{n:[v[0],v[1],'ii '] for n,v in self.plan.items()})
            def apt(cfg,paths,mode):
                if mode=='simulate-local':return '0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.\n'+''.join(f'Inst {n} (1.0 local-deb [all])\nConf {n} (1.0 local-deb [all])\n' for n in self.plan)
                self.assertEqual(p.read_json(work/'status.json')['status'],'APPLY_IN_PROGRESS_V2')
                if fail:raise p.Stop('INJECTED')
                return ''
            with patch.object(d,'WORK',work),patch.object(d,'baseline',side_effect=[(self.before,self.missing),(self.before,self.missing),(after,[])]),patch.object(d,'apt_install',side_effect=apt),patch.object(d,'installed',return_value=after),patch.object(d,'command',wraps=d.command) as cmd:
                if fail:
                    with self.assertRaises(p.Stop):d.apply_bundle('EDGE',self.bundle,self.pin)
                    self.assertEqual(p.read_json(work/'status.json')['status'],'APPLY_IN_PROGRESS_V2')
                else:
                    self.assertEqual(d.apply_bundle('EDGE',self.bundle,self.pin),2)
                    self.assertEqual(p.read_json(work/'status.json')['status'],'DEPENDENCIES_INSTALLED')
    def test_apply_success_mock(self):self.simulate(False)
    def test_apply_failure_mock(self):self.simulate(True)

class Acceptance(unittest.TestCase):
    def test_result_policy(self):
        self.assertTrue(a.positive({'rc':0,'http':'200'}));self.assertFalse(a.positive({'rc':0,'http':'204'}))
        self.assertTrue(a.negative({'rc':35,'http':'000'}));self.assertFalse(a.negative({'rc':22,'http':'403'}));self.assertFalse(a.negative({'rc':0,'http':'000'}))
    def test_direct_denial_requires_counter(self):
        good={'rc':0,'http':'200'};bad={'rc':28,'http':'000'}
        with patch.object(a,'public_ip',return_value='1.1.1.1'),patch.object(a,'curl_sample',side_effect=[good,bad]),patch.object(a,'drop_count',side_effect=[7,7]):
            with self.assertRaises(p.Stop):a.direct_edge()
    def test_direct_denial_counter_positive(self):
        with patch.object(a,'public_ip',return_value='1.1.1.1'),patch.object(a,'curl_sample',side_effect=[{'rc':0,'http':'200'},{'rc':28,'http':'000'}]),patch.object(a,'drop_count',side_effect=[7,8]):a.direct_edge()
    def test_real_client_config(self):
        assets=p.asset_bytes(Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes())
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);x=root/'xray';x.write_bytes(assets['xray']);x.chmod(0o700)
            k1=generate_keypair(x);k2=generate_keypair(x)
            m=Edge(Local('10.42.1.1',443,'example.com','example.com:443',*k1,new_short_id()),Peer('10.42.2.2',8443,'example.com',k2[1],new_short_id(),str(uuid.uuid4())))
            m,pr=m.create('fixture');cfg=a.client_config(32123,m,pr)
            self.assertEqual(cfg['inbounds'][0]['listen'],'127.0.0.1')
            self.assertEqual(cfg['outbounds'][0]['settings']['vnext'][0]['address'],'127.0.0.1')
            f=root/'client.json';f.write_bytes(p.canonical_json(cfg));p.run([str(x),'run','-test','-config',str(f)],timeout=25)
    def test_revoke_cleanup_on_failed_https(self):
        # Pure model/controller stand-in, no Xray, sockets or services.
        from types import SimpleNamespace
        pr=SimpleNamespace(name='fixture');original=SimpleNamespace(profiles=[]);current=SimpleNamespace(profiles=[pr]);controller=Mock();controller.snapshot.side_effect=[original,current,current,original]
        with patch.object(a.live,'verify',return_value=SimpleNamespace(role='EDGE')),patch.object(a,'direct_edge'),patch.object(a,'BootSafeController',return_value=controller),patch.object(a.live,'Backend'),patch.object(a.secrets,'token_hex',return_value='x'),patch.object(a,'temporary_client',return_value=contextlib.nullcontext(123)),patch.object(a,'curl_sample',return_value={'rc':28,'http':'000'}):
            pr.name='kit-accept-x'
            with self.assertRaises(p.Stop):a.edge()
            self.assertEqual(controller.change.call_args_list[-1].args,('revoke',pr))

class RequestHelper(unittest.TestCase):
    def test_route(self):
        import installer_request as h
        self.assertEqual(h.route_device('[{"dev":"ens4"}]'),'ens4')
        with self.assertRaises(p.Stop):h.route_device('[]')
    def test_default_unique(self):
        import installer_request as h
        self.assertEqual(h.default_device('[{"dev":"ens4"},{"dev":"ens4"}]'),'ens4')
        with self.assertRaises(p.Stop):h.default_device('[{"dev":"ens4"},{"dev":"ens5"}]')
        with self.assertRaises(p.Stop):h.default_device('[{"multipath":[]}]')
    def test_request_port_review_not_silent(self):
        import installer_request as h
        with patch.object(p,'text',side_effect=['[{"dev":"ens4"}]','[{"dev":"ens5"}]','LISTEN 0 128 0.0.0.0:443 0.0.0.0:*']):
            r,d=h.make_request('EDGE','10.20.1.1','10.20.2.2',8443,443,'deb.debian.org')
            self.assertEqual((r.listen_port,r.peer_iface,r.traffic_iface),(443,'ens4','ens5'));self.assertEqual(d['port'],8443);self.assertEqual(d['decision'],'REVIEW_ALTERNATIVE')
    def test_request_explicit_traffic(self):
        import installer_request as h
        with patch.object(p,'text',side_effect=['[{"dev":"ens4"}]','']):
            r,d=h.make_request('EGRESS','10.20.2.2','10.20.1.1',443,8443,'deb.debian.org','ens6')
            self.assertEqual((r.peer_iface,r.traffic_iface),('ens4','ens6'));self.assertEqual(d['decision'],'LOCAL_CANDIDATE')

if __name__=='__main__':unittest.main()
