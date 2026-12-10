import dataclasses, json, os, socket, tempfile, threading, unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import patch, Mock
import installer_apply as a
import installer_prepare as p
import live_guard as g
import firewall_coexist as fw
import copy
import live_runtime as r
from deployment import firewall_policy
from test_installer_prepare import req
from profile_journal import Journal, decode
from traffic_linux import TrafficStore

class Witness(unittest.TestCase):
    def exchange(self,server_key,client_key):
        x,y=socket.socketpair();x.settimeout(1);y.settimeout(1);errors=[]
        def server():
            with x:
                try:a.server_exchange(x,server_key)
                except Exception as e:errors.append(type(e).__name__)
        t=threading.Thread(target=server);t.start()
        with y:
            try:a.client_exchange(y,client_key)
            except Exception as e:errors.append(type(e).__name__)
        t.join(3);self.assertFalse(t.is_alive());return errors
    def test_auth(self):self.assertEqual(self.exchange('test-key','test-key'),[])
    def test_bad_key(self):self.assertTrue(self.exchange('test-key','wrong-key'))
    def test_expiry(self):
        s=req('EDGE').bind_uid(901);w={'witness':{'role':'EDGE','stage_sha256':'test','time':100}}
        self.assertTrue(a.witness_valid(s,w,'test',100));self.assertFalse(a.witness_valid(s,w,'test',100+a.MAX_AGE+1));self.assertFalse(a.witness_valid(s,w,'other',100));self.assertFalse(a.witness_valid(s,w,'test',99))
    def test_missing(self):self.assertFalse(a.witness_valid(req('EDGE').bind_uid(901),{},'test',100))

class Guard(unittest.TestCase):
    def test_owned_models(self):
        for role in ('EDGE','EGRESS'):
            s=req(role).bind_uid(901);fw.verify_owned(s,fw.model(s))
    def test_extra_rule(self):
        s=req('EDGE').bind_uid(901);rows=fw.model(s);rows.append(copy.deepcopy(rows[-1]))
        with self.assertRaises(p.Stop):fw.verify_owned(s,rows)
    def test_removed_rule(self):
        s=req('EDGE').bind_uid(901)
        with self.assertRaises(p.Stop):fw.verify_owned(s,fw.model(s)[:-1])
    def test_reordered_rule(self):
        s=req('EDGE').bind_uid(901);v=fw.model(s);v[-1],v[-2]=v[-2],v[-1]
        with self.assertRaises(p.Stop):fw.verify_owned(s,v)
    def test_native_counter_normalization(self):
        s=req('EGRESS').bind_uid(901);rows=copy.deepcopy(fw.model(s))
        for kind,obj in rows:
            obj['handle']=100
            if kind=='counter':obj.update(packets=1000,bytes=10000)
        fw.verify_owned(s,rows)
    def test_native_extra_table(self):
        with self.assertRaises(p.Stop):fw.foreign_model([('table',{'family':'inet','name':'foreign'})],False)
    def test_native_hook(self):
        s=req('EDGE').bind_uid(901);rows=fw.model(s)
        next(obj for k,obj in rows if k=='chain' and obj['name']=='input')['prio']=-100
        with self.assertRaises(p.Stop):fw.verify_owned(s,rows)
    def test_guard_partial_never_applies(self):
        s=req('EDGE').bind_uid(901)
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'STATE',Path(tmp)),patch.object(g,'environment',return_value=('CLEAN',[],fw.model(s))),patch.object(g,'run') as command:
            with self.assertRaises(p.Stop):g.apply_or_verify(s,True)
            command.assert_not_called()
    def test_units(self):
        for role in ('EDGE','EGRESS'):
            s=req(role).bind_uid(901);u=a.unit(s).decode();self.assertIn('--boot-check %d/config.json',u);self.assertIn('Requires=our-cascade-kit-traffic.service',u);self.assertIn('BindsTo=our-cascade-kit-guard.service',u)
            self.assertEqual('AmbientCapabilities=CAP_NET_BIND_SERVICE' in u,s.listen_port<1024)

class Apply(unittest.TestCase):
    def test_apply_stops_before_witness(self):
        s=req('EDGE').bind_uid(901)
        with patch.object(a,'stage_lock',return_value=nullcontext()),patch.object(a,'prepared',return_value=({},s,{},'key')),patch.object(a,'safe_read',return_value=b'stage'),patch.object(a,'run') as command,patch.object(a,'atomic_json') as record:
            with self.assertRaises(p.Stop):a.apply()
            command.assert_not_called();record.assert_not_called()
    def simulate(self,fail):
        s=req('EDGE').bind_uid(901);st={'status':'PREPARED_NOT_ACTIVATED'};cmd=Mock();out=[]
        def ctl(*args):
            out.append(args)
            if fail and args==('start',a.UNIT):raise p.Stop('INJECTED')
        with ExitStack() as stack:
            for name,val in [('stage_lock',lambda:nullcontext()),('prepared',lambda:({},s,st,'key')),('safe_read',lambda *a,**k:b'stage'),('witness_valid',lambda *a:True),('atomic_json',lambda *a:out.append(a[1]['status'])),('run',cmd),('install_files',Mock()),('sysctl',ctl),('apply_or_verify',Mock()),('listen_free',lambda s:True),('wait_runtime',Mock())]:stack.enter_context(patch.object(a,name,val))
            stack.enter_context(patch.object(a.pwd,'getpwnam',return_value=Mock(pw_uid=s.service_uid)))
            stack.enter_context(patch.object(g,'spec',return_value=s))
            if fail:
                with self.assertRaises(p.Stop):a.apply()
            else:a.apply()
        return out
    def test_apply_order(self):
        out=self.simulate(False);self.assertLess(out.index(('start',a.GUARD)),out.index(('start',a.UNIT)));self.assertLess(out.index(('start',a.TRAFFIC)),out.index(('start',a.UNIT)));self.assertEqual(out[-1],'LOCAL_ACTIVE_DATA_PLANE_UNTESTED')
    def test_apply_failure(self):
        out=self.simulate(True);self.assertIn(('stop',a.UNIT),out);self.assertIn(('disable',a.UNIT),out);self.assertEqual(out[-1],'APPLY_FAILED_STOPPED_REVIEW');self.assertNotIn(('stop',a.GUARD),out)
    def test_boot_refuses_config_drift(self):
        s=req('EDGE').bind_uid(901)
        with patch.object(r,'spec',return_value=s),patch.object(r,'static',return_value={'config_sha256':'wrong'}),patch.object(r,'raw_config',return_value=b'{}'),patch.object(r,'apply_or_verify') as guard:
            with self.assertRaises(p.Stop):r.boot_check()
            guard.assert_not_called()

class RealFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.assets=p.asset_bytes(Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes())
    def test_final_paths_both_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);eg=root/'eg';ed=root/'ed';eg.mkdir(mode=0o700);ed.mkdir(mode=0o700)
            # Test-only selected real container interface, no network configuration changes.
            iface=next(x.name for x in Path('/sys/class/net').iterdir() if x.name!='lo')
            er=dataclasses.replace(req('EGRESS'),traffic_iface=iface);dr=dataclasses.replace(req('EDGE'),traffic_iface=iface)
            em=p.materialize(eg,er,901,self.assets);peer=p.load_peer(eg/'private/peer-for-edge.json',dr);dm=p.materialize(ed,dr,902,self.assets,peer)
            for st,m in ((eg,em),(ed,dm)):
                dest=root/('final-'+m['spec']['role']);dest.mkdir(mode=0o700);system=dest/'units';system.mkdir();state=dest/'state'
                s=a.NodeSpec(**m['spec']);rec=state/'runtime.json'
                with ExitStack() as stack:
                    for n,v in [('STAGE',st),('ROOT',dest/'opt'),('CONF',dest/'etc'),('STATE',state),('SYS',system),('REC',rec),('ENTRY',dest/'cascade'),('TOOL',dest/'traffic')]:stack.enter_context(patch.object(a,n,v))
                    a.install_files(s,m)
                    self.assertEqual(p.sha((dest/'etc/config.json').read_bytes()),m['config_sha256'])
                    self.assertEqual(p.read_json(rec)['status'],'READY');self.assertTrue((dest/'opt/xray').stat().st_mode&0o100)
                    self.assertEqual(TrafficStore(state/'traffic').read().rx,0)
                    for path,pin in p.read_json(rec)['artifacts'].items():self.assertEqual(p.sha(Path(path).read_bytes()),pin)
                    p.run([str(dest/'opt/xray'),'run','-test','-config',str(dest/'etc/config.json')]);
                    if s.role=='EDGE':self.assertFalse(decode(Journal(state).load()['current']).profiles)
                    else:self.assertFalse((state/'peer-for-edge.json').exists())
                    with self.assertRaises(FileExistsError):a.install_files(s,m)

if __name__=='__main__':unittest.main()
