"""09-RC1: real file/config fixtures, mocked kernel/service operations.
No writes to live netfilter, systemd, network addresses or installed services.
"""
import contextlib, copy, dataclasses as dc, json, os, subprocess, tempfile, unittest, uuid
from pathlib import Path
from unittest.mock import patch, Mock
import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import live_runtime as live
import live_guard as guard
import peer_change as pc
import firewall_coexist as fw
import extra_ipv4 as extra
from cascade_model import Local, Peer, Edge, Profile, profile_link, new_short_id
from profile_journal import decode, encode
from local_state import atomic_json, read_json
from test_deployment import spec
import test_install_recovery as fixtures


class Models(unittest.TestCase):
    def test_fast_reject_egress_only(self):
        for role in ('EDGE','EGRESS'):
            s=spec(role);rules=[o['expr'] for k,o in fw.model(s) if k=='rule' and o['chain']=='kit_out']
            drop=[fw.meta('nfproto','ipv6'),*fw.deny('output_denied')]
            if role=='EDGE':self.assertEqual(rules[0],drop)
            else:
                self.assertEqual(rules[:2],[[fw.meta('nfproto','ipv6'),fw.meta('l4proto','tcp'),{'counter':'output_denied'},{'reject':{'type':'tcp reset'}}],drop])
                modified=copy.deepcopy(fw.model(s));next(o for k,o in modified if k=='rule' and o['chain']=='kit_out')['expr'][-1]={'accept':None}
                with self.assertRaises(p.Stop):fw.verify_owned(s,modified)
    def test_restart_and_timer(self):
        for role in ('EDGE','EGRESS'):
            unit=a.unit(spec(role)).decode()
            self.assertIn('Restart=on-failure\nRestartSec=3s\n',unit)
            self.assertIn('StartLimitIntervalSec=60s\nStartLimitBurst=5\n',unit)
            self.assertIn('--boot-check %d/config.json',unit)
            self.assertIn('Wants='+a.TIMER,unit)
        self.assertIn(b'OnBootSec=5min',a.TIMER_UNIT)
        self.assertIn(b'OnUnitActiveSec=5min',a.TIMER_UNIT)
        self.assertNotIn(b'After=our-cascade-kit-traffic.service',a.TIMER_UNIT)
        self.assertIn(b'ExecStart=/usr/local/sbin/kit-traffic',a.CHECKPOINT_UNIT)
        self.assertIn(b'ExecStop=/usr/local/sbin/kit-traffic',a.TRAFFIC_UNIT)
    def test_boot_blocks_partial_maintenance(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);atomic_json(path/'peer-change.json',{'phase':'APPLY'})
            with patch.object(live,'STATE',path),patch.object(live,'spec') as s:
                with self.assertRaisesRegex(p.Stop,'PEER_CHANGE_INCOMPLETE'):live.boot_check()
                s.assert_not_called()
            with patch.object(guard,'STATE',path),patch.object(guard,'environment') as env:
                with self.assertRaisesRegex(p.Stop,'PEER_CHANGE_INCOMPLETE'):guard.apply_or_verify(spec(),True)
                env.assert_not_called()
    def test_own_table_replacement_batch(self):
        s=spec();cmds=json.loads(pc.replacement_batch(s,True))['nftables']
        self.assertEqual(cmds[0],{'delete':{'table':{'family':'inet','name':fw.TABLE}}})
        self.assertEqual(cmds[1:],json.loads(fw.batch(s))['nftables'])
        self.assertEqual(json.loads(pc.replacement_batch(s,False)),json.loads(fw.batch(s)))
    def test_unknown_firewall_no_writes(self):
        s=spec();t=dc.replace(s,peer_port=8443 if s.peer_port!=8443 else 9443)
        with patch.object(fw,'observe',return_value=('CLEAN',[],fw.model(s)[:-1])),patch.object(p,'run') as command:
            with self.assertRaisesRegex(p.Stop,'CHANGE_UNKNOWN_FIREWALL'):pc.switch_firewall(s,t,t)
            command.assert_not_called()
    def test_bind_restricted_role(self):
        with self.assertRaises(ValueError):dc.replace(spec(),bind_ipv4=True)
        with self.assertRaises(ValueError):dc.replace(spec('EGRESS'),managed_ipv4=True)


class Address(unittest.TestCase):
    def setUp(self):self.s=dc.replace(spec('EGRESS'),address='8.8.8.8',peer_iface='eth7',traffic_iface='eth7',bind_ipv4=True,managed_ipv4=True)
    def rows(self,ips=(),other=False):
        return json.dumps([{'ifname':'eth7','addr_info':[] if other else [{'family':'inet','local':v,'prefixlen':n,'scope':'global'} for v,n in ips]},
                           {'ifname':'eth8','addr_info':[{'family':'inet','local':v,'prefixlen':n,'scope':'global'} for v,n in ips] if other else []}])
    def test_configured_no_write(self):
        with patch.object(p,'text',return_value=self.rows([('8.8.8.8',24)])),patch.object(p,'run') as run:
            self.assertFalse(extra.ensure(self.s,allow_add=True));run.assert_not_called()
    def test_add_only_confirmed_routed_address(self):
        with patch.object(p,'text',side_effect=[self.rows(),self.rows([('8.8.8.8',32)])]),patch.object(p,'run') as run:
            self.assertTrue(extra.ensure(self.s,allow_add=True))
            run.assert_called_once_with([extra.IP,'-4','address','add','8.8.8.8/32','dev','eth7','noprefixroute'])
    def test_not_configured_stop(self):
        with patch.object(p,'text',return_value=self.rows()),patch.object(p,'run') as run:
            with self.assertRaisesRegex(p.Stop,'EXTRA_IPV4_NOT_CONFIGURED'):extra.ensure(self.s)
            run.assert_not_called()
    def test_wrong_interface_stop(self):
        with patch.object(p,'text',return_value=self.rows([('8.8.8.8',32)],True)),patch.object(p,'run') as run:
            with self.assertRaisesRegex(p.Stop,'ASSIGNMENT_CONFLICT'):extra.ensure(self.s,allow_add=True)
            run.assert_not_called()
    def test_rollback_removes_only_known_32(self):
        with patch.object(p,'text',side_effect=[self.rows([('8.8.8.8',32)]),self.rows()]),patch.object(p,'run') as run:
            extra.remove_added(self.s);run.assert_called_once_with([extra.IP,'-4','address','del','8.8.8.8/32','dev','eth7'])
    def test_rollback_never_remove_existing_prefix(self):
        with patch.object(p,'text',return_value=self.rows([('8.8.8.8',24)])),patch.object(p,'run') as run:
            with self.assertRaisesRegex(p.Stop,'ROLLBACK_CONFLICT'):extra.remove_added(self.s)
            run.assert_not_called()
    def test_source_routes_not_wrong_interface(self):
        with patch.object(p,'text',side_effect=[self.rows([('8.8.8.8',32)]),json.dumps([{'dev':'eth8'}])]):
            with self.assertRaisesRegex(p.Stop,'SOURCE_ROUTE_REVIEW'):extra.source_routes(self.s)


class Maintenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.InstalledRecovery.setUpClass.__func__(cls)
    def fixture(self,role='EDGE'):
        s,st,verify=fixtures.InstalledRecovery.fixture(self,role)
        # Real local staged and installed files. Only a synthetic receipt is
        # supplied because install_files intentionally does not touch nft.
        atomic_json(a.STATE/'firewall-observed.json',pc.receipt(s))
        if role=='EDGE':
            doc=read_json(a.STATE/'profile-state.json');m=decode(doc['current'])
            m,_=m.create('test1');m,_=m.create('test2')
            doc={'schema':1,'current':encode(m),'pending':None}
            atomic_json(a.STATE/'profile-state.json',doc)
            cfg=pc.model_config(s,doc);atomic_json(a.CONF/'config.json',cfg)
            atomic_json(a.REC,dict(read_json(a.REC),config_sha256=p.sha(p.canonical_json(cfg))))
        old=pc.snapshot(s)
        if role=='EDGE':
            m=decode(old['state']['current']);new_peer=dc.replace(m.peer,address='8.8.4.4',port=9443,credential=str(uuid.uuid4()))
            new=pc.edge_candidate(old,new_peer,s.peer_iface)
        else:
            new=pc.egress_candidate(old,'8.8.4.4',False)
        return s,old,new,verify
    def test_real_candidate_config_and_links(self):
        s,old,new,_=self.fixture();m=decode(old['state']['current']);n=decode(new['state']['current'])
        self.assertEqual(m.local,n.local);self.assertEqual(m.profiles,n.profiles)
        self.assertEqual([profile_link(m,q) for q in m.profiles],[profile_link(n,q) for q in n.profiles])
        self.assertEqual(new['config']['inbounds'][0]['streamSettings']['realitySettings']['target'],'8.8.4.4:9443')
        limits=new['config']['inbounds'][0]['streamSettings']['realitySettings']
        for key in ('limitFallbackUpload','limitFallbackDownload'):
            self.assertEqual(limits[key],{'afterBytes':1048576,'bytesPerSec':131072,'burstBytesPerSec':524288})
        pc.validate_config(new['config'])
    def test_real_egress_bound_config(self):
        s,old,new,_=self.fixture('EGRESS');t=pc.validate_snapshot(new)
        self.assertTrue(t.bind_ipv4);self.assertEqual(new['config']['inbounds'][0]['listen'],t.address)
        self.assertEqual(new['config']['outbounds'][1]['sendThrough'],t.address)
        self.assertEqual(old['state']['credential'],new['state']['credential'])
        self.assertEqual(dc.replace(Local(**old['state']['local']),address=t.address),Local(**new['state']['local']))
        self.assertIn(fw.payload('ip','daddr',t.address),next(o['expr'] for k,o in fw.model(t) if k=='rule' and o['chain']=='kit_in'))
        pc.validate_config(new['config'])
    def test_unknown_scope_rejected(self):
        s,old,new,_=self.fixture();m=decode(new['state']['current']);m,_=m.create('forbidden')
        bad=pc.candidate(old,NodeSpec(**new['node']),{'schema':1,'current':encode(m),'pending':None})
        with self.assertRaisesRegex(p.Stop,'CHANGE_SCOPE_DRIFT'):pc.validate_transition({'schema':1,'phase':'APPLY','old':old,'new':bad,'add_new':False})
    @contextlib.contextmanager
    def operations(self,s,old,new,verify, *, fail=False):
        t=pc.validate_snapshot(new); rows=fw.model(s); active=True; history=[]
        def observe(**kw):return ('CLEAN',[],copy.deepcopy(rows))
        def command(args,**kw):
            nonlocal rows
            if args[0]==fw.NFT and '-c' not in args:
                data=json.loads(kw['input'])['nftables']
                self.assertFalse(active,'nft mutation while Xray active')
                self.assertEqual(read_json(pc.marker())['phase'],'APPLY')
                rows=[next(iter(x.get('add',x.get('create')).items())) for x in data if 'delete' not in x]
                history.append('nft')
            return b''
        def ctl(*args):
            nonlocal active
            if args[:2]==('stop',a.UNIT):active=False;history.append('stop')
            if args[:2]==('start',a.UNIT):
                self.assertEqual(read_json(pc.marker())['phase'],'VERIFY')
                desired=NodeSpec(**read_json(a.STATE/'node.json'));fw.verify_owned(desired,rows)
                self.assertEqual(pc.snapshot(desired),new if desired==t else old)
                active=True;history.append('start')
            if args[:2]==('show',a.UNIT):
                if 'MainPID' in args:return '123' if active else '0'
                return 'active' if active else 'inactive'
            return ''
        def wait(desired):
            self.assertTrue(active);verify.return_value=desired;return desired
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(fw,'observe',side_effect=observe))
            stack.enter_context(patch.object(fw,'check_route'))
            stack.enter_context(patch.object(p,'run',side_effect=command))
            stack.enter_context(patch.object(a,'sysctl',side_effect=ctl))
            stack.enter_context(patch.object(a,'listen_free',side_effect=lambda s:not active))
            stack.enter_context(patch.object(a,'wait_runtime',side_effect=wait))
            stack.enter_context(patch.object(a,'verify',side_effect=lambda:NodeSpec(**read_json(a.STATE/'node.json'))))
            stack.enter_context(patch.object(pc,'validate_config'))
            stack.enter_context(patch.object(pc,'preflight_peer'))
            stack.enter_context(patch.object(extra,'location',return_value=32))
            stack.enter_context(patch.object(extra,'ensure'))
            stack.enter_context(patch.object(extra,'source_routes'))
            stack.enter_context(patch.object(pc,'after_change',side_effect=p.Stop('INJECTED_DATA_PLANE') if fail else None))
            yield history, lambda: rows
    def test_commit_and_historical_stage_preserved(self):
        s,old,new,verify=self.fixture();stage=(a.STAGE/'stage.json').read_bytes();traffic=(a.STATE/'traffic/traffic.json').read_bytes()
        with self.operations(s,old,new,verify) as (history,rows):
            t=pc.apply_change(old,new);self.assertEqual(pc.snapshot(t),new)
            self.assertEqual(history,['stop','nft','start']);fw.verify_owned(t,rows())
        self.assertFalse(pc.marker().exists());self.assertEqual((a.STAGE/'stage.json').read_bytes(),stage);self.assertEqual((a.STATE/'traffic/traffic.json').read_bytes(),traffic)
        self.assertEqual(r.inspect()[0],t)
    def test_rollback_on_failed_data_plane(self):
        s,old,new,verify=self.fixture()
        with self.operations(s,old,new,verify,fail=True) as (history,rows):
            with self.assertRaisesRegex(p.Stop,'PEER_CHANGE_ROLLED_BACK'):pc.apply_change(old,new)
            self.assertEqual(history,['stop','nft','start','stop','nft','start'])
            self.assertEqual(pc.snapshot(s),old);fw.verify_owned(s,rows())
        self.assertFalse(pc.marker().exists());self.assertEqual(r.inspect()[0],s)
    def test_interrupted_file_set_can_rollback(self):
        s,old,new,verify=self.fixture()
        atomic_json(pc.marker(),{'schema':1,'phase':'APPLY','old':old,'new':new,'add_new':False})
        atomic_json(a.STATE/'node.json',new['node']);atomic_json(a.CONF/'config.json',new['config'])
        with self.operations(s,old,new,verify) as (history,rows):
            pc.rollback();self.assertEqual(pc.snapshot(s),old);fw.verify_owned(s,rows())
        self.assertFalse(pc.marker().exists())
    def test_unknown_file_preserved(self):
        s,old,new,verify=self.fixture();atomic_json(pc.marker(),{'schema':1,'phase':'APPLY','old':old,'new':new,'add_new':False})
        atomic_json(a.CONF/'config.json',{'unknown':True});raw=(a.CONF/'config.json').read_bytes()
        with self.operations(s,old,new,verify) as (history,rows):
            with self.assertRaisesRegex(p.Stop,'PEER_CHANGE_RECOVERY_REVIEW'):pc.rollback()
            self.assertEqual(history,['stop'])
        self.assertTrue(pc.marker().exists());self.assertEqual((a.CONF/'config.json').read_bytes(),raw)
    def test_peer_preflight_failure_has_no_durable_mutation(self):
        s,old,new,verify=self.fixture()
        with self.operations(s,old,new,verify) as (history,rows),patch.object(pc,'preflight_peer',side_effect=p.Stop('INJECTED_UNREACHABLE')):
            with self.assertRaisesRegex(p.Stop,'INJECTED_UNREACHABLE'):pc.apply_change(old,new)
            self.assertFalse(history);self.assertEqual(pc.snapshot(s),old)
        self.assertFalse(pc.marker().exists())

from deployment import NodeSpec

class MoreMaintenance(Maintenance):
    # Only new cases here; inherited tests intentionally excluded below via load_tests.
    def test_egress_change_commit_and_export(self):
        s,old,new,verify=self.fixture('EGRESS');stage=(a.STAGE/'stage.json').read_bytes();traffic=(a.STATE/'traffic/traffic.json').read_bytes()
        original=pc.envelope(s,old['state']);r.publish_peer(r.PEER,original)
        t=pc.validate_snapshot(new)
        with self.operations(s,old,new,verify) as (history,rows):
            self.assertEqual(pc.change_ipv4(s,t.address,False,r.PEER),t)
            self.assertEqual(pc.snapshot(t),new);fw.verify_owned(t,rows())
            self.assertEqual(history,['stop','nft','start'])
        self.assertEqual(r.inspect()[2],pc.envelope(t,new['state']))
        self.assertEqual(p.read_peer_transfer(r.PEER)[0],pc.envelope(t,new['state']))
        self.assertFalse((r.PEER.parent/'.kit-peer-export-backups').exists())
        self.assertFalse(pc.marker().exists());self.assertEqual((a.STAGE/'stage.json').read_bytes(),stage);self.assertEqual((a.STATE/'traffic/traffic.json').read_bytes(),traffic)
    def test_egress_managed_add_rollback(self):
        s,old,new,verify=self.fixture('EGRESS')
        new=pc.egress_candidate(old,'8.8.4.4',True);t=pc.validate_snapshot(new)
        with self.operations(s,old,new,verify,fail=True) as (history,rows),patch.object(extra,'location',return_value=None),patch.object(extra,'ensure') as ensure,patch.object(extra,'remove_added') as remove:
            with self.assertRaisesRegex(p.Stop,'PEER_CHANGE_ROLLED_BACK'):pc.apply_change(old,new,add_new=True)
            ensure.assert_called_once_with(t,allow_add=True);remove.assert_called_once_with(t)
            self.assertEqual(pc.snapshot(s),old);fw.verify_owned(s,rows())
        self.assertFalse(pc.marker().exists())
    def test_egress_export_failure_keeps_committed_state(self):
        s,old,new,verify=self.fixture('EGRESS');t=pc.validate_snapshot(new)
        with self.operations(s,old,new,verify) as (history,rows),patch.object(r,'publish_peer',side_effect=p.Stop('INJECTED_EXPORT')):
            with self.assertRaisesRegex(p.Stop,'PEER_EXPORT_RETRY_ONLY'):pc.change_ipv4(s,t.address,False,r.PEER)
            self.assertEqual(pc.snapshot(t),new);fw.verify_owned(t,rows())
        self.assertFalse(pc.marker().exists());self.assertEqual(r.inspect()[0],t)
    def test_edge_preserves_alternate_listen_port(self):
        s,old,new,verify=self.fixture();t=pc.validate_snapshot(new);m=decode(new['state']['current'])
        d={'schema':1,'edge_address':s.address,'edge_port':8443 if s.listen_port!=8443 else 443,'peer':dc.asdict(m.peer)}
        atomic_json(r.PEER,d)
        with self.operations(s,old,new,verify) as (history,rows),patch.object(p,'text',return_value=json.dumps([{'dev':t.peer_iface}])):
            pc.replace_peer(s,r.PEER)
            self.assertEqual(pc.snapshot(t),new);self.assertEqual(t.listen_port,s.listen_port)
        self.assertFalse(pc.marker().exists())
    def test_repeated_switch_preserves_original_client_identity(self):
        s,old,new,verify=self.fixture();m=decode(old['state']['current'])
        t=pc.validate_snapshot(new);n=decode(new['state']['current'])
        later=pc.edge_candidate(new,dc.replace(n.peer,address='1.0.0.1'),n.peer and t.peer_iface)
        q=decode(later['state']['current'])
        self.assertEqual([profile_link(m,k) for k in m.profiles],[profile_link(q,k) for k in q.profiles])
    def test_new_peer_sni_mismatch_stops(self):
        s,old,new,verify=self.fixture();m=decode(new['state']['current'])
        with self.assertRaisesRegex(p.Stop,'PEER_TARGET_SNI_MISMATCH'):pc.edge_candidate(old,dc.replace(m.peer,server_name='example.net'),s.peer_iface)


def load_tests(loader,tests,pattern):
    # Explicit classes avoid running inherited cases twice.
    suite=unittest.TestSuite()
    for cls in (Models,Address,Maintenance):suite.addTests(loader.loadTestsFromTestCase(cls))
    for name in sorted(MoreMaintenance.__dict__):
        if name.startswith('test_'):suite.addTest(MoreMaintenance(name))
    return suite
