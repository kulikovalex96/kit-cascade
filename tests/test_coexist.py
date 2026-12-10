"""Synthetic management-only Tailscale and own nft table contract.
No test writes to host netfilter or changes systemd. The real VPS is a separate gate.
"""
import argparse,copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import firewall_coexist as fw
import installer_prepare as p
import live_guard as g
from test_installer_prepare import req
from test_bootstrap import shell


def tailscale(f='ip'):
    rows=[]
    for table,names in [('filter',['INPUT','OUTPUT','FORWARD','ts-input','ts-forward']),('nat',['PREROUTING','INPUT','OUTPUT','POSTROUTING','ts-postrouting']),('mangle',['PREROUTING','OUTPUT'])]:
        rows.append(('table',{'family':f,'name':table}))
        for n in names:
            chain={'family':f,'table':table,'name':n}
            if n in fw.BUILTIN[table]:
                hook,typ,prio=fw.BUILTIN[table][n];chain.update(hook=hook,type=typ,prio=prio,policy='accept')
            rows.append(('chain',chain))
    def rule(t,c,*expr):rows.append(('rule',{'family':f,'table':t,'chain':c,'expr':list(expr)}))
    counter={'counter':{'bytes':123,'packets':4}}
    for (t,c),target in fw.JUMPS.items():rule(t,c,counter,fw.jump(target))
    rule('filter','ts-input',fw.meta('iifname','tailscale0'),counter,fw.verdict('accept'))
    rule('filter','ts-input',fw.payload('udp','dport',41641),counter,fw.verdict('accept'))
    rule('filter','ts-forward',fw.meta('iifname','tailscale0'),counter,{'mangle':{'key':{'meta':{'key':'mark'}},'value':262144}})
    rule('filter','ts-forward',counter,fw.verdict('accept'))
    rule('nat','ts-postrouting',fw.meta('mark',262144),counter,{'masquerade':None})
    return rows

class Foreign(unittest.TestCase):
    def test_clean(self):self.assertEqual(fw.foreign_model([],False),('CLEAN',[]))
    def test_tailscale(self):self.assertEqual(fw.foreign_model(tailscale()+tailscale('ip6'),True)[0],'COEXISTENCE_TAILSCALE')
    def test_tailscale_inactive(self):
        with self.assertRaises(p.Stop):fw.foreign_model(tailscale(),False)
    def test_counter_drift_ignored(self):
        rows=tailscale();copyrows=copy.deepcopy(rows)
        for k,o in copyrows:
            o['handle']=77
            if k=='rule':
                for e in o['expr']:
                    if 'counter' in e:e['counter']['packets']+=99
        self.assertEqual(fw.foreign_model(rows,True),fw.foreign_model(copyrows,True))
    def test_foreign_output(self):
        rows=tailscale()+[('rule',{'family':'ip','table':'filter','chain':'OUTPUT','expr':[fw.verdict('accept')]})]
        with self.assertRaisesRegex(p.Stop,'FOREIGN_RULE_UNSUPPORTED'):fw.foreign_model(rows,True)
    def test_foreign_dnat(self):
        rows=tailscale();rows.append(('rule',{'family':'ip','table':'nat','chain':'ts-postrouting','expr':[{'dnat':{'addr':'1.1.1.1'}}]}))
        with self.assertRaisesRegex(p.Stop,'FOREIGN_TS_NAT_RULE'):fw.foreign_model(rows,True)
    def test_foreign_prerouting(self):
        rows=tailscale()+[('rule',{'family':'ip','table':'nat','chain':'PREROUTING','expr':[{'dnat':{'addr':'1.1.1.1'}}]})]
        with self.assertRaises(p.Stop):fw.foreign_model(rows,True)
    def test_unknown_hook(self):
        rows=tailscale();next(o for k,o in rows if k=='chain' and o['name']=='INPUT')['prio']=100
        with self.assertRaisesRegex(p.Stop,'FOREIGN_HOOK_OR_POLICY'):fw.foreign_model(rows,True)
    def test_foreign_drop_policy(self):
        rows=tailscale();next(o for k,o in rows if k=='chain' and o['name']=='OUTPUT')['policy']='drop'
        with self.assertRaises(p.Stop):fw.foreign_model(rows,True)
    def test_foreign_flowtable(self):
        rows=tailscale()+[('flowtable',{'family':'ip','table':'filter','name':'flow'})]
        with self.assertRaises(p.Stop):fw.foreign_model(rows,True)
    def test_table_collision(self):
        raw=json.dumps({'nftables':[{'table':{'family':'ip','name':fw.TABLE}}]})
        with self.assertRaisesRegex(p.Stop,'KIT_TABLE_NAME_COLLISION'):fw.partition(raw)
    def test_management_prefs(self):
        d={'RouteAll':False,'ExitNodeID':'','ExitNodeIP':'','AdvertiseRoutes':None,'Config':{'dummy':'not emitted'}}
        fw.management_prefs(d)
        for changes in ({'RouteAll':True},{'ExitNodeID':'test'},{'ExitNodeIP':'1.1.1.1'},{'AdvertiseRoutes':['0.0.0.0/0']},{'AppConnector':{'Advertise':True}},{'AutoExitNode':True}):
            with self.subTest(changes=changes),self.assertRaises(p.Stop):fw.management_prefs(dict(d,**changes))
    def test_missing_prefs(self):
        with self.assertRaisesRegex(p.Stop,'TAILSCALE_PREFS_FORMAT'):fw.management_prefs({})
    def test_uid_route_drift(self):
        s=req('EDGE').bind_uid(901)
        with patch.object(p,'text',side_effect=[json.dumps([{'dev':s.peer_iface}]),json.dumps([{'dev':'tailscale0'}])]):
            with self.assertRaisesRegex(p.Stop,'PEER_UID_ROUTE_DRIFT'):fw.check_route(s)
    def test_egress_default_route_drift(self):
        s=req('EGRESS').bind_uid(901)
        with patch.object(p,'text',side_effect=[json.dumps([{'dev':s.peer_iface}])]*2+[json.dumps([{'dev':'tailscale0'}])]):
            with self.assertRaisesRegex(p.Stop,'EGRESS_UID_ROUTE_DRIFT'):fw.check_route(s)

class Owned(unittest.TestCase):
    def test_single_atomic_batch(self):
        for role in ('EDGE','EGRESS'):
            s=req(role).bind_uid(901);cmds=json.loads(fw.batch(s))['nftables']
            self.assertEqual(cmds[0],{'create':{'table':{'family':'inet','name':fw.TABLE}}})
            self.assertTrue(all(set(c)=={'add'} for c in cmds[1:]))
            for c in cmds[1:]:
                o=next(iter(c['add'].values()));self.assertEqual(o['family'],'inet');self.assertEqual(o['table'],fw.TABLE)
    def test_edge_new_connection_only_peer(self):
        s=req('EDGE').bind_uid(901);rules=[o['expr'] for k,o in fw.model(s) if k=='rule' and o['chain']=='kit_out']
        self.assertEqual(rules,[ [fw.meta('nfproto','ipv6'),*fw.deny('output_denied')], [fw.ct('state','established'),fw.ct('direction','reply'),fw.payload('tcp','sport',s.listen_port),fw.verdict('return')], [fw.payload('ip','daddr',s.peer_address),fw.meta('oifname',s.peer_iface),fw.payload('tcp','dport',s.peer_port),fw.verdict('return')],fw.deny('output_denied')])
    def test_egress_ingress_only_peer(self):
        s=req('EGRESS').bind_uid(901);rules=[o['expr'] for k,o in fw.model(s) if k=='rule' and o['chain']=='kit_in']
        self.assertEqual(rules,[[fw.payload('ip','saddr',s.peer_address),fw.meta('iifname',s.peer_iface),fw.verdict('return')],fw.deny('ingress_denied')])
    def test_egress_output_interface_and_private_denials(self):
        s=req('EGRESS').bind_uid(901);rules=[o['expr'] for k,o in fw.model(s) if k=='rule' and o['chain']=='kit_out']
        self.assertEqual(rules[-2],[fw.meta('nfproto','ipv4'),fw.meta('oifname',s.traffic_iface),fw.verdict('return')]);self.assertEqual(rules[-1],fw.deny('output_denied'))
        self.assertEqual(len([r for r in rules if isinstance(r[0].get('match',{}).get('right'),dict) and 'prefix' in r[0]['match']['right']]),len(fw.PRIVATE))
    def test_parameter_drift(self):
        s=req('EDGE').bind_uid(901);rows=fw.model(s);next(o for k,o in rows if k=='rule' and o['chain']=='output')['expr'][0]['match']['right']=902
        with self.assertRaises(p.Stop):fw.verify_owned(s,rows)
    def test_implicit_protocol_equivalence(self):
        s=req('EGRESS').bind_uid(901);rows=fw.model(s)
        next(o for k,o in rows if k=='rule' and o['chain']=='input')['expr'].insert(0,fw.meta('l4proto','tcp'))
        next(o for k,o in rows if k=='rule' and o['chain']=='kit_in')['expr'].insert(0,fw.meta('nfproto','ipv4'))
        fw.verify_owned(s,rows)
    def test_ct_state_singleton_equivalence(self):
        s=req('EDGE').bind_uid(901);rows=fw.model(s)
        for k,o in rows:
            if k=='rule':
                for e in o['expr']:
                    if e==fw.ct('state','established'):e['match'].update(op='in',right={'set':['established']})
        fw.verify_owned(s,rows)
    def test_named_counter(self):
        raw=json.dumps({'nftables':[{'metainfo':{}},{'counter':{'family':'inet','table':fw.TABLE,'name':'output_denied','packets':7,'bytes':100}}]})
        with patch.object(p,'text',return_value=raw):self.assertEqual(fw.count('output_denied'),7)

class Transaction(unittest.TestCase):
    def setup(self):
        self.s=req('EGRESS').bind_uid(901);self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)
        self.mode='COEXISTENCE_TAILSCALE';self.foreign=fw.foreign_model(tailscale(),True)[1]
        self.initial=(self.mode,self.foreign,[]);self.final=(self.mode,self.foreign,fw.model(self.s))
    def test_success_and_verify(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',side_effect=[self.initial,self.initial,self.final,self.final]),patch.object(g,'text',side_effect=['inactive','0']),patch.object(fw,'syntax_check') as syntax,patch.object(g,'run') as command:
            g.apply_or_verify(self.s,True);g.apply_or_verify(self.s)
            syntax.assert_called_once_with(self.s);command.assert_called_once_with([fw.NFT,'-j','-f','-'],input=fw.batch(self.s))
            self.assertTrue((self.path/'firewall-observed.json').is_file());self.assertFalse((self.path/'firewall-intent.json').exists())
    def test_foreign_drift_retains_intent(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',side_effect=[self.initial,self.initial,(self.mode,[],fw.model(self.s))]),patch.object(g,'text',side_effect=['inactive','0']),patch.object(fw,'syntax_check'),patch.object(g,'run'):
            with self.assertRaisesRegex(p.Stop,'FOREIGN_FIREWALL_DRIFT_AFTER_APPLY'):g.apply_or_verify(self.s,True)
            self.assertTrue((self.path/'firewall-intent.json').exists());self.assertFalse((self.path/'firewall-observed.json').exists())
    def test_apply_error_no_replay(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',return_value=self.initial),patch.object(g,'text',side_effect=['inactive','0']),patch.object(fw,'syntax_check'),patch.object(g,'run',side_effect=p.Stop('INJECTED')) as command:
            with self.assertRaises(p.Stop):g.apply_or_verify(self.s,True)
            with self.assertRaisesRegex(p.Stop,'FIREWALL_INTENT_REVIEW'):g.apply_or_verify(self.s,True)
            self.assertEqual(command.call_count,1)
    def test_drift_before_apply_no_writes(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',side_effect=[self.initial,(self.mode,[],[])]),patch.object(g,'text',side_effect=['inactive','0']),patch.object(fw,'syntax_check'),patch.object(g,'run') as command:
            with self.assertRaisesRegex(p.Stop,'FIREWALL_BASELINE_DRIFT'):g.apply_or_verify(self.s,True)
            command.assert_not_called();self.assertFalse((self.path/'firewall-intent.json').exists())
    def test_restore_absent_owned_table_after_boot(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',side_effect=[self.initial,self.initial,self.final,self.initial,self.initial,self.final]),patch.object(g,'text',side_effect=['inactive','0','activating','0']),patch.object(fw,'syntax_check'),patch.object(g,'run') as command:
            g.apply_or_verify(self.s,True);g.apply_or_verify(self.s,True)
            self.assertEqual(command.call_count,2);self.assertFalse((self.path/'firewall-intent.json').exists())
    def test_semantic_mismatch_retains_intent(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',side_effect=[self.initial,self.initial,(self.mode,self.foreign,fw.model(self.s)[:-1])]),patch.object(g,'text',side_effect=['inactive','0']),patch.object(fw,'syntax_check'),patch.object(g,'run'):
            with self.assertRaisesRegex(p.Stop,'KIT_NFT_SEMANTIC_MISMATCH'):g.apply_or_verify(self.s,True)
            self.assertTrue((self.path/'firewall-intent.json').exists());self.assertFalse((self.path/'firewall-observed.json').exists())
    def test_verify_missing_table_does_not_apply(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',return_value=self.initial),patch.object(g,'run') as command:
            with self.assertRaisesRegex(p.Stop,'GUARD_NOT_READY'):g.apply_or_verify(self.s)
            command.assert_not_called()
    def test_running_xray_no_apply(self):
        self.setup()
        with patch.object(g,'STATE',self.path),patch.object(g,'environment',return_value=self.initial),patch.object(g,'text',side_effect=['active']),patch.object(g,'run') as command:
            with self.assertRaisesRegex(p.Stop,'XRAY_MUST_NOT_BE_RUNNING'):g.apply_or_verify(self.s,True)
            command.assert_not_called()

class ReadOnly(unittest.TestCase):
    def test_check_guided_never_applies(self):
        import installer_guided as guided
        v=argparse.Namespace(role='EGRESS',mode='online',bundle=None,manifest_sha256=None)
        r=req('EGRESS')
        with patch.object(guided.os,'geteuid',return_value=0),patch.object(guided,'configure_args'),patch.object(guided,'host_check',return_value=['curl']),patch.object(guided,'make_request',return_value=r),patch.object(fw,'observe',return_value=('COEXISTENCE_TAILSCALE',[],[])),patch.object(p,'candidate_uid',return_value=901),patch.object(fw,'check_route'),patch.object(fw,'syntax_check') as syntax,patch.object(guided,'dependencies') as deps,patch.object(p,'prepare') as prepare,patch.object(guided.apply,'apply') as apply:
            guided.check_guided(v);syntax.assert_called_once_with(r.bind_uid(901));deps.assert_not_called();prepare.assert_not_called();apply.assert_not_called()

class Interactive(unittest.TestCase):
    def test_prompt_addresses(self):
        q=shell("interactive_ips=(); prompt_addresses <<< $'bad\\n10.0.0.1\\n8.8.8.8\\n8.8.8.8\\n9.9.9.9'; printf '%s\\n' \"${interactive_ips[@]}\"")
        self.assertEqual(q.returncode,0,q.stderr);self.assertEqual(q.stdout,'8.8.8.8\n9.9.9.9\n');self.assertIn('должны различаться',q.stderr)
    def test_cancel(self):
        q=shell('prompt_addresses </dev/null');self.assertNotEqual(q.returncode,0);self.assertIn('INPUT_CANCELLED',q.stderr)
    def test_legacy_args(self):
        q=shell('args=(); parse_user_args egress 8.8.8.8 9.9.9.9 8443 443; printf "%s\\n" "${args[@]}"')
        self.assertEqual(q.returncode,0,q.stderr);self.assertEqual(q.stdout.splitlines(),['guided','--role','EGRESS','--address','8.8.8.8','--peer-address','9.9.9.9','--listen-port','8443','--peer-port','443'])
    def test_check_args(self):
        q=shell('args=(); parse_user_args check-egress 8.8.8.8 9.9.9.9; printf "%s\\n" "${args[@]}"')
        self.assertEqual(q.returncode,0,q.stderr);self.assertEqual(q.stdout.splitlines()[0],'check-guided')
    def test_edge_no_input(self):
        q=shell('args=(); parse_user_args edge; printf "%s\\n" "${args[@]}" </dev/null');self.assertEqual(q.returncode,0,q.stderr);self.assertEqual(q.stdout.splitlines(),['guided','--role','EDGE'])
    def test_invalid_args_stop(self):
        for args in ('egress 8.8.8.8 8.8.8.8','egress 10.0.0.1 9.9.9.9','egress 8.8.8.8 9.9.9.9 0 443','edge extra'):
            self.assertNotEqual(shell('args=(); parse_user_args '+args).returncode,0)

if __name__=='__main__':unittest.main()
