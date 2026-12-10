"""RC2: exact observed JSON shape, complete xt rules, bounded TCP probe."""
import contextlib,copy,io,json,socket,threading,time,unittest
from unittest.mock import patch
import firewall_coexist as fw
import installer_prepare as prep
import port_probe as probe
from test_coexist import tailscale
from test_bootstrap import shell

PR='-A PREROUTING -m conntrack --ctstate RELATED,ESTABLISHED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000'
OUT='-A OUTPUT -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000'
POL='\n'.join('-P '+n+' ACCEPT' for n in fw.BUILTIN['mangle'])
SAVED=POL+'\n'+PR+'\n'+OUT

def observed(f):
    # Exact expression shape from the supplied VPS transcript (counters/handles irrelevant).
    return [('rule',{'family':f,'table':'mangle','chain':n,'expr':[
        {'xt':{'type':'match','name':'conntrack'}},mid,{'counter':{'packets':2036,'bytes':231514}},
        {'xt':{'type':'target','name':'CONNMARK'}}]}) for n,mid in (
        ('PREROUTING',{'xt':{'type':'match','name':'connmark'}}),
        ('OUTPUT',{'match':{'op':'!=','left':{'&':[{'meta':{'key':'mark'}},16711680]},'right':0}}))]

class Connmark(unittest.TestCase):
    def setUp(self):self.rows=tailscale()+tailscale('ip6')+observed('ip')+observed('ip6');self.details={(f,c) for f in ('ip','ip6') for c in fw.MANGLE_CHAINS}
    def test_exact_upstream(self):self.assertEqual(fw.connmark_iptables(SAVED),fw.MANGLE_CHAINS)
    def test_state_and_mask_order(self):self.assertEqual(fw.connmark_iptables(SAVED.replace('RELATED,ESTABLISHED','ESTABLISHED,RELATED').replace('--nfmask 0xff0000 --ctmask 0xff0000','--ctmask 16711680 --nfmask 16711680')),fw.MANGLE_CHAINS)
    def test_exact_vps_json_with_complete_fixture(self):self.assertEqual(fw.foreign_model(self.rows,True,self.details)[0],'COEXISTENCE_TAILSCALE')
    def test_opaque_json_alone_fails(self):
        with self.assertRaisesRegex(prep.Stop,'DETAILS_REQUIRED'):fw.foreign_model(self.rows,True)
    def test_hidden_args_reject(self):
        for bad in (SAVED.replace('--ctmask 0xff0000','--ctmask 0xffffffff'),SAVED.replace('--ctstate NEW','--ctstate ESTABLISHED'),SAVED.replace('--save-mark','--restore-mark'),SAVED.replace('! --mark','--mark'),SAVED.replace('--nfmask 0xff0000','--nfmask 0xff'),SAVED.replace('0x0/','0x1/'),SAVED+'\n'+PR,SAVED+'\n-A OUTPUT -j ACCEPT',SAVED.replace('-P OUTPUT ACCEPT','-P OUTPUT DROP'),SAVED.replace('--ctstate NEW','--ctstate NEW,NEW')):
            with self.subTest(bad=bad),self.assertRaises(prep.Stop):fw.connmark_iptables(bad)
    def test_other_mangle_reject(self):
        rows=copy.deepcopy(self.rows);rows[-1][1]['expr'][-1]={'xt':{'type':'target','name':'MARK'}}
        with self.assertRaisesRegex(prep.Stop,'CONNMARK_SHAPE'):fw.foreign_model(rows,True,self.details)
    def test_duplicate_reject(self):
        with self.assertRaisesRegex(prep.Stop,'DUPLICATE'):fw.foreign_model(self.rows+observed('ip'),True,self.details)
    def test_view_mismatch(self):
        with self.assertRaises(prep.Stop):fw.foreign_model(self.rows,True,{('ip','OUTPUT')})
        with self.assertRaisesRegex(prep.Stop,'VIEW_MISMATCH'):fw.foreign_model(tailscale(),True,self.details)
    def test_diagnostics_no_values(self):
        rows=copy.deepcopy(self.rows);rows[-1][1]['expr'].append({'secret-token':'SECRET'})
        buf=io.StringIO()
        with contextlib.redirect_stderr(buf),self.assertRaises(prep.Stop):fw.foreign_model(rows,True,self.details)
        self.assertIn('family=ip6 table=mangle chain=OUTPUT',buf.getvalue());self.assertNotIn('SECRET',buf.getvalue());self.assertNotIn('secret-token',buf.getvalue())
    def test_inactive_ts(self):
        with self.assertRaises(prep.Stop):fw.foreign_model(self.rows,False,self.details)

    def test_observe_both_views_and_snapshot(self):
        raw=json.dumps({'nftables':[{k:o} for k,o in self.rows]})
        prefs=json.dumps({'RouteAll':False,'ExitNodeID':'','ExitNodeIP':'','AdvertiseRoutes':None})
        inactive={'LoadState':'not-found','ActiveState':'inactive','UnitFileState':''}
        active={'LoadState':'loaded','ActiveState':'active','UnitFileState':'enabled'}
        def props(unit):return active if unit==fw.TS else inactive
        calls=[]
        def text(args):
            calls.append(tuple(args))
            if args[0]=='/usr/bin/tailscale':return prefs
            if args[0].endswith('legacy-save'):return ''
            if args[-1]=='--version':return 'iptables v1.8.10 (nf_tables)'
            if args[-1]=='-S':return SAVED
            if args[0]==fw.NFT:return raw
            raise AssertionError(args)
        with patch.object(prep,'unit_props',side_effect=props),patch.object(prep,'text',side_effect=text),patch.object(fw.Path,'read_text',return_value='0'):
            self.assertEqual(fw.observe()[0],'COEXISTENCE_TAILSCALE')
        self.assertIn(('/usr/sbin/iptables','-t','mangle','-S'),calls)
        self.assertIn(('/usr/sbin/ip6tables','-t','mangle','-S'),calls)
        self.assertEqual(calls.count((fw.NFT,'-j','list','ruleset')),2)
        self.assertTrue(all(c[-1] in ('prefs','-S','--version','ruleset') or c[0].endswith('legacy-save') for c in calls))

    def test_hidden_mask_diagnostic(self):
        buf=io.StringIO()
        with contextlib.redirect_stderr(buf),self.assertRaises(prep.Stop):fw.connmark_iptables(SAVED.replace('--save-mark','--restore-mark'),'ip6')
        self.assertIn('family=ip6 table=mangle chain=OUTPUT',buf.getvalue())
        self.assertNotIn('0xff0000',buf.getvalue())

class Port(unittest.TestCase):
    def test_public(self):
        self.assertEqual(probe.public('8.8.8.8'),'8.8.8.8')
        for a in ('127.0.0.1','10.0.0.1','224.1.1.1','junk','100.64.1.1'):
            with self.subTest(a=a),self.assertRaises(prep.Stop):probe.public(a)
    def test_local_actual_socket_success(self):
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        ready=threading.Event();errors=[]
        def log(*a,**k):
            if str(a[0]).startswith('PORT_LISTENER_READY'):ready.set()
        def server():
            try:probe.listener('127.0.0.1','127.0.0.1',port=port,duration=3)
            except BaseException as e:errors.append(e)
        with patch('builtins.print',side_effect=log):
            t=threading.Thread(target=server);t.start()
            try:
                self.assertTrue(ready.wait(2));probe.connect('127.0.0.1','127.0.0.1',port=port)
            finally:t.join(4)
        self.assertFalse(t.is_alive());self.assertEqual(errors,[])
        with socket.socket() as check:check.bind(('127.0.0.1',port))
    def test_timeout_and_close(self):
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        with self.assertRaisesRegex(prep.Stop,'NO_EXPECTED_CONNECTION'):probe.listener('127.0.0.1',None,port=port,duration=.05)
        with socket.socket() as check:check.bind(('127.0.0.1',port))
    def test_busy_port(self):
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1',0));reserve.listen(1);port=reserve.getsockname()[1]
            with self.assertRaisesRegex(prep.Stop,'BIND_FAILED'):probe.listener('127.0.0.1',None,port=port,duration=.05)
    def test_wrong_reply(self):
        with socket.socket() as srv:
            srv.bind(('127.0.0.1',0));srv.listen(1);srv.settimeout(3);port=srv.getsockname()[1]
            def serve():
                c,_=srv.accept()
                with c:c.sendall(b'WRONG')
            t=threading.Thread(target=serve);t.start()
            try:
                with self.assertRaisesRegex(prep.Stop,'UNEXPECTED_REPLY'):probe.connect('127.0.0.1','127.0.0.1',port=port)
            finally:t.join(4)
    def test_wrong_source_rejected(self):
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        ready=threading.Event();errors=[]
        def log(*a,**k):
            if str(a[0]).startswith('PORT_LISTENER_READY'):ready.set()
        def server():
            try:probe.listener('127.0.0.1','127.0.0.2',port=port,duration=.3)
            except BaseException as e:errors.append(e)
        with patch('builtins.print',side_effect=log):
            t=threading.Thread(target=server);t.start()
            try:
                self.assertTrue(ready.wait(2))
                with self.assertRaises(prep.Stop):probe.connect('127.0.0.1','127.0.0.1',port=port)
            finally:t.join(3)
        self.assertEqual(len(errors),1);self.assertIn('NO_EXPECTED_CONNECTION',str(errors[0]))
    def test_bootstrap_arguments(self):
        for action,args in [('port-listen-egress',['8.8.8.8','9.9.9.9']),('port-connect-egress',['8.8.8.8','9.9.9.9']),('port-listen-edge',['9.9.9.9'])]:
            q=shell('args=(); parse_user_args "$@"; printf "%s\\n" "${args[@]}"',action,*args)
            self.assertEqual(q.returncode,0,q.stderr);self.assertEqual(q.stdout.splitlines(),[action,*args])
    def test_bootstrap_reject_same_ip(self):self.assertNotEqual(shell('args=(); parse_user_args "$@"','port-connect-egress','8.8.8.8','8.8.8.8').returncode,0)
