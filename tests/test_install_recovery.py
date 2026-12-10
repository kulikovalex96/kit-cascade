"""RC3 recovery tests. Real files/stage/Xray generation, mocked running kernel/systemd."""
import contextlib
import dataclasses
import io
import json
import os
import secrets
import uuid
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import installer_apply as a
import installer_prepare as p
import installer_guided as g
import installer_recovery as r
from local_state import atomic_json, read_json
from test_installer_prepare import req
from test_guided import args


class PeerPublication(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root/'peer-for-edge.json'
        # Synthetic credentials generated for each test; public DNS IPs are inert fixtures.
        self.d = {'schema':1,'edge_address':'8.8.8.8','edge_port':443,'peer':{'address':'9.9.9.9','port':443,'server_name':'deb.debian.org','password':secrets.token_urlsafe(32),'short_id':secrets.token_hex(8),'credential':str(uuid.uuid4())}}
    def test_create_and_mode(self):
        self.assertEqual(r.publish_peer(self.path,self.d),'CREATED')
        self.assertEqual(p.read_peer_transfer(self.path)[0],self.d)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.path.stat().st_nlink,1)
    def test_idempotent(self):
        r.publish_peer(self.path,self.d); before=self.path.stat()
        self.assertEqual(r.publish_peer(self.path,self.d),'UNCHANGED')
        self.assertEqual(self.path.stat().st_ino,before.st_ino)
        self.assertEqual(self.path.stat().st_mtime_ns,before.st_mtime_ns)
    def test_replace_valid_and_preserve_exact_old(self):
        raw=json.dumps(self.d,indent=2).encode();p.write_new(self.path,raw)
        new=dict(self.d,edge_port=8443)
        self.assertEqual(r.publish_peer(self.path,new),'REPLACED_BACKUP_RETAINED')
        b=self.root/'.kit-peer-export-backups'/(p.sha(raw)+'.json')
        self.assertEqual(b.read_bytes(),raw);self.assertEqual(b.stat().st_mode&0o777,0o600)
        self.assertEqual(p.read_peer_transfer(self.path)[0],new)
    def test_invalid_prior_never_replaced(self):
        p.write_new(self.path,b'{}')
        with self.assertRaises(p.Stop):r.publish_peer(self.path,self.d)
        self.assertEqual(self.path.read_bytes(),b'{}')
    def test_symlink_refused(self):
        dest=self.root/'target';p.write_new(dest,b'original');self.path.symlink_to(dest)
        with self.assertRaises(OSError):r.publish_peer(self.path,self.d)
        self.assertEqual(dest.read_bytes(),b'original')
    def test_hardlink_refused(self):
        dest=self.root/'target';p.write_new(dest,p.canonical_json(self.d));os.link(dest,self.path)
        with self.assertRaises(p.Stop):r.publish_peer(self.path,self.d)
    def test_bad_mode_refused(self):
        p.write_new(self.path,p.canonical_json(self.d),0o644)
        with self.assertRaises(p.Stop):r.publish_peer(self.path,self.d)
    def test_bad_backup_preserves_old(self):
        r.publish_peer(self.path,self.d);raw=self.path.read_bytes();b=self.root/'.kit-peer-export-backups';b.mkdir(mode=0o700)
        p.write_new(b/(p.sha(raw)+'.json'),b'wrong')
        with self.assertRaisesRegex(p.Stop,'PEER_BACKUP_DRIFT'):r.publish_peer(self.path,dict(self.d,edge_port=8443))
        self.assertEqual(self.path.read_bytes(),raw)
    def test_new_publication_collision_preserves_existing(self):
        p.write_new(self.path,b'old')
        with self.assertRaises(FileExistsError):r.durable_new(self.path,b'new')
        self.assertEqual(self.path.read_bytes(),b'old');self.assertEqual(list(self.root.iterdir()),[self.path])
    def test_smart_stale_valid_not_removed_at_configure(self):
        r.publish_peer(self.path,self.d);raw=self.path.read_bytes();v=args('EGRESS');v.smart=True
        with patch.object(g,'PEER',self.path):g.configure_args(v)
        self.assertEqual(self.path.read_bytes(),raw)


class InstalledRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.assets=p.asset_bytes(Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes())
    def fixture(self, role='EGRESS', status=r.ACCEPTED):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);root=Path(tmp.name)
        stage=root/'stage';stage.mkdir(mode=0o700);units=root/'units';units.mkdir()
        iface=next(x.name for x in Path('/sys/class/net').iterdir() if x.name!='lo')
        er=dataclasses.replace(req('EGRESS'),traffic_iface=iface)
        if role=='EGRESS':m=p.materialize(stage,er,901,self.assets)
        else:
            other=root/'other';other.mkdir(mode=0o700);p.materialize(other,er,901,self.assets)
            ed=dataclasses.replace(req('EDGE'),traffic_iface=iface)
            m=p.materialize(stage,ed,902,self.assets,p.load_peer(other/'private/peer-for-edge.json',ed))
        state=root/'state';s=a.NodeSpec(**m['spec']);stack=contextlib.ExitStack();self.addCleanup(stack.close)
        for n,v in [('STAGE',stage),('STATUS',stage/'prepare-status.json'),('ROOT',root/'opt'),('CONF',root/'conf'),('STATE',state),('SYS',units),('REC',state/'runtime.json'),('ENTRY',root/'cascade'),('TOOL',root/'kit-traffic')]:stack.enter_context(patch.object(a,n,v))
        stack.enter_context(patch.object(p,'STAGE',stage));stack.enter_context(patch.object(r,'PEER',root/'export.json'))
        a.install_files(s,m)
        st={'schema':1,'status':status,'activation_mode':'SEQUENTIAL_V1','peer_gate':'TARGET_ONLY_EDGE_PENDING' if role=='EGRESS' else 'AUTHENTICATED_PEER_HTTPS_PASS'};atomic_json(a.STATUS,st)
        verify=stack.enter_context(patch.object(r.live,'verify',return_value=s))
        return s,st,verify
    def test_verified_export_preserves_active_files(self):
        s,st,verify=self.fixture();original=(a.STATE/'egress-state.json').read_bytes();config=(a.CONF/'config.json').read_bytes()
        _,_,envelope=r.inspect()
        with patch.object(r,'choice',return_value='3'),patch.object(r.acceptance,'egress') as probe,patch.object(a,'sysctl') as ctl,contextlib.redirect_stdout(io.StringIO()) as out:r.menu()
        self.assertEqual(p.read_peer_transfer(r.PEER)[0],envelope);probe.assert_not_called();ctl.assert_not_called()
        self.assertEqual((a.STATE/'egress-state.json').read_bytes(),original);self.assertEqual((a.CONF/'config.json').read_bytes(),config);self.assertEqual(read_json(a.STATUS),st)
        for secret in envelope['peer'].values():
            if isinstance(secret,str) and len(secret)>15:self.assertNotIn(secret,out.getvalue())
    def test_pending_requires_acceptance_before_export(self):
        s,st,verify=self.fixture(status=r.ACTIVE)
        with patch.object(r,'choice',return_value='3'),patch.object(r.acceptance,'egress') as probe,patch.object(a,'sysctl') as ctl:r.menu()
        probe.assert_called_once();ctl.assert_not_called();self.assertEqual(read_json(a.STATUS)['status'],r.ACCEPTED);self.assertTrue(r.PEER.is_file())
    def test_pending_failure_preserves_state_and_no_stop_service(self):
        s,st,verify=self.fixture(status=r.ACTIVE)
        with patch.object(r,'choice',return_value='3'),patch.object(r.acceptance,'egress',side_effect=p.Stop('TEST_FAIL')),patch.object(a,'sysctl') as ctl:
            with self.assertRaisesRegex(p.Stop,'TEST_FAIL'):r.menu()
        ctl.assert_not_called();self.assertEqual(read_json(a.STATUS),st);self.assertFalse(r.PEER.exists())
    def test_reject_unknown_marker(self):
        self.fixture(status='APPLY_IN_PROGRESS')
        with self.assertRaisesRegex(p.Stop,'EXISTING_INSTALL_STATUS_REVIEW'):r.inspect()
    def test_reject_record_drift(self):
        self.fixture();rec=read_json(a.REC);rec['artifacts']['/unknown']='0'*64;atomic_json(a.REC,rec)
        with self.assertRaisesRegex(p.Stop,'EXISTING_RELEASE_PINS_MISMATCH'):r.inspect()
    def test_reject_tampered_stage_peer(self):
        self.fixture();(p.STAGE/'private/peer-for-edge.json').write_bytes(b'{}')
        with self.assertRaisesRegex(p.Stop,'STAGE_FILE_PIN'):r.inspect()
    def test_reject_live_state_drift(self):
        self.fixture();atomic_json(a.STATE/'egress-state.json',{'schema':1})
        with self.assertRaisesRegex(p.Stop,'EGRESS_STATE_DRIFT'):r.inspect()
    def test_reject_live_verification_failure(self):
        _,_,verify=self.fixture();verify.side_effect=p.Stop('XRAY_INACTIVE')
        with self.assertRaisesRegex(p.Stop,'XRAY_INACTIVE'):r.menu()
        self.assertFalse(r.PEER.exists())
    def test_cancel_address_change_has_no_writes(self):
        _,st,_=self.fixture()
        with patch.object(r,'choice',return_value='2'),patch.object(r,'ask',return_value=''),patch.object(a,'sysctl') as ctl,patch.object(r,'publish_peer') as publish:r.menu()
        ctl.assert_not_called();publish.assert_not_called();self.assertEqual(read_json(a.STATUS),st)
    def test_edge_local_only(self):
        s,st,_=self.fixture('EDGE')
        with patch.object(r,'choice',return_value='1'),patch.object(r.acceptance,'edge') as destructive,patch.object(a,'sysctl') as ctl:r.menu()
        destructive.assert_not_called();ctl.assert_not_called();self.assertEqual(read_json(a.STATUS),st);self.assertFalse(r.PEER.exists())
    def test_edge_pending_refused(self):
        self.fixture('EDGE',r.ACTIVE)
        with self.assertRaisesRegex(p.Stop,'EDGE_ACCEPTANCE_INCOMPLETE_REVIEW'):r.inspect()

class BootstrapDispatch(unittest.TestCase):
    def test_existing_autodetect_no_ip_prompt(self):
        import subprocess
        header=Path(__file__).resolve().parents[1]/'bootstrap.sh'
        q=subprocess.run(['bash','-c','source "$1"; existing_hint(){ return 0; }; parse_user_args(){ exit 93; }; args=(); choose_entry_args; printf "%s\\n" "${args[@]}"','_',str(header)],text=True,capture_output=True,timeout=10)
        self.assertEqual((q.returncode,q.stdout),(0,'existing\n'),q.stderr)
    def test_explicit_mode_does_not_bypass_legacy_gates(self):
        import subprocess
        header=Path(__file__).resolve().parents[1]/'bootstrap.sh'
        q=subprocess.run(['bash','-c','source "$1"; existing_hint(){ return 0; }; args=(); choose_entry_args edge; printf "%s\\n" "${args[@]}"','_',str(header)],text=True,capture_output=True,timeout=10)
        self.assertEqual((q.returncode,q.stdout),(0,'guided\n--role\nEDGE\n'),q.stderr)
