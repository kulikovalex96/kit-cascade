"""Real private files/stage and pinned RC1 sources; kernel/systemd mocked.
Run with KIT_XRAY_ARCHIVE and KIT_RC1_SOURCE pointing to verified R4 assets.
"""
import contextlib
import io
import os
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import version_upgrade as u
from local_state import atomic_json, read_json
from profile_journal import Journal, decode, encode
from cascade_model import profile_link
import test_install_recovery as fixtures


class VersionUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.InstalledRecovery.setUpClass.__func__(cls)
        with zipfile.ZipFile(os.environ['KIT_RC1_SOURCE']) as z:
            cls.old={n:z.read('src/'+n) for n in u.OLD}
        assert all(p.sha(cls.old[n])==h for n,h in u.OLD.items())

    def fixture(self,role='EDGE'):
        s,st,verify=fixtures.InstalledRecovery.fixture(self,role)
        self.s=s
        if role=='EDGE':
            doc=Journal(a.STATE).load();model=decode(doc['current'])
            model,_=model.create('synthetic one');model,_=model.create('synthetic two')
            doc['current']=encode(model);atomic_json(a.STATE/'profile-state.json',doc)
            from peer_change import model_config
            raw=p.canonical_json(model_config(s,doc));(a.CONF/'config.json').write_bytes(raw)
            d=read_json(a.REC);d['config_sha256']=p.sha(raw);atomic_json(a.REC,d)
        return s,st,verify

    def old_install(self,role='EDGE'):
        s,st,verify=self.fixture(role)
        old,new=u.pins(s)
        for n,q in u.paths().items():q.write_bytes(self.old[n])
        d=read_json(a.REC);d['artifacts']=old;atomic_json(a.REC,d)
        return s,st,verify

    def snapshot(self):
        s=self.s
        return (u.preserved(s),u.traffic(s),
                tuple(profile_link(decode(Journal(a.STATE).load()['current']),x)
                    for x in decode(Journal(a.STATE).load()['current']).profiles) if s.role=='EDGE' else ())

    def test_commit_edge_preserves_links_state_traffic_and_units(self):
        s,_,_=self.old_install();before=self.snapshot();old,new=u.pins(s)
        self.assertEqual(u.identify(s),'09-RC1')
        with patch.object(a,'sysctl') as ctl: u.upgrade(s)
        ctl.assert_not_called();self.assertEqual(self.snapshot(),before)
        self.assertEqual(u.identify(s),'V1.0');self.assertFalse(u.marker().exists())
        self.assertEqual(read_json(a.REC)['artifacts'],new)
        self.assertTrue(all(p.sha(q.read_bytes())==new[str(q)] for q in u.paths().values()))
        backup=list(a.STATE.glob('v10-upgrade-committed-*.json'));self.assertEqual(len(backup),1)
        self.assertEqual(backup[0].stat().st_mode&0o777,0o600)
        self.assertEqual(read_json(backup[0])['original_receipt']['artifacts'],old)

    def test_commit_egress_preserves_state_and_traffic(self):
        s,_,_=self.old_install('EGRESS');before=self.snapshot()
        with patch.object(a,'sysctl') as ctl:u.upgrade(s)
        ctl.assert_not_called();self.assertEqual(self.snapshot(),before);self.assertEqual(u.identify(s),'V1.0')

    def test_current_version_not_reapplied(self):
        s,_,_=self.fixture();before=self.snapshot()
        self.assertEqual(u.identify(s),'V1.0')
        with self.assertRaisesRegex(p.Stop,'UPDATE_SOURCE_VERSION'):u.upgrade(s)
        self.assertEqual(self.snapshot(),before);self.assertFalse(u.marker().exists())

    def test_unknown_receipt_rejected(self):
        s,_,_=self.old_install();d=read_json(a.REC);d['artifacts']['/unknown']='0'*64;atomic_json(a.REC,d)
        with self.assertRaisesRegex(p.Stop,'EXISTING_RELEASE_PINS_MISMATCH'):u.upgrade(s)
        self.assertFalse(u.marker().exists())

    def test_unknown_artifact_rejected_before_backup(self):
        s,_,_=self.old_install();q=u.paths()['cli_candidate.py'];q.write_bytes(b'unknown')
        with self.assertRaisesRegex(p.Stop,'UPDATE_UNKNOWN_ARTIFACT_DRIFT'):u.upgrade(s)
        self.assertEqual(q.read_bytes(),b'unknown');self.assertFalse(u.marker().exists())

    def test_partial_apply_rolls_back(self):
        s,_,_=self.old_install();before=self.snapshot();real=u.replace_owned;calls=[]
        def fail_second(q,*args):
            calls.append(q)
            if len(calls)==2:raise OSError('injected')
            return real(q,*args)
        with patch.object(u,'replace_owned',side_effect=fail_second), self.assertRaisesRegex(p.Stop,'UPDATE_FAILED_ROLLED_BACK'):
            u.upgrade(s)
        self.assertEqual(self.snapshot(),before);self.assertEqual(u.identify(s),'09-RC1');self.assertFalse(u.marker().exists())
        self.assertTrue(all(q.read_bytes()==self.old[n] for n,q in u.paths().items()))

    def test_explicit_recovery_after_interruption(self):
        s,_,_=self.old_install();before=self.snapshot();old,new=u.pins(s)
        atomic_json(u.marker(),u.backup_data(s,old))
        n='cli_candidate.py';q=u.paths()[n];q.write_bytes((a.SRC/n).read_bytes())
        u.rollback(s)
        self.assertEqual(self.snapshot(),before);self.assertEqual(u.identify(s),'09-RC1');self.assertFalse(u.marker().exists())
        self.assertTrue(all(q.read_bytes()==self.old[n] for n,q in u.paths().items()))

    def test_recovery_refuses_unknown_drift(self):
        s,_,_=self.old_install();old,_=u.pins(s);atomic_json(u.marker(),u.backup_data(s,old))
        q=u.paths()['cli_candidate.py'];q.write_bytes(b'unknown')
        with self.assertRaisesRegex(p.Stop,'UPDATE_UNKNOWN_ARTIFACT_DRIFT'):u.rollback(s)
        self.assertEqual(q.read_bytes(),b'unknown');self.assertTrue(u.marker().exists())

    def test_menu_cancel_old_version(self):
        s,_,_=self.old_install();before=self.snapshot()
        with patch.object(r,'ask',return_value='0'),patch.object(u,'upgrade') as apply,contextlib.redirect_stdout(io.StringIO()):r.menu()
        apply.assert_not_called();self.assertEqual(self.snapshot(),before);self.assertFalse(u.marker().exists())

    def test_menu_update_dispatch(self):
        self.old_install()
        with patch.object(r,'ask',return_value='1'),patch.object(u,'upgrade') as apply,contextlib.redirect_stdout(io.StringIO()):r.menu()
        apply.assert_called_once_with(self.s)

    def test_menu_pending_recovery_dispatch(self):
        s,_,_=self.old_install();old,_=u.pins(s);atomic_json(u.marker(),u.backup_data(s,old))
        with patch.object(r,'ask',return_value='1'),patch.object(u,'rollback') as restore,patch.object(u,'upgrade') as apply,contextlib.redirect_stdout(io.StringIO()):r.menu()
        restore.assert_called_once_with(s,recover_start=True);apply.assert_not_called()

    def test_profile_pending_refuses_update(self):
        s,_,_=self.old_install();j=Journal(a.STATE);old=decode(j.load()['current']);new,_=old.create('pending');j.begin(old,new)
        with self.assertRaisesRegex(p.Stop,'PROFILE_PENDING'):u.upgrade(s)
        self.assertFalse(u.marker().exists())

    def test_traffic_checkpoint_advances_not_reverted(self):
        s,_,_=self.old_install();before=u.traffic(s);real=u.traffic;calls=[]
        def advanced(s):
            if calls:
                q=a.STATE/'traffic/traffic.json';d=read_json(q);d['traffic']['rx']+=128;atomic_json(q,d)
            calls.append(1)
            return real(s)
        with patch.object(u,'traffic',side_effect=advanced):u.upgrade(s)
        self.assertEqual(u.traffic(s)[0],before[0]+128)

    def test_explicit_recovery_start_only_after_boot_check(self):
        s,_,verify=self.old_install();old,_=u.pins(s);atomic_json(u.marker(),u.backup_data(s,old))
        verify.side_effect=[p.Stop('XRAY_INACTIVE'),s]
        with patch.object(r.live,'boot_check',return_value=s) as boot,patch.object(a,'sysctl',side_effect=['failed','0','']) as ctl,patch.object(a,'listen_free',return_value=True),patch.object(a,'wait_runtime',return_value=s):
            u.rollback(s,recover_start=True)
        boot.assert_called_once_with();self.assertEqual(ctl.call_args_list[-1].args,('start',a.UNIT));self.assertFalse(u.marker().exists())

    def test_recovery_no_start_after_bad_boot(self):
        s,_,verify=self.old_install();old,_=u.pins(s);atomic_json(u.marker(),u.backup_data(s,old))
        verify.side_effect=p.Stop('XRAY_INACTIVE')
        with patch.object(r.live,'boot_check',side_effect=p.Stop('GUARD_NOT_READY')),patch.object(a,'sysctl') as ctl,self.assertRaisesRegex(p.Stop,'GUARD_NOT_READY'):
            u.rollback(s,recover_start=True)
        ctl.assert_not_called();self.assertTrue(u.marker().exists())

    def test_recovery_preserves_later_legitimate_profile_changes(self):
        s,_,_=self.old_install();old,new=u.pins(s);atomic_json(u.marker(),u.backup_data(s,old))
        for n,q in u.paths().items():q.write_bytes((a.SRC/n).read_bytes())
        d=read_json(a.REC);d['artifacts']=new;atomic_json(a.REC,d)
        j=Journal(a.STATE);doc=j.load();model=decode(doc['current']);model=model.revoke(0);doc['current']=encode(model);atomic_json(j.path,doc)
        from peer_change import model_config
        raw=p.canonical_json(model_config(s,doc));(a.CONF/'config.json').write_bytes(raw)
        d=read_json(a.REC);d['config_sha256']=p.sha(raw);atomic_json(a.REC,d)
        before=self.snapshot();u.rollback(s)
        self.assertEqual(self.snapshot(),before);self.assertEqual(read_json(a.REC)['config_sha256'],p.sha(raw))
