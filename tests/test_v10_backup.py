"""Portable recovery data tests. Real pinned assets, synthetic profiles; no VPS writes."""
import contextlib
import dataclasses as dc
import test_install_recovery as f
import copy
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import portable_backup as b
from profile_journal import Journal,decode
from cascade_model import profile_link
from traffic_state import Sample,Traffic
from traffic_linux import TrafficStore
from test_v10_upgrade import VersionUpgrade

class PortableBackup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):VersionUpgrade.setUpClass.__func__(cls)
    def fixture(self,role="EDGE"):
        req=f.req
        def public(role):
            base=req(role); edge="8.8.8.8"; egress="9.9.9.9"
            return dc.replace(base,address=edge if role=="EDGE" else egress,peer_address=egress if role=="EDGE" else edge)
        with patch.object(f,"req",side_effect=public):return VersionUpgrade.fixture(self,role)
    def saved(self,role='EDGE'):
        s,_,_=self.fixture(role)
        home=a.STATE.parent
        with contextlib.redirect_stdout(io.StringIO()):path=b.create(s,home)
        return s,path,b.load(path)
    def test_edge_preserves_links_and_state(self):
        s,path,d=self.saved();current=decode(Journal(a.STATE).load()['current']);restored=decode(d['state']['current'])
        self.assertEqual(current,restored);self.assertEqual([profile_link(current,x) for x in current.profiles],[profile_link(restored,x) for x in restored.profiles]);self.assertEqual(path.stat().st_mode&0o777,0o600)
        self.assertEqual(set(d['history']),b.history_names('EDGE'))
    def test_egress_roundtrip(self):
        s,path,d=self.saved('EGRESS');self.assertEqual(b.validate(d)[0],s)
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);self.assertEqual(b.build_stage(d,root,self.assets)[0],s)
    def test_edge_stage_rebuild(self):
        s,path,d=self.saved()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);self.assertEqual(b.build_stage(d,root,self.assets)[0],s)
    def test_bad_digest(self):
        _,path,_=self.saved();raw=path.read_bytes();path.write_bytes(raw.replace(b'V1.0',b'V2.0'))
        with self.assertRaisesRegex(p.Stop,'BACKUP_CHECKSUM'):b.load(path)
    def test_unknown_member(self):
        _,_,d=self.saved();d['history']['../../foreign']='x'
        with self.assertRaisesRegex(p.Stop,'BACKUP_HISTORY_SET'):b.validate(d)
    def test_wrong_assets(self):
        _,_,d=self.saved();assets=dict(self.assets,xray=b'other')
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaisesRegex(p.Stop,'BACKUP_RELEASE_ASSET_PIN'):b.build_stage(d,Path(t),assets)
    def test_pending_profile(self):
        s,_,_=self.fixture();j=Journal(a.STATE);old=decode(j.load()['current']);new,_=old.create('pending synthetic');j.begin(old,new)
        with self.assertRaisesRegex(p.Stop,'PROFILE_PENDING'):b.create(s,a.STATE.parent)
    def test_traffic_rebaseline(self):
        old=Traffic(Sample('old',900,800),100,200,3);v=b.rebaseline(old,Sample('new',8000,9000));self.assertEqual((v.rx,v.tx,v.gaps),(100,200,4));self.assertEqual(v.update(Sample('new',8010,9020)).rx,110)
    def test_host_gate_refuses_missing_dependencies(self):
        s,_,_=self.fixture();with_report={'prepare_ready':False,'missing_packages':['python3']}
        with patch.object(p,'preflight',return_value=with_report):
            with self.assertRaisesRegex(p.Stop,'RESTORE_PREREQUISITES'):b.host_gate(s)
    def test_no_write_when_host_gate_fails(self):
        s,path,d=self.saved();before=(a.STATE/'profile-state.json').read_bytes()
        with patch.object(b,'host_gate',side_effect=p.Stop('EXISTING_KIT')),patch.object(a,'install_files') as install:
            with self.assertRaisesRegex(p.Stop,'EXISTING_KIT'):b.restore(d,Path('/nonexistent'),a.STATE.parent)
        install.assert_not_called();self.assertEqual((a.STATE/'profile-state.json').read_bytes(),before)
    def test_no_overwrite_on_live_menu(self):
        self.fixture();with_out=io.StringIO()
        with patch.object(r,'choice',return_value='4'),patch.object(b,'restore') as restore,contextlib.redirect_stdout(with_out):r.menu()
        restore.assert_not_called();self.assertIn('запрещено',with_out.getvalue())
    def test_backup_does_not_change_checkpoint(self):
        s,_,_=self.fixture();path=a.STATE/'traffic/traffic.json';raw=path.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):b.create(s,a.STATE.parent)
        self.assertEqual(path.read_bytes(),raw)

    @contextlib.contextmanager
    def clean_target(self,s):
        import live_guard
        import installer_acceptance as ac
        with tempfile.TemporaryDirectory() as t,contextlib.ExitStack() as stack:
            root=Path(t);units=root/'units';units.mkdir()
            stage=root/'stage';state=root/'state'
            for n,v in [('STAGE',stage),('STATUS',stage/'prepare-status.json'),('ROOT',root/'opt'),('CONF',root/'conf'),('STATE',state),('SYS',units),('REC',state/'runtime.json'),('ENTRY',root/'cascade'),('TOOL',root/'kit-traffic')]:stack.enter_context(patch.object(a,n,v))
            stack.enter_context(patch.object(p,'STAGE',stage))
            stack.enter_context(patch.object(b,'host_gate'))
            real=p.run
            def safe_run(args,**kw):
                if str(args[0]).endswith('/components/xray'):return real(args,**kw)
                self.assertIn(args[0],('/usr/sbin/groupadd','/usr/sbin/useradd','/usr/bin/systemd-analyze'));return b''
            stack.enter_context(patch.object(p,'run',side_effect=safe_run))
            stack.enter_context(patch.object(a,'target_control'))
            stack.enter_context(patch.object(live_guard,'spec',return_value=s))
            ctl=stack.enter_context(patch.object(a,'sysctl'))
            stack.enter_context(patch.object(a,'apply_or_verify'))
            stack.enter_context(patch.object(a,'listen_free',return_value=True))
            wait=stack.enter_context(patch.object(a,'wait_runtime',return_value=s))
            stack.enter_context(patch.object(ac,'temporary_config_client',return_value=contextlib.nullcontext(12345)))
            stack.enter_context(patch.object(ac,'curl_sample',return_value={'rc':0,'http':'200'}))
            yield root,ctl,wait
    def test_restore_edge_actual_files_and_pins(self):
        s,_,d=self.saved();prior=Traffic.from_dict(d['traffic']['traffic'])
        with self.clean_target(s) as (root,ctl,wait),contextlib.redirect_stdout(io.StringIO()):
            b.restore(d,Path(os.environ['KIT_XRAY_ARCHIVE']),root)
            self.assertEqual(Journal(a.STATE).load(),d['state']);self.assertEqual(r.inspect()[0],s)
            name,t=TrafficStore(a.STATE/'traffic')._load();self.assertEqual((t.rx,t.tx,t.gaps),(prior.rx,prior.tx,prior.gaps+1))
            self.assertIn(('start',a.UNIT),[c.args for c in ctl.call_args_list]);wait.assert_called_once_with(s)
    def test_restore_egress_actual_files_and_pins(self):
        from local_state import read_json
        s,_,d=self.saved('EGRESS')
        with self.clean_target(s) as (root,ctl,wait),contextlib.redirect_stdout(io.StringIO()):
            b.restore(d,Path(os.environ['KIT_XRAY_ARCHIVE']),root)
            self.assertEqual(read_json(a.STATE/'egress-state.json'),d['state']);self.assertEqual(r.inspect()[0],s)
    def test_restore_activation_failure_stops_own_unit(self):
        from local_state import read_json
        s,_,d=self.saved('EGRESS')
        with self.clean_target(s) as (root,ctl,wait),contextlib.redirect_stdout(io.StringIO()):
            wait.side_effect=p.Stop('SIMULATED_START_FAILURE')
            with self.assertRaisesRegex(p.Stop,'RESTORE_INCOMPLETE_REVIEW'):b.restore(d,Path(os.environ['KIT_XRAY_ARCHIVE']),root)
            self.assertEqual(read_json(a.STATUS)['status'],'RESTORE_INCOMPLETE_REVIEW')
            self.assertEqual([x.args for x in ctl.call_args_list][-2:],[('stop',a.UNIT),('disable',a.UNIT)])
