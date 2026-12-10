"""Cleanup uses real temporary filesystem and pinned stage; all host effects mocked."""
import contextlib
import dataclasses as dc
import io
import json
import os
import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import conflict_recovery as c
import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import portable_backup as b
import firewall_coexist as fw
from local_state import atomic_json, read_json
import test_install_recovery as fixture


class Cleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.InstalledRecovery.setUpClass.__func__(cls)

    def setup(self,role='EGRESS',*,own=False,active=(),public=False):
        req=fixture.req
        def public_req(role):
            base=req(role)
            return dc.replace(base,address='8.8.8.8' if role=='EDGE' else '9.9.9.9',peer_address='9.9.9.9' if role=='EDGE' else '8.8.8.8')
        with patch.object(fixture,'req',side_effect=public_req if public else req):
            s,_,_=fixture.InstalledRecovery.fixture(self,role)
        self.s=s;self.home=a.STATE.parent;self.active=set(active);self.own=own
        self.foreign=[('table',{'family':'ip','name':'filter'})];self.calls=[];self.failed=set()
        stack=contextlib.ExitStack();self.addCleanup(stack.close)
        for k,v in [('INTENT',self.home/'cleanup-intent'),('BOOT',self.home/'boot-intent')]:stack.enter_context(patch.object(c,k,v))
        stack.enter_context(patch.object(b,'INPUT',self.home/'backup.json'))
        stack.enter_context(patch.object(c,'release_assets',return_value=self.assets))
        self.u=SimpleNamespace(pw_uid=s.service_uid,pw_gid=900,pw_name='kit-xray') if active or own else None
        self.g=SimpleNamespace(gr_gid=900,gr_name='kit-xray') if self.u else None
        stack.enter_context(patch.object(c,'account',side_effect=lambda s:(self.u,self.g)))
        stack.enter_context(patch.object(c.grp,'getgrnam',side_effect=self.group))
        stack.enter_context(patch.object(c,'no_account_processes'))
        stack.enter_context(patch.object(a,'listen_free',return_value=True))
        stack.enter_context(patch.object(a,'sysctl',side_effect=self.ctl))
        stack.enter_context(patch.object(p,'text',side_effect=self.text))
        stack.enter_context(patch.object(p,'run',side_effect=self.run_host))
        stack.enter_context(patch.object(r,'ask',return_value='CLEAN KIT'))
        if own:
            atomic_json(a.STATE/'firewall-observed.json',{'schema':2,'batch_sha256':p.sha(fw.batch(s)),'policy':fw.own_canonical(fw.model(s))})
        return s

    def group(self,name):
        self.assertEqual(name,'kit-xray')
        if self.g is None:raise KeyError(name)
        return self.g

    def ctl(self,*args):
        if args[0]=='show':
            name=args[1];present=(a.SYS/name).exists();active=name in self.active
            d={'LoadState':'loaded' if present else 'not-found','ActiveState':'active' if active else ('failed' if name in self.failed else 'inactive'),
               'MainPID':'0','FragmentPath':str(a.SYS/name) if present else '', 'DropInPaths':'','Names':name,
               'NeedDaemonReload':'no','BoundBy':'','RequiredBy':'','ConsistsOf':'','PropagatesStopTo':'','Job':'0'}
            return '\n'.join(k+'='+v for k,v in d.items())
        self.calls.append(args)
        if args[0]=='stop':self.active.remove(args[1])
        elif args[0]=='disable':self.assertIn(args[1],p.UNITS)
        elif args[0]=='reset-failed':self.failed.remove(args[1])
        else:self.assertEqual(args,('daemon-reload',))
        return ''

    def text(self,args,**kw):
        self.assertEqual(args,[fw.NFT,'-j','list','ruleset'])
        return json.dumps({'nftables':[{k:v} for k,v in (fw.model(self.s) if self.own else [])+self.foreign]})

    def run_host(self,args,**kw):
        self.calls.append(tuple(args))
        if args==[fw.NFT,'delete','table','inet',fw.TABLE]:self.assertFalse(self.active);self.own=False
        elif args==['/usr/sbin/userdel','kit-xray']:self.u=None
        elif args==['/usr/sbin/groupdel','kit-xray']:self.g=None
        else:self.fail('Unexpected host operation')
        return b''

    def clean(self,**kw):
        with contextlib.redirect_stdout(io.StringIO()):return c.quarantine(self.home,**kw)

    def test_quarantine_stopped_install_preserves_data_and_foreign(self):
        self.setup(own=True);saved={q: q.read_bytes() for q in (a.STATE/'egress-state.json',a.STATE/'traffic/traffic.json',a.CONF/'config.json')}
        self.assertTrue(self.clean());dest=next(self.home.glob('KIT-Cascade-quarantine-*'))
        self.assertEqual(dest.stat().st_mode&0o777,0o700)
        rec=read_json(dest/'plan.json');self.assertEqual(rec['status'],'CLEANUP_COMPLETE')
        for q,raw in saved.items():
            root=next(Path(x) for x in rec['paths'] if Path(x) in q.parents)
            pos=rec['paths'].index(str(root));self.assertEqual((dest/(str(pos)+'-'+root.name)/q.relative_to(root)).read_bytes(),raw)
        self.assertFalse(any(c.exists(q) for q in c.roots()));self.assertFalse(c.INTENT.exists());self.assertFalse(self.own)
        self.assertIn((fw.NFT,'delete','table','inet',fw.TABLE),self.calls)
        self.assertEqual(self.foreign,[('table',{'family':'ip','name':'filter'})])
        self.assertEqual(self.calls[-1],('daemon-reload',))

    def test_cancel_no_actions(self):
        self.setup();raw=(a.CONF/'config.json').read_bytes()
        with patch.object(r,'ask',return_value='0'):self.assertFalse(self.clean())
        self.assertEqual(self.calls,[]);self.assertEqual((a.CONF/'config.json').read_bytes(),raw);self.assertFalse(c.INTENT.exists())
        self.assertFalse(list(self.home.glob('KIT-Cascade-quarantine-*')))

    def test_stage_only_partial(self):
        self.setup()
        # Only synthetic temp paths are deleted here; never real host paths.
        for q in c.roots():
            if q==p.STAGE:continue
            if q.is_dir():shutil.rmtree(q)
            elif q.exists():q.unlink()
        atomic_json(a.STATUS,{'schema':1,'status':'PREPARED_NOT_ACTIVATED'})
        self.assertTrue(self.clean());self.assertFalse(p.STAGE.exists());self.assertEqual(self.calls,[('daemon-reload',)])

    def test_unknown_member_refused(self):
        self.setup();q=a.ROOT/'foreign';q.write_text('leave me alone')
        with self.assertRaisesRegex(p.Stop,'CLEANUP_UNKNOWN_MEMBER'):self.clean()
        self.assertEqual(q.read_text(),'leave me alone');self.assertEqual(self.calls,[])

    def test_symlink_refused(self):
        self.setup();q=a.CONF/'config.json';raw=q.read_bytes();q.unlink();foreign=self.home/'foreign';foreign.write_bytes(raw);q.symlink_to(foreign)
        with self.assertRaisesRegex(p.Stop,'CLEANUP_UNTRUSTED_PATH'):self.clean()
        self.assertTrue(q.is_symlink());self.assertEqual(foreign.read_bytes(),raw);self.assertEqual(self.calls,[])

    def test_unknown_unit_refused(self):
        self.setup();(a.SYS/a.UNIT).write_bytes(b'[Service]\nExecStop=/bin/false\n')
        with self.assertRaisesRegex(p.Stop,'CLEANUP_UNKNOWN_UNIT'):self.clean()
        self.assertEqual(self.calls,[])

    def test_foreign_dependency_refused(self):
        self.setup();real=c.unit_state
        def state(n):
            d=real(n);d['RequiredBy']='unrelated.service';return d
        with patch.object(c,'unit_state',side_effect=state),self.assertRaisesRegex(p.Stop,'CLEANUP_FOREIGN_DEPENDENCY'):self.clean()
        self.assertEqual(self.calls,[])

    def test_unowned_firewall_refused(self):
        self.setup(own=True);(a.STATE/'firewall-observed.json').unlink()
        with self.assertRaisesRegex(p.Stop,'CLEANUP_FIREWALL_OWNERSHIP'):self.clean()
        self.assertEqual(self.calls,[]);self.assertTrue(self.own)

    def test_interrupted_cleanup_keeps_marker_and_stops_replay(self):
        self.setup(own=True)
        with patch.object(p,'run',side_effect=p.Stop('INJECTED')):
            with self.assertRaisesRegex(p.Stop,'INJECTED'):self.clean()
        self.assertTrue(c.INTENT.is_file());self.assertTrue(a.STATE.exists());self.assertTrue(self.own)
        n=len(self.calls)
        with self.assertRaisesRegex(p.Stop,'CLEANUP_INCOMPLETE_OR_BOOTSTRAP_REVIEW'):self.clean()
        self.assertEqual(len(self.calls),n)

    def test_active_helpers_known_exec_stop_before_firewall(self):
        self.setup(own=True,active=(a.TRAFFIC,a.GUARD,a.TIMER));(a.CONF/'config.json').write_bytes(b'damaged')
        self.assertTrue(self.clean());self.assertEqual(self.calls[:3],[('stop',a.TIMER),('stop',a.TRAFFIC),('stop',a.GUARD)])
        self.assertFalse(self.own)

    def test_active_unknown_exec_never_stopped(self):
        self.setup(own=True,active=(a.TRAFFIC,));(a.ROOT/'lib/live_runtime.py').write_bytes(b'damaged')
        with self.assertRaisesRegex(p.Stop,'CLEANUP_ACTIVE_UNKNOWN'):self.clean()
        self.assertEqual(self.calls,[])

    def test_restore_needs_backup_before_actions(self):
        self.setup()
        with self.assertRaises(FileNotFoundError):self.clean(require_backup=True)
        self.assertEqual(self.calls,[])

    def test_failed_kit_unit_reset_only_own(self):
        self.setup();self.failed.add(a.UNIT)
        self.assertTrue(self.clean());self.assertIn(('reset-failed',a.UNIT),self.calls)

    def test_active_restore_requires_current_profiles(self):
        from profile_journal import Journal,decode,encode
        s=self.setup('EDGE',own=True,active=(a.UNIT,a.GUARD,a.TRAFFIC,a.TIMER),public=True)
        j=Journal(a.STATE)
        with j.lock(),contextlib.redirect_stdout(io.StringIO()):
            path=b.create(s,self.home)
        path.rename(b.INPUT)
        doc=j.load();model,_=decode(doc['current']).create('new after backup')
        doc['current']=encode(model);atomic_json(j.path,doc)
        from peer_change import model_config
        raw=p.canonical_json(model_config(s,doc));(a.CONF/'config.json').write_bytes(raw)
        rec=read_json(a.REC);rec['config_sha256']=p.sha(raw);atomic_json(a.REC,rec)
        with patch.object(c,'check_backup_ready'),self.assertRaisesRegex(p.Stop,'CLEANUP_BACKUP_PROFILE_STATE_STALE'):self.clean(require_backup=True)
        self.assertEqual(self.calls,[]);self.assertEqual(j.load(),doc)

    def test_active_restore_current_backup_then_quarantine(self):
        from profile_journal import Journal
        s=self.setup('EDGE',own=True,active=(a.UNIT,a.GUARD,a.TRAFFIC,a.TIMER),public=True)
        with Journal(a.STATE).lock(),contextlib.redirect_stdout(io.StringIO()):path=b.create(s,self.home)
        path.rename(b.INPUT)
        original=b.load(b.INPUT)
        with patch.object(c,'check_backup_ready'):self.assertTrue(self.clean(require_backup=True))
        self.assertEqual(b.load(b.INPUT),original);self.assertEqual(self.calls[0],('stop',a.UNIT))

    def test_restore_precheck_uid_and_network(self):
        s=self.setup()
        higher=[SimpleNamespace(pw_uid=i,pw_name='other'+str(i)) for i in range(s.service_uid+1,1000)]
        with patch.object(p,'package_status',return_value=[]),patch.object(c.pwd,'getpwall',return_value=higher),patch.object(b,'matching_network') as network:
            c.check_backup_ready(s,None);network.assert_called_once_with(s)
        with patch.object(p,'package_status',return_value=[]),patch.object(c.pwd,'getpwall',return_value=[]),patch.object(b,'matching_network') as network:
            with self.assertRaisesRegex(p.Stop,'CLEANUP_RESTORE_UID_MISMATCH'):c.check_backup_ready(s,None)
            network.assert_not_called()

    def test_conflict_dispatch_only_before_actions(self):
        self.setup()
        with patch.object(r,'menu',side_effect=r.ConflictReview('EXISTING_PARTIAL_INSTALL_REVIEW')),patch.object(c,'menu') as m,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.main(),0);m.assert_called_once()
        with patch.object(r,'menu',side_effect=p.Stop('UPDATE_FAILED_ROLLED_BACK')),patch.object(c,'menu') as m,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(r.main(),1);m.assert_not_called()

if __name__=='__main__':unittest.main()
