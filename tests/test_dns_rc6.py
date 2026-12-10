"""RC6 local-only DNS and reversible migration tests. systemd/UID network mocked."""
import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import installer_acceptance as acceptance
import service_dns as d
import dns_upgrade as u
from local_state import atomic_json, read_json
import test_install_recovery as fixtures
from test_deployment import spec


class DNSContract(unittest.TestCase):
    def test_role_specific_unit(self):
        e=spec('EDGE'); g=spec('EGRESS')
        self.assertEqual(a.unit(e),a.unit(e,private_dns=False))
        self.assertEqual(a.unit(g).decode().replace(d.directives(a.ROOT),''),a.unit(g,private_dns=False).decode())
        self.assertIn('GODEBUG=netdns=go',a.unit(g).decode())
        self.assertIn('BindReadOnlyPaths=/opt/our-cascade-kit/resolv.conf:/etc/resolv.conf',a.unit(g).decode())
        self.assertIn('ProtectSystem=strict',a.unit(g).decode())
    def probe(self, env=b'GODEBUG=netdns=go\0', view=d.RESOLVER, answer='1.1.1.1 STREAM example.com', error=None):
        with patch.object(d,'Path') as path,patch.object(p,'run',return_value=view) as run,patch.object(p,'text',return_value=answer,side_effect=error) as text:
            path.return_value.read_bytes.return_value=env
            result=d.probe(321,'example.com')
            run.assert_called_once_with(d.namespace(321)+['/usr/bin/cat','/etc/resolv.conf'],timeout=5)
            text.assert_called_once_with(d.namespace(321)+['/usr/sbin/runuser','-u','kit-xray','--','/usr/bin/getent','-s','dns','ahostsv4','example.com'],timeout=20)
            return result
    def test_nsenter_optional_wdns_argument_is_single_token(self):
        # Independent expected argv: do not build the expectation with namespace().
        self.assertEqual(d.namespace(321), ['/usr/bin/nsenter', '--target', '321', '--mount', '--root', '--wdns=/', '--'])
    def test_actual_namespace_command_shape(self):
        self.assertEqual(self.probe(),'1.1.1.1')
    def test_wrong_namespace_rejected(self):
        with self.assertRaisesRegex(p.Stop,'NAMESPACE_MISMATCH'):self.probe(view=b'nameserver 127.0.0.53\n')
    def test_missing_go_resolver_rejected(self):
        with self.assertRaisesRegex(p.Stop,'GO_RESOLVER_NOT_ACTIVE'):self.probe(env=b'')
    def test_lookup_failure(self):
        with self.assertRaisesRegex(p.Stop,'PRIVATE_DNS_LOOKUP_FAILED'):self.probe(error=p.Stop('COMMAND_FAILED_GETENT'))
    def test_private_or_multicast_answer_rejected(self):
        for ip in ('127.0.0.1','100.100.100.100','10.0.0.1','224.0.0.1'):
            with self.subTest(ip=ip),self.assertRaisesRegex(p.Stop,'ADDRESS_SCOPE'):self.probe(answer=ip+' STREAM example.com')
    def test_empty_and_malformed_rejected(self):
        with self.assertRaisesRegex(p.Stop,'ADDRESS_SCOPE'):self.probe(answer='')
        with self.assertRaisesRegex(p.Stop,'RESPONSE_INVALID'):self.probe(answer='garbage')
    def test_egress_acceptance_requires_private_lookup(self):
        s=spec('EGRESS'); ok={'rc':0,'http':'200'}
        with patch.object(acceptance.live,'verify',return_value=s),patch.object(acceptance.live,'sysctl',return_value='321'),patch.object(d,'probe',return_value='1.1.1.1') as probe,patch.object(acceptance,'curl_sample',return_value=ok) as curl,patch.object(acceptance,'drop_count',side_effect=[2,3]),patch.object(acceptance.socket,'create_connection',side_effect=OSError):
            acceptance.egress()
        probe.assert_called_once_with(321,acceptance.HOST)
        self.assertEqual(curl.call_count,2)
        self.assertEqual(curl.call_args_list[1].kwargs,{'address':'1.1.1.1','uid':True})
    def test_egress_acceptance_dns_failure_no_https(self):
        with patch.object(acceptance.live,'verify',return_value=spec('EGRESS')),patch.object(acceptance.live,'sysctl',return_value='321'),patch.object(d,'probe',side_effect=p.Stop('EGRESS_PRIVATE_DNS_LOOKUP_FAILED')),patch.object(acceptance,'curl_sample') as curl:
            with self.assertRaisesRegex(p.Stop,'PRIVATE_DNS_LOOKUP_FAILED'):acceptance.egress()
        curl.assert_not_called()


class Upgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.InstalledRecovery.setUpClass.__func__(cls)
    # Reuse the real materialize/install_files fixture without importing its tests.
    def fixture(self):
        return fixtures.InstalledRecovery.fixture(self)
    def legacy(self):
        s,st,verify=self.fixture();stage=p.verify_stage(p.STAGE)
        (a.ROOT/d.NAME).unlink()
        (a.SYS/a.UNIT).write_bytes(a.unit(s,private_dns=False))
        rec=read_json(a.REC);rec['artifacts']=r.installed_pins(s,stage,private_dns=False);atomic_json(a.REC,rec)
        _,_,envelope=r.inspect(allow_legacy=True)
        return s,st,envelope
    @contextlib.contextmanager
    def operations(self,s,error=None):
        with patch.object(a,'sysctl',return_value='0') as ctl,patch.object(a,'listen_free',return_value=True),patch.object(a,'wait_runtime',return_value=s),patch.object(p,'run',return_value=b'') as run,patch.object(acceptance,'egress',side_effect=error) as probe:
            yield ctl,run,probe
    def test_new_fixture_has_resolver_pin(self):
        s,_,_=self.fixture();self.assertEqual((a.ROOT/d.NAME).read_bytes(),d.RESOLVER)
        self.assertEqual(read_json(a.REC)['artifacts'][str(a.ROOT/d.NAME)],p.sha(d.RESOLVER));r.inspect()
    def test_legacy_not_accepted_as_new(self):
        self.legacy()
        with self.assertRaisesRegex(p.Stop,'PINS_MISMATCH'):r.inspect()
    def test_legacy_menu_dispatches_upgrade(self):
        s,st,envelope=self.legacy()
        with patch.object(r,'choice',return_value='4') as choice,patch.object(u,'upgrade') as upgrade:r.menu()
        choice.assert_called_once_with('EGRESS',legacy_dns=True);upgrade.assert_called_once_with(s,st,envelope)
    def test_commit_changes_only_known_files(self):
        s,st,envelope=self.legacy(); old_unit=(a.SYS/a.UNIT).read_bytes();old_rec=a.REC.read_bytes();old=json.loads(old_rec)
        old_config=(a.CONF/'config.json').read_bytes();old_state=(a.STATE/'egress-state.json').read_bytes();stage=(a.STAGE/'stage.json').read_bytes();traffic={str(q):q.read_bytes() for q in (a.STATE/'traffic').iterdir() if q.is_file()}
        with self.operations(s) as (ctl,run,probe):u.upgrade(s,st,envelope)
        self.assertFalse(u.marker().exists());self.assertEqual(r.inspect(),(s,st,envelope));probe.assert_called_once()
        self.assertEqual((a.CONF/'config.json').read_bytes(),old_config);self.assertEqual((a.STATE/'egress-state.json').read_bytes(),old_state);self.assertEqual((a.STAGE/'stage.json').read_bytes(),stage)
        self.assertEqual({str(q):q.read_bytes() for q in (a.STATE/'traffic').iterdir() if q.is_file()},traffic)
        backup=next(a.STATE.glob('dns-upgrade-backup-*'));self.assertEqual((backup/'old.service').read_bytes(),old_unit);self.assertEqual((backup/'runtime.json').read_bytes(),old_rec);self.assertEqual(read_json(backup/'result.json')['status'],'COMMITTED')
        new=read_json(a.REC);self.assertEqual({k:v for k,v in old.items() if k!='artifacts'},{k:v for k,v in new.items() if k!='artifacts'})
        self.assertEqual({k for k in old['artifacts'] if old['artifacts'][k]!=new['artifacts'][k]},{str(a.SYS/a.UNIT)})
        self.assertEqual(set(new['artifacts'])-set(old['artifacts']),{str(a.ROOT/d.NAME)})
        self.assertEqual([x.args for x in ctl.call_args_list if x.args[0] in ('stop','start')],[('stop',a.UNIT),('start',a.UNIT)])
    def test_dns_failure_restores_old_files_and_service(self):
        s,st,envelope=self.legacy();old_unit=(a.SYS/a.UNIT).read_bytes();old_rec=a.REC.read_bytes()
        with self.operations(s,p.Stop('EGRESS_PRIVATE_DNS_LOOKUP_FAILED')) as (ctl,run,probe):
            with self.assertRaisesRegex(p.Stop,'FAILED_ROLLED_BACK_REVIEW'):u.upgrade(s,st,envelope)
        self.assertEqual((a.SYS/a.UNIT).read_bytes(),old_unit);self.assertEqual(a.REC.read_bytes(),old_rec);self.assertFalse((a.ROOT/d.NAME).exists());self.assertEqual(read_json(u.marker())['status'],'ROLLED_BACK_REVIEW')
        self.assertEqual([x.args for x in ctl.call_args_list if x.args[0] in ('stop','start')],[('stop',a.UNIT),('start',a.UNIT),('stop',a.UNIT),('start',a.UNIT)])
        with self.assertRaisesRegex(p.Stop,'DNS_UPGRADE_INCOMPLETE_REVIEW'):r.inspect(allow_legacy=True)
    def test_rollback_refuses_unknown_drift(self):
        s,st,envelope=self.legacy()
        def drift():
            (a.SYS/a.UNIT).write_bytes(b'unknown unit\n');raise p.Stop('TEST_DRIFT')
        with self.operations(s,drift):
            with self.assertRaisesRegex(p.Stop,'ROLLBACK_UNCERTAIN_REVIEW'):u.upgrade(s,st,envelope)
        self.assertEqual((a.SYS/a.UNIT).read_bytes(),b'unknown unit\n');self.assertEqual(read_json(u.marker())['status'],'APPLY_IN_PROGRESS')
    def test_unknown_resolver_not_overwritten(self):
        s,st,envelope=self.legacy();(a.ROOT/d.NAME).write_bytes(b'unknown\n')
        with self.operations(s) as (ctl,run,probe):
            with self.assertRaisesRegex(p.Stop,'EXISTING_FILE_REVIEW'):u.upgrade(s,st,envelope)
        ctl.assert_not_called();self.assertEqual((a.ROOT/d.NAME).read_bytes(),b'unknown\n')
    def test_unit_preflight_failure_no_service_changes(self):
        s,st,envelope=self.legacy();old_unit=(a.SYS/a.UNIT).read_bytes();old_rec=a.REC.read_bytes()
        with self.operations(s) as (ctl,run,probe):
            run.side_effect=p.Stop('COMMAND_FAILED_SYSTEMD_ANALYZE')
            with self.assertRaisesRegex(p.Stop,'COMMAND_FAILED_SYSTEMD_ANALYZE'):u.upgrade(s,st,envelope)
        ctl.assert_not_called();self.assertFalse(u.marker().exists());self.assertEqual((a.SYS/a.UNIT).read_bytes(),old_unit);self.assertEqual(a.REC.read_bytes(),old_rec)
    def test_upgrade_active_unaccepted_refused(self):
        s,st,envelope=self.legacy();st=dict(st,status=r.ACTIVE);atomic_json(a.STATUS,st)
        with self.operations(s) as (ctl,run,probe):
            with self.assertRaisesRegex(p.Stop,'ACCEPTED_EGRESS_REQUIRED'):u.upgrade(s,st,envelope)
        ctl.assert_not_called()

if __name__=='__main__':unittest.main()
