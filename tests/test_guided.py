import argparse
import unittest
from pathlib import Path
from unittest.mock import patch, call
import installer_guided as g
import installer_prepare as p


def args(role='EDGE',mode='online',bundle=None,pin=None):
    return argparse.Namespace(role=role,address='8.8.8.8',peer_address='9.9.9.9',peer_port=443,listen_port=443,traffic_interface=None,mode=mode,bundle=bundle,manifest_sha256=pin)


class GuidedTests(unittest.TestCase):
    def test_public_ipv4_gate(self):
        self.assertEqual(g.public_ipv4('8.8.8.8'),'8.8.8.8')
        for s in ('127.0.0.1','10.0.0.1','224.0.0.1','::1','x','192.0.2.1'):
            with self.subTest(s=s),self.assertRaises(p.Stop):g.public_ipv4(s)

    def test_no_silent_alternative(self):
        with patch.object(g.request,'make_request',return_value=(None,{'decision':'REVIEW_ALTERNATIVE','port':8443})):
            with self.assertRaisesRegex(p.Stop,'COORDINATE_BOTH_PORTS'):g.make_request(args())

    def test_missing_bootstrap_stops_before_baseline(self):
        with patch.object(g.os,'geteuid',return_value=0),patch.object(p,'host_platform',return_value=p.Platform('ubuntu','24.04','noble','PRIMARY')),patch.object(g.deps,'installed',return_value={}),patch.object(g.deps,'baseline') as baseline:
            with self.assertRaisesRegex(p.Stop,'BOOTSTRAP_REVIEW_REQUIRED'):g.host_check('EDGE')
            baseline.assert_not_called()

    def test_no_bundle_no_offline_apply(self):
        with patch.object(g.deps,'apply_bundle') as apply:
            with self.assertRaisesRegex(p.Stop,'OFFLINE_BUNDLE_REQUIRED'):g.dependencies(args(mode='offline'),['qrencode'])
            apply.assert_not_called()

    def test_online_dependencies(self):
        with patch.object(g.deps,'install_online') as online,patch.object(g,'host_check',return_value=[]):
            g.dependencies(args(),['qrencode'])
            online.assert_called_once_with('EDGE')

    def test_offline_dependencies(self):
        with patch.object(g.deps,'build') as build,patch.object(g.deps,'apply_bundle') as apply,patch.object(g,'host_check',return_value=[]):
            g.dependencies(args(mode='offline',bundle=Path('/root/bundle'),pin='a'*64),['qrencode'])
            build.assert_not_called();apply.assert_called_once_with('EDGE',Path('/root/bundle'),'a'*64)

    def test_skip_complete_dependencies(self):
        with patch.object(g.deps,'build') as build,patch.object(g.deps,'apply_bundle') as apply:
            g.dependencies(args(),[]);build.assert_not_called();apply.assert_not_called()

    def exercise(self,role,fail=None):
        from contextlib import ExitStack
        log=[]
        def step(name,value=None):
            def run(*a,**kw):
                log.append(name)
                if fail==name:raise p.Stop('INJECTED_FAILURE')
                return value
            return run
        with ExitStack() as st:
            st.enter_context(patch.object(g.os,'geteuid',return_value=0))
            for obj,n,value in [(g,'check_input',None),(g,'configure_args',None),(g,'host_check',[]),(g,'make_request','req'),(p,'safe_read',b'archive'),(p,'asset_bytes',{}),(p,'load_peer',None),(g,'verify_request',None),(g,'dependencies',None),(p,'preflight',{'prepare_ready':True}),(p,'prepare',{'status':'PREPARED_NOT_ACTIVATED'}),(g.apply,'apply',None),(g,'automatic_accept',None),(g,'export_peer',None)]:
                st.enter_context(patch.object(obj,n,side_effect=step(n,value)))
            st.enter_context(patch('builtins.input',side_effect=AssertionError('NO_INTERACTIVE_SYNC')))
            if fail:
                with self.assertRaisesRegex(p.Stop,'INJECTED_FAILURE'):g.guided(args(role))
            else:g.guided(args(role))
            if 'apply' in log:g.apply.apply.assert_called_once_with(sequential=True)
        return log

    def test_edge_order(self):
        self.assertEqual(self.exercise('EDGE'),['check_input','configure_args','host_check','make_request','safe_read','asset_bytes','load_peer','verify_request','dependencies','preflight','prepare','apply','automatic_accept'])

    def test_egress_order(self):
        self.assertEqual(self.exercise('EGRESS'),['check_input','configure_args','host_check','make_request','safe_read','asset_bytes','verify_request','dependencies','preflight','prepare','apply','automatic_accept','export_peer'])

    def test_failed_acceptance_no_export(self):
        log=self.exercise('EGRESS','automatic_accept');self.assertNotIn('export_peer',log)

    def test_bad_peer_never_writes_packages_or_stage(self):
        log=self.exercise('EDGE','load_peer');self.assertNotIn('dependencies',log);self.assertNotIn('prepare',log)

    def test_bad_firewall_never_writes_packages_or_stage(self):
        log=self.exercise('EGRESS','verify_request');self.assertNotIn('dependencies',log);self.assertNotIn('prepare',log)

    def test_bad_archive_never_prepares(self):
        log=self.exercise('EGRESS','asset_bytes');self.assertNotIn('dependencies',log);self.assertNotIn('prepare',log)

    def test_apply_failure_no_acceptance(self):
        log=self.exercise('EDGE','apply');self.assertNotIn('automatic_accept',log)

    def test_check_input_modes(self):
        with patch.object(g.sys.stdin,'isatty',return_value=True),patch.object(g.sys.stdout,'isatty',return_value=True):
            g.check_input(args())
            with self.assertRaises(p.Stop):g.check_input(args(bundle=Path('/root/x'),pin='a'*64))
            with self.assertRaises(p.Stop):g.check_input(args(mode='offline',bundle=Path('/root/x')))
            with self.assertRaises(p.Stop):g.check_input(args(mode='offline',bundle=Path('/root/x'),pin='bad'))

    def test_existing_export_stops(self):
        with patch.object(g.os.path,'lexists',return_value=True):
            with self.assertRaisesRegex(p.Stop,'PEER_EXPORT_ALREADY_EXISTS'):g.configure_args(args('EGRESS'))
