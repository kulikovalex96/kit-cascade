"""08C smart workflow tests; no host install or firewall writes."""
import argparse
import dataclasses
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, call
import installer_guided as g
import installer_prepare as p
from cascade_model import Peer
from test_bootstrap import shell
from test_guided import args


def request(port=443,role='EGRESS'):
    return p.Request(role,'8.8.8.8',port,'9.9.9.9',443,'ens3','ens3',g.TARGET)


def decision(port,kind):return {'port':port,'decision':kind}

class SmartTests(unittest.TestCase):
    def test_free_no_prompt(self):
        a=args('EGRESS');r=request()
        with patch.object(g.request,'make_request',return_value=(r,decision(443,'LOCAL_CANDIDATE'))),patch.object(g,'smart_choice') as choice:
            self.assertEqual(g.smart_request(a),r);choice.assert_not_called()
    def test_egress_alternate_preserves_addresses(self):
        a=args('EGRESS');r=request(8443)
        with patch.object(g.request,'make_request',side_effect=[(request(),decision(8443,'REVIEW_ALTERNATIVE')),(r,decision(8443,'LOCAL_CANDIDATE'))]) as make,patch.object(g,'smart_choice',return_value='2'):
            self.assertEqual(g.smart_request(a),r)
            self.assertEqual(a.listen_port,8443);self.assertEqual(a.peer_port,443)
            self.assertEqual(make.call_args_list,[call('EGRESS','8.8.8.8','9.9.9.9',443,443,g.TARGET,None),call('EGRESS','8.8.8.8','9.9.9.9',443,8443,g.TARGET,None)])
    def test_retry_same_port(self):
        a=args('EGRESS');r=request()
        with patch.object(g.request,'make_request',side_effect=[(r,decision(8443,'REVIEW_ALTERNATIVE')),(r,decision(443,'LOCAL_CANDIDATE'))]),patch.object(g,'smart_choice',return_value='1'):
            self.assertEqual(g.smart_request(a),r);self.assertEqual(a.listen_port,443)
    def test_second_failure_stops(self):
        a=args('EGRESS')
        with patch.object(g.request,'make_request',return_value=(request(),decision(8443,'REVIEW_ALTERNATIVE'))) as make,patch.object(g,'smart_choice',return_value='1') as choice:
            with self.assertRaisesRegex(p.Stop,'PORT_REVIEW_REQUIRED'):g.smart_request(a)
            self.assertEqual(make.call_count,2);choice.assert_called_once()
    def test_cancel_port(self):
        with patch.object(g.request,'make_request',return_value=(request(),decision(None,'STOP'))) as make,patch.object(g,'smart_choice',return_value='0'):
            with self.assertRaisesRegex(p.Stop,'INPUT_CANCELLED'):g.smart_request(args('EGRESS'))
            make.assert_called_once()
    def test_no_alternate_offered_when_all_busy(self):
        with patch.object(g.request,'make_request',return_value=(request(),decision(None,'STOP'))),patch.object(g,'smart_choice',return_value='0') as c:
            with self.assertRaises(p.Stop):g.smart_request(args('EGRESS'))
            self.assertEqual(c.call_args.args[1],{'1','0'})
    def test_edge_override_keeps_original(self):
        import json,base64,uuid
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);original=root/'transfer.json'
            peer=Peer('9.9.9.9',443,g.TARGET,base64.urlsafe_b64encode(b'a'*32).decode().rstrip('='),'0123456789abcdef',str(uuid.uuid4()))
            envelope={'schema':1,'edge_address':'8.8.8.8','edge_port':443,'peer':dataclasses.asdict(peer)}
            raw=p.canonical_json(envelope);p.write_new(original,raw)
            with patch.object(g,'ROOT',root),patch.object(g,'PEER',original):
                self.assertEqual(g.smart_peer_file(args(),request(443,'EDGE')),original)
                modified=g.smart_peer_file(args(),request(8443,'EDGE'))
                self.assertEqual(original.read_bytes(),raw)
                self.assertEqual(modified.stat().st_mode&0o777,0o600)
                self.assertEqual(json.loads(modified.read_bytes()),dict(envelope,edge_port=8443))
                self.assertEqual(p.load_peer(modified,request(8443,'EDGE')),peer)
                with self.assertRaises(p.Stop):g.smart_peer_file(args(),dataclasses.replace(request(8443,'EDGE'),peer_port=9443))
    def test_network_retry_egress(self):
        with patch.object(p,'candidate_uid',return_value=999),patch.object(g.apply,'target_control',side_effect=[p.Stop('TARGET_H2_NOT_PROVEN'),None]) as ctrl,patch.object(g,'smart_choice',return_value='1') as choice:
            g.smart_network_gate(request(),Path('/test'),None)
            self.assertEqual(ctrl.call_count,2);choice.assert_called_once()
    def test_unknown_network_error_no_retry(self):
        with patch.object(p,'candidate_uid',return_value=999),patch.object(g.apply,'target_control',side_effect=p.Stop('UNEXPECTED')) as ctrl,patch.object(g,'smart_choice') as choice:
            with self.assertRaisesRegex(p.Stop,'UNEXPECTED'):g.smart_network_gate(request(),Path('/test'),None)
            ctrl.assert_called_once();choice.assert_not_called()
    def test_network_cancel(self):
        with patch.object(p,'candidate_uid',return_value=999),patch.object(g.apply,'target_control',side_effect=p.Stop('TARGET_H2_NOT_PROVEN')) as ctrl,patch.object(g,'smart_choice',return_value='0'):
            with self.assertRaisesRegex(p.Stop,'NETWORK_REVIEW_REQUIRED'):g.smart_network_gate(request(),Path('/test'),None)
            ctrl.assert_called_once()
    def test_edge_temp_cleanup_on_retry(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);seen=[]
            def probe(path):
                self.assertTrue(path.is_dir());seen.append(path)
                if len(seen)==1:raise p.Stop('AUTHENTICATED_PEER_HTTPS_FAILED')
            with patch.object(g,'ROOT',root),patch.object(p,'load_peer',return_value='peer'),patch.object(p,'safe_read',return_value=b'archive'),patch.object(p,'asset_bytes',return_value={}),patch.object(p,'materialize') as materialize,patch.object(p,'candidate_uid',return_value=999),patch.object(g.acceptance,'peer_before_apply',side_effect=probe),patch.object(g,'smart_choice',return_value='1'):
                g.smart_network_gate(request(443,'EDGE'),Path('/test'),Path('/peer'))
                self.assertEqual(materialize.call_count,2);self.assertEqual(len(seen),2);self.assertEqual(list(root.iterdir()),[])
    def test_real_temporary_edge_stage_cleanup(self):
        import base64,uuid
        from profile_journal import Journal,decode
        archive=Path(os.environ['KIT_XRAY_ARCHIVE'])
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);original=root/'transfer.json'
            peer=Peer('9.9.9.9',443,g.TARGET,base64.urlsafe_b64encode(b'a'*32).decode().rstrip('='),'0123456789abcdef',str(uuid.uuid4()))
            raw=p.canonical_json({'schema':1,'edge_address':'8.8.8.8','edge_port':443,'peer':dataclasses.asdict(peer)})
            p.write_new(original,raw);seen=[]
            r=request(8443,'EDGE')
            def inspect(stage):
                seen.append(stage);p.verify_stage(stage)
                model=decode(Journal(stage/'private').load()['current'])
                self.assertEqual(model.peer,peer);self.assertEqual(model.local.port,8443)
                config=stage/'private/config.json'
                p.run([str(stage/'components/xray'),'run','-test','-config',str(config)])
            with patch.object(g,'ROOT',root),patch.object(g,'PEER',original),patch.object(g.acceptance,'peer_before_apply',side_effect=inspect),patch.object(p,'candidate_uid',return_value=999):
                copied=g.smart_peer_file(args(),r)
                g.smart_network_gate(r,archive,copied)
                self.assertEqual(len(seen),1);self.assertFalse(seen[0].exists());self.assertEqual(original.read_bytes(),raw)
    def test_gate_failure_no_persistent_prepare(self):
        a=args('EGRESS');a.smart=True
        with patch.object(g.os,'geteuid',return_value=0),patch.object(g,'configure_args'),patch.object(g,'host_check',return_value=[]),patch.object(g,'smart_request',return_value=request()),patch.object(p,'asset_bytes'),patch.object(p,'safe_read'),patch.object(g,'verify_request'),patch.object(g,'dependencies'),patch.object(p,'preflight',return_value={'prepare_ready':True}),patch.object(g,'smart_network_gate',side_effect=p.Stop('NETWORK_REVIEW_REQUIRED')),patch.object(p,'prepare') as prepare,patch.object(g.apply,'apply') as apply:
            with self.assertRaisesRegex(p.Stop,'NETWORK_REVIEW_REQUIRED'):g.guided(a)
            prepare.assert_not_called();apply.assert_not_called()
    def test_explanation_unknown_firewall(self):
        self.assertIn('Не отключайте firewall',g.smart_explain('FOREIGN_CONNMARK_MASK'))
        self.assertIn('Не повторяйте',g.smart_explain('APPLY_INCOMPLETE_REVIEW'))
    def test_legacy_args_unchanged(self):
        q=shell('args=(); parse_user_args egress 8.8.8.8 9.9.9.9; printf "%s\\n" "${args[@]}"')
        self.assertEqual(q.returncode,0,q.stderr);self.assertNotIn('--smart',q.stdout)

if __name__=='__main__':unittest.main()
