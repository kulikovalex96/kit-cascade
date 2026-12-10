import dataclasses, json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import installer_prepare as b
from profile_journal import Journal,decode

class Pure(unittest.TestCase):
    def test_platform(self):
        self.assertEqual(b.os_release('ID=debian\nVERSION_ID="12"\n'),('debian','12'))
    def test_ports(self):
        self.assertEqual(b.ports('LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\nLISTEN 0 32 [::]:8443 [::]:*'),{443,8443})
    def test_bad_ports(self):
        with self.assertRaises(b.Stop):b.ports('LISTEN x')
    def test_empty_rules(self):
        self.assertTrue(b.empty_rules('*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\nCOMMIT'))
    def test_policy_denied(self):
        self.assertFalse(b.empty_rules('*filter\n:INPUT DROP [0:0]\nCOMMIT'))
    def test_rule_denied(self):
        self.assertFalse(b.empty_rules('*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\nCOMMIT'))
    def test_custom_chain_denied(self):
        self.assertFalse(b.empty_rules('*filter\n:FOO - [0:0]\nCOMMIT'))
    def test_native_nft_denied(self):
        self.assertFalse(b.empty_nft('{"nftables":[{"table":{"family":"inet","name":"f"}}]}'))
    def test_empty_nft(self):
        self.assertTrue(b.empty_nft('{"nftables":[{"metainfo":{}}]}'))
    def test_bad_archive(self):
        with self.assertRaises(b.Stop):b.asset_bytes(b'bad')
    def test_apt_new_only(self):
        with patch.object(b,'text',return_value='Inst qrencode (4.1 Debian)\nConf qrencode (4.1 Debian)'):
            self.assertEqual(b.apt_plan(['qrencode'])['install'],['qrencode'])
    def test_apt_upgrade_stop(self):
        with patch.object(b,'text',return_value='Inst libqrencode4 [4.1] (4.2 Debian)'):
            with self.assertRaises(b.Stop):b.apt_plan(['qrencode'])
    def test_apt_removal_stop(self):
        with patch.object(b,'text',return_value='Remv curl [7.0]'):
            with self.assertRaises(b.Stop):b.apt_plan(['qrencode'])
    def test_missing_deps_stop_before_stage(self):
        with patch.object(b,'preflight',return_value={'prepare_ready':False}):
            with self.assertRaises(b.Stop):b.prepare(req('EGRESS'),Path('/nonexistent'))
    def test_wrong_acquisition_mode(self):
        with patch.object(b,'preflight',return_value={'prepare_ready':True,'uid_candidate':900}):
            with self.assertRaises(b.Stop):b.prepare(req('EGRESS'),None)
    def test_request_validation(self):
        with self.assertRaises(ValueError):dataclasses.replace(req('EGRESS'),listen_port=0)
    def test_no_follow(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'link';p.symlink_to('/etc/passwd')
            with self.assertRaises(OSError):b.safe_read(p,100000)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'p';b.write_new(p,b'one')
            with self.assertRaises(FileExistsError):b.write_new(p,b'two')
            self.assertEqual(p.read_bytes(),b'one')
    def test_peer_mode_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'peer';p.write_text('{}');p.chmod(0o644)
            with self.assertRaises(b.Stop):b.load_peer(p,req('EDGE'))

def req(role):
    if role=='EGRESS':return b.Request(role,'10.20.2.2',8443,'10.20.1.1',443,'ens3','ens3','example.com')
    return b.Request(role,'10.20.1.1',443,'10.20.2.2',8443,'ens4','ens4','example.com')

class RealStage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assets=b.asset_bytes(Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes())
    def test_stage_two_roles(self):
        with tempfile.TemporaryDirectory(prefix='kit07b-test-') as tmp:
            root=Path(tmp);eg=root/'egress';ed=root/'edge';eg.mkdir(mode=0o700);ed.mkdir(mode=0o700)
            b.atomic_json(eg/'prepare-status.json',{'status':'PREPARE_IN_PROGRESS'})
            a=b.materialize(eg,req('EGRESS'),901,self.assets)
            b.verify_stage(eg)
            b.atomic_json(eg/'prepare-status.json',{'status':'PREPARED_NOT_ACTIVATED'})
            b.verify_stage(eg)
            peer=b.load_peer(eg/'private/peer-for-edge.json',req('EDGE'))
            c=b.materialize(ed,req('EDGE'),902,self.assets,peer)
            b.verify_stage(ed)
            self.assertFalse(a['activation_authorized']);self.assertFalse(c['activation_authorized'])
            state=decode(Journal(ed/'private').load()['current'])
            self.assertFalse(state.profiles)
            self.assertEqual(state.peer,peer)
            self.assertNotEqual(state.local.private_key, json.loads((eg/'private/egress-state.json').read_text())['local']['private_key'])
            self.assertEqual((eg/'private/peer-for-edge.json').stat().st_mode&0o777,0o600)
            self.assertNotIn('private_key',json.loads((eg/'private/peer-for-edge.json').read_text()))
            from firewall_coexist import batch
            self.assertEqual((ed/'templates/firewall.nft.json').read_bytes(),batch(req('EDGE').bind_uid(902)))
            (ed/'private/config.json').write_text('{}')
            with self.assertRaises(b.Stop):b.verify_stage(ed)
    def test_prepare_offline(self):
        with tempfile.TemporaryDirectory(prefix='kit07b-test-') as tmp:
            stage=Path(tmp)/'stage'
            with patch.object(b,'STAGE',stage), patch.object(b,'preflight',return_value={'prepare_ready':True,'uid_candidate':904}) as check:
                out=b.prepare(req('EGRESS'),Path(os.environ['KIT_XRAY_ARCHIVE']))
                self.assertEqual(check.call_count,2)
                self.assertEqual(out['status'],'PREPARED_NOT_ACTIVATED')
                self.assertFalse(out['activation_authorized'])
                self.assertEqual(b.read_json(stage/'prepare-status.json')['status'],'PREPARED_NOT_ACTIVATED')
                b.verify_stage(stage)
                with self.assertRaises(FileExistsError):b.prepare(req('EGRESS'),Path(os.environ['KIT_XRAY_ARCHIVE']))
    def test_prepare_online_mock_transport(self):
        original=b.run
        raw=Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes()
        def transport(args,**kw):
            if args[0]=='/usr/bin/curl':
                self.assertEqual(args[-1],b.XRAY_URL)
                self.assertIn('--proto-redir',args)
                Path(args[args.index('--output')+1]).write_bytes(raw)
                return b''
            return original(args,**kw)
        with tempfile.TemporaryDirectory(prefix='kit07b-test-') as tmp:
            stage=Path(tmp)/'stage'
            with patch.object(b,'STAGE',stage), patch.object(b,'preflight',return_value={'prepare_ready':True,'uid_candidate':905}), patch.object(b,'run',side_effect=transport):
                self.assertEqual(b.prepare(req('EGRESS'),None,online=True)['status'],'PREPARED_NOT_ACTIVATED')
                b.verify_stage(stage)
    def test_incomplete_stage_marker(self):
        with tempfile.TemporaryDirectory(prefix='kit07b-test-') as tmp:
            stage=Path(tmp)/'stage'
            with patch.object(b,'STAGE',stage), patch.object(b,'preflight',return_value={'prepare_ready':True,'uid_candidate':906}),patch.object(b,'materialize',side_effect=RuntimeError('injected')):
                with self.assertRaises(b.Stop):b.prepare(req('EGRESS'),Path(os.environ['KIT_XRAY_ARCHIVE']))
                self.assertEqual(b.read_json(stage/'prepare-status.json')['status'],'PREPARE_IN_PROGRESS')
                self.assertFalse((stage/'stage.json').exists())
    def test_stage_manifest_extra(self):
        with tempfile.TemporaryDirectory(prefix='kit07b-test-') as tmp:
            root=Path(tmp);b.materialize(root,req('EGRESS'),903,self.assets)
            b.write_new(root/'unexpected',b'foreign')
            with self.assertRaises(b.Stop):b.verify_stage(root)

if __name__=='__main__':unittest.main()
