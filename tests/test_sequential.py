import dataclasses, json, os, tempfile, unittest, uuid
from pathlib import Path
from contextlib import nullcontext
from unittest.mock import patch, Mock
import installer_prepare as p
import installer_apply as a
import installer_acceptance as ac
import installer_guided as g
from cascade_model import Local, Peer, Edge, new_short_id
from local_tools import generate_keypair
from test_installer_prepare import req
from test_guided import args

class Sequential(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assets=p.asset_bytes(Path(os.environ['KIT_XRAY_ARCHIVE']).read_bytes())
    def fixture(self,root):
        x=root/'xray';x.write_bytes(self.assets['xray']);x.chmod(0o700)
        k1=generate_keypair(x);k2=generate_keypair(x)
        peer=Peer('9.9.9.9',8443,g.TARGET,k2[1],new_short_id(),str(uuid.uuid4()))
        model=Edge(Local('8.8.8.8',9443,g.TARGET,g.TARGET+':443',*k1,new_short_id()),peer)
        f=root/'peer-for-edge.json';envelope={'schema':1,'edge_address':model.local.address,'edge_port':model.local.port,'peer':dataclasses.asdict(peer)}
        p.write_new(f,p.canonical_json(envelope));return x,model,f,envelope
    def test_peer_transfer_and_real_config(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);x,m,f,d=self.fixture(root)
            self.assertEqual(p.read_peer_transfer(f),(d,m.peer))
            r=p.Request('EDGE',m.local.address,m.local.port,m.peer.address,m.peer.port,'ens3','ens3',g.TARGET)
            self.assertEqual(p.load_peer(f,r),m.peer)
            with self.assertRaises(p.Stop):p.load_peer(f,dataclasses.replace(r,listen_port=443))
            cfg=ac.peer_client_config(34567,m)
            self.assertEqual(cfg['inbounds'][0]['listen'],'127.0.0.1')
            self.assertEqual([o['protocol'] for o in cfg['outbounds']],['blackhole','vless'])
            self.assertEqual(cfg['routing']['rules'][0]['outboundTag'],'egress')
            c=root/'cfg.json';p.write_new(c,p.canonical_json(cfg));p.run([str(x),'run','-test','-config',str(c)])
    def test_infer_edge_addresses_and_ports(self):
        with tempfile.TemporaryDirectory() as t:
            x,m,f,d=self.fixture(Path(t))
            v=args();v.address=v.peer_address=v.listen_port=v.peer_port=None
            with patch.object(g,'PEER',f):g.configure_args(v)
            self.assertEqual((v.address,v.listen_port,v.peer_address,v.peer_port),('8.8.8.8',9443,'9.9.9.9',8443))
    def test_refuse_argument_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            x,m,f,d=self.fixture(Path(t))
            with patch.object(g,'PEER',f),self.assertRaises(p.Stop):g.configure_args(args())
    def test_invalid_mode_peer_refused(self):
        with tempfile.TemporaryDirectory() as t:
            x,m,f,d=self.fixture(Path(t));f.chmod(0o644)
            with self.assertRaises(p.Stop):p.read_peer_transfer(f)
    def test_egress_no_witness_before_target_control(self):
        s=req('EGRESS').bind_uid(901)
        with patch.object(a,'stage_lock',return_value=nullcontext()),patch.object(a,'prepared',return_value=({},s,{},'key')),patch.object(a,'safe_read',return_value=b'stage'),patch.object(a,'target_control',side_effect=p.Stop('TARGET_FAIL')) as target,patch.object(a,'run') as command,patch.object(a,'atomic_json') as record,patch.object(a,'witness_valid') as witness:
            with self.assertRaisesRegex(p.Stop,'TARGET_FAIL'):a.apply(sequential=True)
            target.assert_called_once_with(s);witness.assert_not_called();command.assert_not_called();record.assert_not_called()
    def test_edge_probe_failure_stops_before_writes(self):
        s=req('EDGE').bind_uid(901)
        with patch.object(a,'stage_lock',return_value=nullcontext()),patch.object(a,'prepared',return_value=({},s,{},'key')),patch.object(a,'safe_read',return_value=b'stage'),patch.object(ac,'peer_before_apply',side_effect=p.Stop('PEER_FAIL')) as probe,patch.object(a,'run') as command,patch.object(a,'atomic_json') as record:
            with self.assertRaisesRegex(p.Stop,'PEER_FAIL'):a.apply(sequential=True)
            probe.assert_called_once_with(a.STAGE);command.assert_not_called();record.assert_not_called()
    def test_acceptance_failure_stops_owned_service(self):
        st={'status':'LOCAL_ACTIVE_DATA_PLANE_UNTESTED'};s=req('EGRESS').bind_uid(901)
        with patch.object(ac,'egress',side_effect=p.Stop('FAIL')),patch.object(a,'read_json',return_value=st),patch.object(a,'sysctl') as ctl,patch.object(p,'verify_stage',return_value={'spec':dataclasses.asdict(s)}),patch.object(a,'listen_free',return_value=True),patch.object(a,'atomic_json') as record:
            with self.assertRaisesRegex(p.Stop,'LOCAL_ACCEPTANCE_FAILED_STOPPED_REVIEW'):g.automatic_accept('EGRESS')
            self.assertEqual([c.args for c in ctl.call_args_list],[('stop',a.UNIT),('disable',a.UNIT)])
            self.assertEqual(record.call_args.args[1]['status'],'LOCAL_ACCEPTANCE_FAILED_STOPPED_REVIEW')
    def test_accepted_status(self):
        with patch.object(ac,'edge'),patch.object(a,'read_json',return_value={'status':'LOCAL_ACTIVE_DATA_PLANE_UNTESTED'}),patch.object(a,'atomic_json') as record:
            g.automatic_accept('EDGE');self.assertEqual(record.call_args.args[1]['status'],'LOCAL_ACCEPTANCE_PASS_EXTERNAL_UNTESTED')
    def test_export_exact_private_file_no_secret_output(self):
        import contextlib, io, stat
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);x,m,f,d=self.fixture(root)
            out=root/'export.json';stage=root/'stage';stage.mkdir(mode=0o700);(stage/'private').mkdir(mode=0o700)
            raw=p.canonical_json(dataclasses.asdict(m.peer));p.write_new(stage/'private/peer-for-edge.json',raw)
            r=p.Request('EGRESS',m.peer.address,m.peer.port,m.local.address,m.local.port,'ens3','ens3',g.TARGET)
            capture=io.StringIO()
            with patch.object(p,'STAGE',stage),patch.object(p,'verify_stage',return_value={'files':{'private/peer-for-edge.json':p.sha(raw)}}),patch.object(g,'PEER',out),contextlib.redirect_stdout(capture):
                g.export_peer(r)
                with self.assertRaises(FileExistsError):g.export_peer(r)
            self.assertEqual(p.read_peer_transfer(out),(d,m.peer))
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o600)
            for secret in (m.peer.credential,m.peer.password,m.peer.short_id):self.assertNotIn(secret,capture.getvalue())
    def test_export_bad_pin_stops(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);x,m,f,d=self.fixture(root)
            out=root/'export.json';stage=root/'stage';stage.mkdir(mode=0o700);(stage/'private').mkdir(mode=0o700)
            p.write_new(stage/'private/peer-for-edge.json',p.canonical_json(dataclasses.asdict(m.peer)))
            r=p.Request('EGRESS',m.peer.address,m.peer.port,m.local.address,m.local.port,'ens3','ens3',g.TARGET)
            with patch.object(p,'STAGE',stage),patch.object(p,'verify_stage',return_value={'files':{'private/peer-for-edge.json':'0'*64}}),patch.object(g,'PEER',out):
                with self.assertRaisesRegex(p.Stop,'PEER_EXPORT_PIN'):g.export_peer(r)
            self.assertFalse(out.exists())
