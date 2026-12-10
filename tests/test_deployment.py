import dataclasses, hashlib, json, os, pathlib, subprocess, tempfile, unittest, uuid, zipfile
from cascade_model import Local, Peer, Edge, profile_link, new_short_id
from local_tools import generate_keypair
from deployment import NodeSpec, choose_port, config, restore_text, xray_unit, firewall_policy

ARCHIVE_PIN='b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'
BIN_PIN='e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'

def spec(role='EDGE',listen=443,peer=8443):
    return NodeSpec(role,'10.42.1.1',listen,'10.42.2.2',peer,'eth7','enp2s0',1107,'example.com')

class Contract(unittest.TestCase):
    def test_role(self):
        with self.assertRaises(ValueError):dataclasses.replace(spec(),role='SOLO')
    def test_same_address(self):
        with self.assertRaises(ValueError):dataclasses.replace(spec(),peer_address='10.42.1.1')
    def test_uid(self):
        for uid in (0,-1,True,2**32-1):
            with self.assertRaises(ValueError):dataclasses.replace(spec(),service_uid=uid)
    def test_interface(self):
        for name in ('lo','eth0\n-A INPUT','eth0+','*','x'*16):
            with self.assertRaises(ValueError):dataclasses.replace(spec(),peer_iface=name)
    def test_ip_scope(self):
        for ip in ('127.0.0.1','0.0.0.0','224.0.0.1','169.254.1.1','10.42.1.1\n','::1'):
            with self.assertRaises(ValueError):dataclasses.replace(spec(),peer_address=ip)
    def test_target(self):
        for target in ('example.com:443','EXAMPLE.com','foo','foo\n.example.com'):
            with self.assertRaises(ValueError):dataclasses.replace(spec(),target_host=target)
    def test_ports(self):
        self.assertEqual(choose_port(443,[])['decision'],'LOCAL_CANDIDATE')
        self.assertEqual(choose_port(443,[443])['port'],8443)
        self.assertEqual(choose_port(443,[443,8443])['port'],9443)
        self.assertEqual(choose_port(443,[443,8443,9443])['decision'],'STOP')
        self.assertFalse(choose_port(443,[])['install_authorized'])
        with self.assertRaises(ValueError):choose_port(443,[True])
    def test_edge_policy(self):
        text=restore_text(spec(),4).decode()
        self.assertIn('--uid-owner 1107',text)
        self.assertIn('-d 10.42.2.2/32 -o eth7 -p tcp -m tcp --dport 8443 -j ACCEPT',text)
        self.assertNotIn('--dport 443 -j ACCEPT',text)
        self.assertIn('--ctdir REPLY',text)
        self.assertTrue(text.endswith('-A KIT_XRAY_OUT -j DROP\nCOMMIT\n'))
    def test_egress_policy(self):
        text=restore_text(spec('EGRESS',9443,443),4).decode()
        self.assertIn('--dport 9443 -j KIT_XRAY_IN',text)
        self.assertIn('-s 10.42.2.2/32 -i eth7 -j ACCEPT',text)
        self.assertIn('-A KIT_XRAY_IN -j DROP',text)
        self.assertIn('--dst-type LOCAL -j DROP',text)
        self.assertIn('-d 10.0.0.0/8 -j DROP',text)
        self.assertNotIn('--dport 443 -j KIT_XRAY_IN',text)
    def test_ipv6(self):
        for role in ('EDGE','EGRESS'):
            _,rules=firewall_policy(spec(role),6)
            self.assertIn('-A KIT_XRAY_OUT -j DROP',rules)
            self.assertIn('-A KIT_XRAY_IN -j DROP',rules)
            self.assertFalse(any('-j ACCEPT' in r for r in rules))
    def test_no_global_changes(self):
        for role in ('EDGE','EGRESS'):
            for family in (4,6):
                text=restore_text(spec(role),family).decode()
                for token in ('-F','-P ',':INPUT ',':OUTPUT ',':FORWARD ','*nat','-A FORWARD'):
                    self.assertNotIn(token,text)
    def test_unit(self):
        low=xray_unit(spec());high=xray_unit(spec('EGRESS',8443))
        self.assertIn('AmbientCapabilities=CAP_NET_BIND_SERVICE\n',low)
        self.assertIn('CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n',low)
        self.assertIn('AmbientCapabilities=\n',high)
        self.assertIn('CapabilityBoundingSet=\n',high)
        self.assertIn('BindsTo=our-cascade-kit-guard.service',low)
        self.assertIn('--boot-check',low)
        self.assertNotIn('--boot-check',high)

class XrayConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p=pathlib.Path(os.environ['KIT_XRAY_ARCHIVE'])
        if hashlib.sha256(p.read_bytes()).hexdigest()!=ARCHIVE_PIN:raise RuntimeError('ARCHIVE_PIN')
        cls.tmp=tempfile.TemporaryDirectory(prefix='kit07a-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=pathlib.Path(cls.tmp.name)
        with zipfile.ZipFile(p) as z:
            if z.testzip() is not None:raise RuntimeError('ARCHIVE_CRC')
            raw=z.read('xray')
        if hashlib.sha256(raw).hexdigest()!=BIN_PIN:raise RuntimeError('XRAY_PIN')
        cls.x=cls.root/'xray';cls.x.write_bytes(raw);cls.x.chmod(0o700)
        cls.keys=[generate_keypair(cls.x) for _ in range(2)]
    def models(self,edge_port,peer_port):
        e=spec('EDGE',edge_port,peer_port)
        g=NodeSpec('EGRESS',e.peer_address,peer_port,e.address,edge_port,'eth8','eth9',1202,e.target_host)
        l=Local(e.address,e.listen_port,e.target_host,e.target_host+':443',*self.keys[0],new_short_id())
        r=Local(g.address,g.listen_port,g.target_host,g.target_host+':443',*self.keys[1],new_short_id())
        cred=str(uuid.uuid4());peer=Peer(r.address,r.port,r.server_name,r.password,r.short_id,cred)
        return e,g,l,r,peer,cred
    def check_xray(self,cfg):
        p=self.root/'config.json'
        with p.open('w') as f:os.fchmod(f.fileno(),0o600);json.dump(cfg,f)
        out=subprocess.run([str(self.x),'run','-test','-config',str(p)],capture_output=True,timeout=20,cwd=self.root)
        self.assertEqual(out.returncode,0,'XRAY_CONFIG_TEST_FAILED')
    def test_edge_443_egress_8443(self):
        e,g,l,r,p,c=self.models(443,8443)
        cfg=config(e,l,p)
        self.assertEqual(cfg['inbounds'][0]['streamSettings']['realitySettings']['target'],p.address+':8443')
        self.assertEqual([x['protocol'] for x in cfg['outbounds']],['blackhole','vless'])
        self.check_xray(cfg)
    def test_edge_9443_egress_443_profile(self):
        e,g,l,r,p,c=self.models(9443,443)
        model,profile=Edge(l,p).create('test')
        cfg=config(e,l,p,profiles=model.profiles)
        self.assertEqual(cfg['inbounds'][0]['port'],9443)
        self.assertIn(':9443?',profile_link(model,profile))
        self.check_xray(cfg)
    def test_egress_443(self):
        e,g,l,r,p,c=self.models(9443,443)
        cfg=config(g,r,credential=c)
        self.assertEqual(cfg['inbounds'][0]['port'],443)
        self.check_xray(cfg)
    def test_egress_8443(self):
        e,g,l,r,p,c=self.models(443,8443)
        self.check_xray(config(g,r,credential=c))
    def test_mismatch(self):
        e,g,l,r,p,c=self.models(443,8443)
        with self.assertRaises(ValueError):config(dataclasses.replace(e,peer_port=9443),l,p)
        with self.assertRaises(ValueError):config(dataclasses.replace(e,listen_port=9443),l,p)
        with self.assertRaises(ValueError):config(g,r,p,credential=c)

if __name__=='__main__':unittest.main()
