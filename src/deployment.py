"""07A pure deployment contract. Rendering only: no files, subprocesses or network writes."""
from dataclasses import dataclass
import ipaddress
import re
from cascade_model import Local, Peer, Edge, domain, port, egress_config
from security_model import secured_edge_config

# Same private/special IPv4 denials as accepted 05C. Future live adapter must
# also prove absence of conflicting native nft hooks and route/UID drift.
PRIVATE = ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3')
PORTS=(443,8443,9443)

def need(ok,code):
    if not ok: raise ValueError(code)

def address(v):
    need(type(v) is str,'IPV4_FORMAT')
    try: a=ipaddress.IPv4Address(v)
    except ValueError: raise ValueError('IPV4_FORMAT') from None
    # Private links permitted by the same model for isolated tests; production
    # public reachability is a separate required gate, not inferred here.
    need(a.is_global and not a.is_multicast or any(a in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')), 'IPV4_SCOPE')
    need(str(a)==v,'IPV4_CANONICAL')
    return v

def iface(v):
    need(type(v) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',v) and v!='lo','INTERFACE_FORMAT')
    return v

@dataclass(frozen=True)
class NodeSpec:
    role: str
    address: str # advertised client/peer address, not inferred from bind address
    listen_port: int
    peer_address: str # EDGE: EGRESS endpoint; EGRESS: observed EDGE source
    peer_port: int # EDGE: EGRESS listener; EGRESS: EDGE listener metadata only
    peer_iface: str # EDGE outgoing route; EGRESS incoming peer interface
    traffic_iface: str # explicitly selected accounting interface
    service_uid: int
    target_host: str # same SNI on both nodes, verified separately
    bind_ipv4: bool=False # explicit EGRESS address binding after replacement
    managed_ipv4: bool=False # provider-routed /32, added only by KIT guard
    def __post_init__(self):
        need(type(self.bind_ipv4) is bool and type(self.managed_ipv4) is bool,'ADDRESS_MODE')
        need(not self.bind_ipv4 or self.role=='EGRESS','ADDRESS_MODE')
        need(not self.managed_ipv4 or self.bind_ipv4,'ADDRESS_MODE')
        if self.bind_ipv4: need(ipaddress.IPv4Address(self.address).is_global and not ipaddress.IPv4Address(self.address).is_multicast,'PUBLIC_IPV4_REQUIRED')
        need(self.role in ('EDGE','EGRESS'),'ROLE')
        address(self.address);address(self.peer_address)
        need(self.address!=self.peer_address,'DISTINCT_NODES')
        port(self.listen_port);port(self.peer_port)
        iface(self.peer_iface);iface(self.traffic_iface)
        need(type(self.service_uid) is int and 0<self.service_uid<2**32-1,'SERVICE_UID')
        need(domain(self.target_host)==self.target_host,'TARGET_CANONICAL')


def choose_port(preferred,busy):
    port(preferred)
    need(isinstance(busy,(list,tuple,set,frozenset)),'PORT_INVENTORY')
    for p in busy:port(p)
    free=next((p for p in dict.fromkeys((preferred,*PORTS)) if p not in busy),None)
    return {'port':free,'decision':'STOP' if free is None else 'REVIEW_ALTERNATIVE' if free!=preferred else 'LOCAL_CANDIDATE','external_reachability':'NOT_TESTED','install_authorized':False}


def config(spec,local,peer=None,credential=None,profiles=()):
    need(isinstance(spec,NodeSpec) and isinstance(local,Local),'MODEL')
    need((local.address,local.port,local.server_name,local.target)==(spec.address,spec.listen_port,spec.target_host,spec.target_host+':443'),'LOCAL_SPEC_DRIFT')
    if spec.role=='EDGE':
        need(isinstance(peer,Peer) and credential is None,'EDGE_PEER')
        need((peer.address,peer.port,peer.server_name)==(spec.peer_address,spec.peer_port,spec.target_host),'PEER_SPEC_DRIFT')
        return secured_edge_config(Edge(local,peer,profiles))
    need(peer is None and not profiles and credential is not None,'EGRESS_PARAMETERS')
    cfg=egress_config(local,credential)
    if spec.bind_ipv4:
        cfg['inbounds'][0]['listen']=spec.address
        cfg['outbounds'][1]['sendThrough']=spec.address
    return cfg


def firewall_policy(s,family):
    need(isinstance(s,NodeSpec) and type(family) is int and family in (4,6),'POLICY_PARAMETERS')
    chains=['KIT_XRAY_OUT']
    rules=[f'-A OUTPUT -m owner --uid-owner {s.service_uid} -j KIT_XRAY_OUT']
    if s.role=='EGRESS' or family==6:
        chains.append('KIT_XRAY_IN')
        rules.append(f'-A INPUT -p tcp -m tcp --dport {s.listen_port} -j KIT_XRAY_IN')
        if family==4:
            rules.append(f'-A KIT_XRAY_IN -s {s.peer_address}/32 -i {s.peer_iface} -j ACCEPT')
        rules.append('-A KIT_XRAY_IN -j DROP')
    if family==4:
        rules.append('-A KIT_XRAY_OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT')
        if s.role=='EDGE':
            rules.append(f'-A KIT_XRAY_OUT -d {s.peer_address}/32 -o {s.peer_iface} -p tcp -m tcp --dport {s.peer_port} -j ACCEPT')
        else:
            rules.append('-A KIT_XRAY_OUT -m addrtype --dst-type LOCAL -j DROP')
            rules.extend(f'-A KIT_XRAY_OUT -d {n} -j DROP' for n in PRIVATE)
            rules.append('-A KIT_XRAY_OUT -j RETURN')
    if family==6 or s.role=='EDGE':rules.append('-A KIT_XRAY_OUT -j DROP')
    return tuple(chains),tuple(rules)


def restore_text(s,family):
    """Candidate for clean baseline only. Not a command to execute."""
    chains,rules=firewall_policy(s,family)
    return ('*filter\n'+'\n'.join(':'+n+' - [0:0]' for n in chains)+'\n'+'\n'.join(rules)+'\nCOMMIT\n').encode()


def xray_unit(s):
    """Candidate template; guard and boot-check implementation still required."""
    need(isinstance(s,NodeSpec),'MODEL')
    cap='CAP_NET_BIND_SERVICE' if s.listen_port<1024 else ''
    boot='ExecStartPre=+/usr/bin/python3 -I -B /usr/local/sbin/cascade --boot-check %d/config.json\n' if s.role=='EDGE' else ''
    return f'''[Unit]
Description=OUR-CASCADE KIT Xray
Wants=network-online.target
After=network-online.target our-cascade-kit-guard.service our-cascade-kit-traffic.service
BindsTo=our-cascade-kit-guard.service
StartLimitIntervalSec=60s
StartLimitBurst=5

[Service]
Type=exec
User=kit-xray
Group=kit-xray
WorkingDirectory=/opt/our-cascade-kit
LoadCredential=config.json:/etc/our-cascade-kit/config.json
ExecStartPre=+/usr/bin/python3 -I -B /etc/our-cascade-kit/guard.py verify
{boot}ExecStartPre=/opt/our-cascade-kit/xray run -test -config %d/config.json
ExecStart=/opt/our-cascade-kit/xray run -config %d/config.json
NoNewPrivileges=yes
CapabilityBoundingSet={cap}
AmbientCapabilities={cap}
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
UMask=0077
LimitCORE=0
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
'''
