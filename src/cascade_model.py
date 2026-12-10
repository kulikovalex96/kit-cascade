"""KIT-03 candidate Xray configuration and profile model. No system writes.
Only a reviewed, tested runtime adapter may activate the generated configs.
"""
import base64
import ipaddress
import re
import secrets
import uuid
from dataclasses import dataclass, replace, field
from urllib.parse import urlencode, quote

FLOW = 'xtls-rprx-vision'

def check(ok, code):
    if not ok:
        raise ValueError(code)

def key(v):
    check(isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9_-]{43}',v), 'KEY_FORMAT')
    raw=base64.urlsafe_b64decode(v+'=')
    check(len(raw)==32 and any(raw) and base64.urlsafe_b64encode(raw).decode().rstrip('=')==v, 'KEY_FORMAT')
    return v

def name(v):
    check(isinstance(v,str) and 1<=len(v)<=80 and v==v.strip() and all(c.isprintable() for c in v), 'NAME_FORMAT')
    return v

def domain(v):
    check(isinstance(v,str) and len(v)<=253 and '.' in v and all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',x) for x in v.split('.')), 'DOMAIN_FORMAT')
    return v.lower()

def ipv4(v):
    check(isinstance(v,str), 'IPV4_FORMAT')
    try: a=ipaddress.IPv4Address(v)
    except (ValueError,TypeError): raise ValueError('IPV4_FORMAT') from None
    check(not (a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local), 'IPV4_SCOPE')
    return str(a)

def port(v):
    check(type(v) is int and 1<=v<=65535, 'PORT_FORMAT'); return v

def sid(v):
    check(isinstance(v,str) and re.fullmatch(r'[0-9a-f]{16}',v), 'SHORT_ID_FORMAT'); return v

def uid(v):
    try: u=uuid.UUID(v)
    except (ValueError,TypeError,AttributeError): raise ValueError('UUID_FORMAT') from None
    check(u.version==4 and str(u)==v, 'UUID_FORMAT'); return v

@dataclass(frozen=True)
class Peer:
    address: str
    port: int
    server_name: str
    password: str = field(repr=False)
    short_id: str = field(repr=False)
    credential: str = field(repr=False)
    def __post_init__(self):
        ipv4(self.address); port(self.port); domain(self.server_name); key(self.password); sid(self.short_id); uid(self.credential)

@dataclass(frozen=True)
class Local:
    address: str
    port: int
    server_name: str
    target: str
    private_key: str = field(repr=False)
    password: str = field(repr=False)
    short_id: str = field(repr=False)
    def __post_init__(self):
        ipv4(self.address); port(self.port); domain(self.server_name)
        # Explicit target hostname and fixed port; target reachability and safety are separate gates.
        check(isinstance(self.target,str) and self.target.endswith(':443'), 'TARGET_FORMAT')
        domain(self.target[:-4]); key(self.private_key); key(self.password); sid(self.short_id)
        check(self.private_key!=self.password, 'KEYPAIR_FORMAT')

@dataclass(frozen=True)
class Profile:
    name: str
    credential: str = field(repr=False)
    def __post_init__(self): name(self.name); uid(self.credential)

@dataclass(frozen=True)
class Edge:
    local: Local = field(repr=False)
    peer: Peer = field(repr=False)
    profiles: tuple = field(default=(),repr=False)
    def __post_init__(self):
        check(self.local.address!=self.peer.address, 'DISTINCT_NODES')
        check(self.local.password!=self.peer.password and self.local.short_id!=self.peer.short_id, 'DISTINCT_MATERIAL')
        check(type(self.profiles) is tuple and all(isinstance(p,Profile) for p in self.profiles), 'PROFILES_FORMAT')
        check(len({p.name.casefold() for p in self.profiles})==len(self.profiles), 'DUPLICATE_NAME')
        check(len({p.credential for p in self.profiles})==len(self.profiles), 'DUPLICATE_UUID')
        check(all(p.credential!=self.peer.credential for p in self.profiles), 'SHARED_CREDENTIAL')
    def create(self, label):
        p=Profile(name(label),str(uuid.uuid4()))
        return replace(self,profiles=self.profiles+(p,)),p
    def revoke(self, index):
        check(type(index) is int and 0<=index<len(self.profiles), 'PROFILE_NOT_FOUND')
        return replace(self,profiles=self.profiles[:index]+self.profiles[index+1:])


def new_short_id(): return secrets.token_hex(8)

def parse_x25519(output):
    """Accept known labels only, redact all errors. No command execution here."""
    found={}
    for line in output.splitlines():
        label,sep,value=line.partition(':')
        if label in ('PrivateKey','Private key','Password','Password (PublicKey)','Public key'):
            k='private' if label in ('PrivateKey','Private key') else 'password'
            check(sep and k not in found,'KEY_OUTPUT_FORMAT'); found[k]=key(value.strip())
    check(set(found)=={'private','password'} and found['private']!=found['password'],'KEY_OUTPUT_FORMAT')
    return found['private'],found['password']

def inbound(local, credentials):
    return {'tag':'kit-in','listen':'0.0.0.0','port':local.port,'protocol':'vless',
            'settings':{'clients':[{'id':v,'flow':FLOW} for v in credentials],'decryption':'none'},
            'streamSettings':{'network':'raw','security':'reality','realitySettings':{
                'target':local.target,'serverNames':[local.server_name],'privateKey':local.private_key,'shortIds':[local.short_id],
                **{n:{'afterBytes':1048576,'bytesPerSec':131072,'burstBytesPerSec':524288} for n in ('limitFallbackUpload','limitFallbackDownload')}}}}

def edge_config(edge):
    p=edge.peer
    return {'log':{'loglevel':'warning','access':'none'},'inbounds':[inbound(edge.local,[v.credential for v in edge.profiles])],
            'outbounds':[{'tag':'block','protocol':'blackhole'}, {'tag':'egress','protocol':'vless',
                'settings':{'vnext':[{'address':p.address,'port':p.port,'users':[{'id':p.credential,'encryption':'none','flow':FLOW}]}]},
                'streamSettings':{'network':'raw','security':'reality','realitySettings':{'serverName':p.server_name,'fingerprint':'chrome','password':p.password,'shortId':p.short_id}}}],
            'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','inboundTag':['kit-in'],'outboundTag':'egress'}]}}

def egress_config(local, credential):
    uid(credential)
    return {'log':{'loglevel':'warning','access':'none'},'inbounds':[inbound(local,[credential])],
            'outbounds':[{'tag':'block','protocol':'blackhole'},{'tag':'exit','protocol':'freedom'}],
            'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','inboundTag':['kit-in'],'outboundTag':'exit'}]}}

def profile_link(edge, profile):
    check(profile in edge.profiles,'PROFILE_NOT_ACTIVE')
    l=edge.local
    return 'vless://'+profile.credential+'@'+l.address+':'+str(l.port)+'?'+urlencode({'encryption':'none','security':'reality','type':'tcp','flow':FLOW,'sni':l.server_name,'fp':'chrome','pbk':l.password,'sid':l.short_id})+'#'+quote(profile.name,safe='')
