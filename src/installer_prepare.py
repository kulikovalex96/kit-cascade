"""07B: read-only host inspection and private, staged installation preparation.
No APT apply, account creation, unit registration, firewall apply or service start.
This is the first operational phase, NOT a completed installer.
"""
import argparse, dataclasses, grp, hashlib, io, json, os, pwd, re, stat, subprocess, sys, tempfile, uuid, zipfile
from pathlib import Path
from cascade_model import Local, Peer, Edge, new_short_id
from deployment import NodeSpec, choose_port, config, restore_text, xray_unit, address, iface, domain, port
from local_state import atomic_json, sync_dir, read_json
from package_inventory import XRAY_SHA256, XRAY_URL, MAX_ARCHIVE_BYTES
from profile_journal import Journal
from local_tools import generate_keypair
from traffic_linux import sample_linux

BIN_PIN='e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
ASSETS={'xray','geoip.dat','geosite.dat','README.md','LICENSE'}
STAGE=Path('/var/lib/our-cascade-kit-stage')
DEPS=Path('/var/lib/our-cascade-kit-dependencies')
CONFLICTS=('/opt/our-cascade-kit','/etc/our-cascade-kit','/var/lib/our-cascade-kit','/usr/local/sbin/cascade','/usr/local/sbin/kit-traffic','/var/lib/our-cascade-kit-bootstrap-incomplete')
UNITS=('our-cascade-kit-xray.service','our-cascade-kit-guard.service','our-cascade-kit-traffic.service','our-cascade-kit-checkpoint.service','our-cascade-kit-checkpoint.timer')
MANAGERS=('ufw.service','firewalld.service','nftables.service','netfilter-persistent.service','iptables.service','ip6tables.service','docker.service','podman.service','kubelet.service','fail2ban.service','tailscaled.service')
PACKAGES=('python3','systemd','iproute2','iptables','nftables','curl','ca-certificates','passwd','util-linux','qrencode')
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','HOME':'/root'}
class Stop(RuntimeError): pass

def need(ok,code):
    if not ok: raise Stop(code)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def run(args, *, accepted=(0,), timeout=30, input=None):
    try:
        q=subprocess.run(args,input=input,capture_output=True,timeout=timeout,env=ENV)
    except (OSError,subprocess.TimeoutExpired): raise Stop('COMMAND_UNAVAILABLE_OR_TIMEOUT') from None
    need(q.returncode in accepted,'COMMAND_FAILED_'+Path(args[0]).name.upper().replace('-','_'))
    return q.stdout

def text(args,**kw): return run(args,**kw).decode('utf-8','strict').strip()

def trusted_dir(p):
    p=Path(p); s=p.lstat()
    need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNTRUSTED_PARENT')

def safe_read(p,limit,private=False,allow_empty=False):
    p=Path(p); fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and (0 if allow_empty else 1)<=s.st_size<=limit,'UNSAFE_INPUT')
        if private: need(s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_nlink==1,'UNSAFE_PRIVATE_INPUT')
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(limit+1)
        t=os.fstat(fd)
        need(len(raw)==s.st_size and (s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_size,t.st_mtime_ns,t.st_ctime_ns),'INPUT_CHANGED')
        return raw
    finally: os.close(fd)

def asset_bytes(raw):
    need(len(raw)<=MAX_ARCHIVE_BYTES and sha(raw)==XRAY_SHA256,'XRAY_ARCHIVE_PIN')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(set(z.namelist())==ASSETS and len(z.infolist())==len(ASSETS),'ARCHIVE_MEMBERS')
        need(sum(i.file_size for i in z.infolist())<100*1024*1024 and z.testzip() is None,'ARCHIVE_CRC_OR_SIZE')
        result={n:z.read(n) for n in ASSETS}
    need(sha(result['xray'])==BIN_PIN,'XRAY_BINARY_PIN')
    return result

def write_new(p,raw,mode=0o600):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        os.fchmod(f.fileno(),mode); f.write(raw); f.flush(); os.fsync(f.fileno())
    sync_dir(Path(p).parent)

def canonical_json(obj): return json.dumps(obj,sort_keys=True,ensure_ascii=False,allow_nan=False).encode()+b'\n'

@dataclasses.dataclass(frozen=True)
class Request:
    role:str
    address:str
    listen_port:int
    peer_address:str
    peer_port:int
    peer_iface:str
    traffic_iface:str
    target_host:str
    def __post_init__(self):
        # A temporary UID is only used for validation, never for a live rule.
        NodeSpec(self.role,self.address,self.listen_port,self.peer_address,self.peer_port,self.peer_iface,self.traffic_iface,1,self.target_host)
    def bind_uid(self,uid): return NodeSpec(**dataclasses.asdict(self),service_uid=uid)

def read_request(path):
    raw=safe_read(path,65536)
    try: return Request(**json.loads(raw))
    except (TypeError,ValueError,KeyError): raise Stop('REQUEST_FORMAT') from None

def os_release(raw):
    values={}
    for line in raw.splitlines():
        k,sep,v=line.partition('=')
        if sep: values[k]=v.strip('"\'')
    return values.get('ID'),values.get('VERSION_ID')

@dataclasses.dataclass(frozen=True)
class Platform:
    os_id:str
    version:str
    codename:str
    tier:str
    @property
    def tag(self):return self.os_id+self.version+'-amd64'
    @property
    def keyring_package(self):return 'ubuntu-keyring' if self.os_id=='ubuntu' else 'debian-archive-keyring'
    @property
    def keyring(self):return Path('/usr/share/keyrings')/(self.os_id+'-archive-keyring.gpg')

# One shared adapter; target priority is not a claim of live compatibility.
PLATFORM_TARGETS={
    ('ubuntu','24.04'):('noble','PRIMARY'),
    ('ubuntu','26.04'):('resolute','PRIMARY'),
    ('debian','12'):('bookworm','SECONDARY'),
    ('debian','13'):('trixie','SECONDARY'),
}

def select_platform(raw,machine):
    pair=os_release(raw)
    need(machine=='x86_64','UNSUPPORTED_ARCH')
    need(pair in PLATFORM_TARGETS,'UNSUPPORTED_PLATFORM')
    codename,tier=PLATFORM_TARGETS[pair]
    # Never interpolate a free-form distribution or codename into APT sources.
    values={}
    for line in raw.splitlines():
        k,sep,v=line.partition('=')
        if sep and k in ('ID','VERSION_ID','VERSION_CODENAME'):
            need(k not in values,'OS_RELEASE_DUPLICATE')
            values[k]=v.strip('"\'')
    need(values.get('VERSION_CODENAME',codename)==codename,'OS_CODENAME_MISMATCH')
    return Platform(*pair,codename,tier)

def host_platform():
    return select_platform(Path('/etc/os-release').read_text(),os.uname().machine)

def ports(raw):
    result=set()
    for line in raw.splitlines():
        fields=line.split()
        need(len(fields)>=5,'SS_FORMAT')
        p=fields[3].rsplit(':',1)[-1]
        if p=='*': continue
        need(p.isdecimal() and 0<int(p)<=65535,'SS_PORT_FORMAT')
        result.add(int(p))
    return result

def empty_rules(raw):
    # Permit empty tables with built-in ACCEPT chains only. No user rules/chains.
    built={'filter':{'INPUT','OUTPUT','FORWARD'},'nat':{'PREROUTING','INPUT','OUTPUT','POSTROUTING'},'mangle':{'PREROUTING','INPUT','FORWARD','OUTPUT','POSTROUTING'},'raw':{'PREROUTING','OUTPUT'},'security':{'INPUT','OUTPUT','FORWARD'}}
    table=None
    for line in raw.splitlines():
        if not line or line.startswith('#'): continue
        if line.startswith('*'):
            if table is not None or line[1:] not in built:return False
            table=line[1:];continue
        if line=='COMMIT':
            if table is None:return False
            table=None;continue
        m=re.fullmatch(r':([A-Z]+) ACCEPT \[\d+:\d+\]',line)
        if table is None or not m or m[1] not in built[table]:return False
    return table is None

def empty_nft(raw):
    # Conservative: native nftables, custom hooks and nonempty tables require review.
    d=json.loads(raw); entries=d.get('nftables')
    return isinstance(entries,list) and all(isinstance(x,dict) and set(x)=={'metainfo'} for x in entries)

def unit_props(name):
    s=text(['/usr/bin/systemctl','show',name,'-p','LoadState','-p','ActiveState','-p','UnitFileState'])
    return dict(x.split('=',1) for x in s.splitlines() if '=' in x)

def package_status(role):
    wanted=[n for n in PACKAGES if n!='qrencode' or role=='EDGE']
    missing=[]
    for n in wanted:
        q=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${db:Status-Abbrev}',n],capture_output=True,timeout=10,env=ENV)
        if q.returncode or not q.stdout.startswith(b'ii '): missing.append(n)
    return missing

def apt_plan(missing):
    if not missing:return {'status':'ALREADY_INSTALLED','install':[]}
    # Simulation only: not authenticated dependency closure, no downloads or writes requested.
    raw=text(['/usr/bin/apt-get','-s','--no-install-recommends','--no-upgrade','install',*missing],timeout=90)
    installs=[]
    for line in raw.splitlines():
        if line.startswith('Remv ') or re.match(r'^Inst \S+ \[',line):raise Stop('APT_UPGRADE_OR_REMOVE')
        if line.startswith('Inst '): installs.append(line.split()[1])
    need(bool(installs),'APT_SIMULATION_INCOMPLETE')
    return {'status':'SIMULATION_ONLY','install':installs}

def candidate_uid():
    # Debian's default system UID range; allocation must still be rechecked by apply.
    occupied={p.pw_uid for p in pwd.getpwall()}
    for n in range(999,99,-1):
        if n not in occupied: return n
    raise Stop('NO_CANDIDATE_SYSTEM_UID')

def preflight(req, *, existing_stage=False):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    platform=host_platform()
    need(text(['/usr/bin/dpkg','--print-architecture'])=='amd64' and not text(['/usr/bin/dpkg','--print-foreign-architectures']),'UNSUPPORTED_ARCH')
    need(Path('/run/systemd/system').is_dir() and Path('/proc/1/comm').read_text().strip()=='systemd','SYSTEMD_REQUIRED')
    for p in ('/var/lib','/opt','/etc','/usr/local/sbin','/etc/systemd/system'):trusted_dir(p)
    need(not any(os.path.lexists(p) for p in CONFLICTS),'EXISTING_KIT')
    need(existing_stage or not os.path.lexists(STAGE),'EXISTING_STAGE')
    try: pwd.getpwnam('kit-xray')
    except KeyError: pass
    else: raise Stop('SERVICE_ACCOUNT_EXISTS')
    try: grp.getgrnam('kit-xray')
    except KeyError: pass
    else: raise Stop('SERVICE_GROUP_EXISTS')
    need(not text(['/usr/bin/dpkg','--audit']),'DPKG_DIRTY')
    if os.path.lexists(DEPS):
        d=read_json(DEPS/'status.json')
        need(d.get('schema')==1 and d.get('role')==req.role and d.get('status')=='DEPENDENCIES_INSTALLED','DEPENDENCY_RECONCILE_REQUIRED')
    for u in UNITS:
        p=unit_props(u);need(p.get('LoadState')=='not-found' and p.get('ActiveState')=='inactive','UNIT_CONFLICT')
    missing=package_status(req.role)
    report={'role':req.role,'platform':platform.tag,'platform_tier':platform.tier,'missing_packages':missing,'dependency_plan':apt_plan(missing),'firewall':'NOT_CHECKED','peer_reachability':'NOT_TESTED','activation_authorized':False}
    if missing:return report
    import firewall_coexist as fw
    mode,_,_=fw.observe()
    busy=ports(text(['/usr/bin/ss','-H','-tan']))
    decision=choose_port(req.listen_port,busy);report['port']=decision
    for name in (req.peer_iface,req.traffic_iface): sample_linux(name)
    routes=json.loads(text(['/usr/sbin/ip','-j','-4','route','get',req.peer_address]))
    need(len(routes)==1 and routes[0].get('dev')==req.peer_iface and routes[0].get('type','unicast')=='unicast','PEER_ROUTE_DRIFT')
    uid=candidate_uid();spec=req.bind_uid(uid)
    fw.check_route(spec)
    if decision['decision']=='LOCAL_CANDIDATE':fw.syntax_check(spec)
    report.update(firewall=mode,uid_candidate=uid,route='LOCAL_ROUTE_MATCH',peer_ingress='NOT_PROVEN',prepare_ready=decision['decision']=='LOCAL_CANDIDATE')
    return report

def read_peer_transfer(path):
    """Versioned private transfer envelope, with both endpoints bound to the peer."""
    try:
        d=json.loads(safe_read(path,65536,private=True))
        need(isinstance(d,dict) and set(d)=={'schema','edge_address','edge_port','peer'} and type(d['schema']) is int and d['schema']==1,'PEER_TRANSFER_FORMAT')
        address(d['edge_address']);port(d['edge_port']);peer=Peer(**d['peer'])
        need(peer.address!=d['edge_address'],'DISTINCT_NODES')
        return d,peer
    except (ValueError,TypeError,KeyError):raise Stop('PEER_TRANSFER_FORMAT') from None


def load_peer(path,req):
    try:
        d=json.loads(safe_read(path,65536,private=True))
        if isinstance(d,dict) and 'schema' in d:
            # Validate the same bytes rather than re-opening the transfer file.
            need(set(d)=={'schema','edge_address','edge_port','peer'} and type(d['schema']) is int and d['schema']==1,'PEER_TRANSFER_FORMAT')
            need(d['edge_address']==req.address and type(d['edge_port']) is int and d['edge_port']==req.listen_port,'PEER_EDGE_MISMATCH')
            p=Peer(**d['peer'])
        else:p=Peer(**d)
    except (ValueError,TypeError,KeyError):raise Stop('PEER_FILE_FORMAT') from None
    need((p.address,p.port,p.server_name)==(req.peer_address,req.peer_port,req.target_host),'PEER_REQUEST_MISMATCH')
    return p

def materialize(root,req,uid,assets,peer=None):
    """root is a newly created private directory. No system-wide files are touched."""
    spec=req.bind_uid(uid)
    components=root/'components'; components.mkdir(mode=0o700)
    private=root/'private'; private.mkdir(mode=0o700)
    templates=root/'templates'; templates.mkdir(mode=0o700)
    for n,v in assets.items():write_new(components/n,v,0o700 if n=='xray' else 0o600)
    k,p=generate_keypair(components/'xray')
    local=Local(req.address,req.listen_port,req.target_host,req.target_host+':443',k,p,new_short_id())
    if req.role=='EGRESS':
        need(peer is None,'EGRESS_PEER_INPUT')
        credential=str(uuid.uuid4()); cfg=config(spec,local,credential=credential)
        atomic_json(private/'egress-state.json',{'schema':1,'local':dataclasses.asdict(local),'credential':credential})
        # This is a secret-bearing transfer file, never printed. Copy only via trusted channel.
        atomic_json(private/'peer-for-edge.json',dataclasses.asdict(Peer(local.address,local.port,local.server_name,local.password,local.short_id,credential)))
    else:
        need(peer is not None,'EDGE_PEER_REQUIRED'); model=Edge(local,peer)
        cfg=config(spec,local,peer);Journal(private).initialize(model)
    raw=canonical_json(cfg);write_new(private/'config.json',raw)
    # Run real Xray syntax validation only, not a listener.
    run([str(components/'xray'),'run','-test','-config',str(private/'config.json')],timeout=25)
    from firewall_coexist import batch
    write_new(templates/'firewall.nft.json',batch(spec))
    write_new(templates/'xray.service',xray_unit(spec).encode())
    manifest={'schema':1,'stage':'PREPARED_NOT_ACTIVATED','spec':dataclasses.asdict(spec),'uid_status':'CANDIDATE_MUST_RESERVE_AND_RECHECK','config_sha256':sha(raw),'peer_reachability':'NOT_TESTED','activation_authorized':False,'files':{str(p.relative_to(root)):sha(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_file() and p.name!='prepare-status.json'}}
    atomic_json(root/'stage.json',manifest)
    return manifest

def verify_stage(root):
    manifest=read_json(root/'stage.json')
    need(manifest['stage']=='PREPARED_NOT_ACTIVATED' and manifest['activation_authorized'] is False,'STAGE_STATE')
    paths=list(root.rglob('*'))
    need(all(not p.is_symlink() for p in paths),'STAGE_SYMLINK')
    found={str(p.relative_to(root)) for p in paths if p.is_file() and p.name not in ('stage.json','prepare-status.json')}
    need(found==set(manifest['files']),'STAGE_FILE_SET')
    for name,pin in manifest['files'].items():
        need(sha(safe_read(root/name,MAX_ARCHIVE_BYTES,private=True,allow_empty=True))==pin,'STAGE_FILE_PIN')
    return manifest

def prepare(req,archive,peer_path=None,online=False):
    # No system changes before all gates. No overwrite of an existing stage.
    report=preflight(req);need(report.get('prepare_ready') is True,'PREFLIGHT_NOT_READY')
    need((req.role=='EDGE')==(peer_path is not None),'PEER_INPUT_REQUIRED_OR_UNEXPECTED')
    peer=load_peer(peer_path,req) if peer_path is not None else None
    need((archive is None)==online,'SELECT_ONE_ACQUISITION_MODE')
    if online:
        # Fixed pinned upstream asset, same byte verification as offline.
        with tempfile.TemporaryDirectory(prefix='kit07b-fetch-') as tmp:
            dest=Path(tmp)/'Xray-linux-64.zip'
            run(['/usr/bin/curl','--disable','--noproxy','*','--proto','=https','--proto-redir','=https','--location','--fail','--silent','--show-error','--connect-timeout','20','--max-time','180','--max-filesize',str(MAX_ARCHIVE_BYTES),'--output',str(dest),XRAY_URL],timeout=190)
            assets=asset_bytes(safe_read(dest,MAX_ARCHIVE_BYTES))
    else:
        assets=asset_bytes(safe_read(archive,MAX_ARCHIVE_BYTES))
    # Re-observe after potentially slow acquisition; no implicit port/UID changes.
    check=preflight(req)
    need(check.get('prepare_ready') is True and check['uid_candidate']==report['uid_candidate'] and check.get('platform')==report.get('platform'),'PREFLIGHT_CHANGED')
    # Keep incomplete stage on failure, never treat it as install-ready or replay automatically.
    STAGE.mkdir(mode=0o700);sync_dir(STAGE.parent)
    atomic_json(STAGE/'prepare-status.json',{'schema':1,'status':'PREPARE_IN_PROGRESS'})
    try:
        m=materialize(STAGE,req,report['uid_candidate'],assets,peer)
        verify_stage(STAGE)
        atomic_json(STAGE/'prepare-status.json',{'schema':1,'status':'PREPARED_NOT_ACTIVATED'})
    except BaseException:
        # Marker remains; no foreign paths, user accounts or services touched.
        raise Stop('PREPARE_INCOMPLETE_REVIEW_STAGE') from None
    return {'status':m['stage'],'stage_path':str(STAGE),'activation_authorized':False,'peer_reachability':'NOT_TESTED','uid_status':m['uid_status']}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('mode',choices=('preflight','prepare'));a.add_argument('--request',type=Path,required=True);a.add_argument('--archive',type=Path);a.add_argument('--online',action='store_true');a.add_argument('--peer-file',type=Path);v=a.parse_args()
    try:
        req=read_request(v.request)
        if v.mode=='preflight': out=preflight(req)
        else:
            need((v.archive is None)==v.online,'SELECT_ONE_ACQUISITION_MODE');out=prepare(req,v.archive,v.peer_file,v.online)
        print(json.dumps(out,ensure_ascii=False,sort_keys=True));return 0 if (out.get('prepare_ready') or out.get('status')=='PREPARED_NOT_ACTIVATED') else 2
    except BaseException as e:
        # No raw errors or secret-bearing file content in output.
        code=str(e) if isinstance(e,Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+code,file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
