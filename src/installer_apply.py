"""07C guarded install candidate for clean candidate Ubuntu/Debian amd64 with dependencies present.
Do not use on an existing KIT or on production. No package/SSH/global firewall changes.
"""
import argparse, dataclasses, fcntl, hashlib, hmac, ipaddress, json, os, pwd, re, secrets, socket, stat, sys, time
from contextlib import contextmanager
from pathlib import Path
import installer_prepare as prep
from installer_prepare import Request, STAGE, need, sha, safe_read, write_new, run, text, canonical_json
from deployment import NodeSpec, config, restore_text, xray_unit
from cascade_model import Local
from local_state import private_dir, atomic_json, read_json, sync_dir
from profile_journal import Journal, decode
from traffic_linux import TrafficStore
from live_runtime import ROOT, CONF, STATE, SYS, UNIT, GUARD, TRAFFIC, CHECKPOINT, TIMER, REC, sysctl, verify, listen_free
from live_guard import apply_or_verify

SOURCES=('cascade_model','deployment','installer_prepare','local_state','local_tools','package_inventory','profile_journal','profile_runtime','runtime_b','security_model','traffic_entry','traffic_linux','traffic_state','cli_candidate','live_guard','live_runtime','firewall_coexist','extra_ipv4')
SRC=Path(__file__).resolve().parent
ENTRY=Path('/usr/local/sbin/cascade'); TOOL=Path('/usr/local/sbin/kit-traffic')
STATUS=STAGE/'prepare-status.json'; MAX_AGE=900
GUARD_UNIT=b'''[Unit]
Description=OUR-CASCADE KIT firewall guard
Wants=network-online.target
After=network-online.target tailscaled.service
Before=our-cascade-kit-xray.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B /etc/our-cascade-kit/guard.py apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
'''
TRAFFIC_UNIT=b'''[Unit]
Description=OUR-CASCADE KIT traffic checkpoints
After=network.target
Before=our-cascade-kit-xray.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/kit-traffic
ExecStop=/usr/local/sbin/kit-traffic
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
'''

CHECKPOINT_UNIT=b'''[Unit]
Description=KIT Cascade periodic interface accounting
After=our-cascade-kit-traffic.service
Requires=our-cascade-kit-traffic.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/kit-traffic
TimeoutStartSec=30s
'''
TIMER_UNIT=b'''[Unit]
Description=KIT Cascade interface accounting timer

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
AccuracySec=5s
Unit=our-cascade-kit-checkpoint.service

[Install]
WantedBy=timers.target
'''

def wrapper(module,func):
    return (f'#!/usr/bin/python3 -I\nimport sys\nsys.dont_write_bytecode=True\nsys.path.insert(0,"/opt/our-cascade-kit/lib")\nfrom {module} import {func}\nraise SystemExit({func}())\n').encode()

def unit(s, *, private_dns=True):
    raw=xray_unit(s)
    if s.role=='EGRESS':raw=raw.replace('ExecStartPre=/opt/our-cascade-kit/xray run -test','ExecStartPre=+/usr/bin/python3 -I -B /usr/local/sbin/cascade --boot-check %d/config.json\nExecStartPre=/opt/our-cascade-kit/xray run -test')
    # Traffic must be pulled in with Xray even when started explicitly.
    raw=raw.replace('BindsTo=our-cascade-kit-guard.service','Requires=our-cascade-kit-traffic.service\nWants=our-cascade-kit-checkpoint.timer\nAfter=our-cascade-kit-checkpoint.timer\nBindsTo=our-cascade-kit-guard.service')
    if s.role=='EGRESS' and private_dns:
        from service_dns import directives
        raw=raw.replace('WorkingDirectory=/opt/our-cascade-kit\n', 'WorkingDirectory=/opt/our-cascade-kit\n'+directives(ROOT))
    return raw.encode()

@contextmanager
def stage_lock():
    private_dir(STAGE);need(STAGE.resolve()==STAGE,'STAGE_PATH')
    fd=os.open(STAGE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def prepared():
    need(os.geteuid()==0,'ROOT_REQUIRED');private_dir(STAGE)
    m=prep.verify_stage(STAGE);s=NodeSpec(**m['spec']);status=read_json(STATUS)
    need(status.get('schema')==1 and status.get('status')=='PREPARED_NOT_ACTIVATED','STAGE_NOT_READY')
    req=Request(**{k:v for k,v in dataclasses.asdict(s).items() if k in Request.__dataclass_fields__})
    p=prep.preflight(req,existing_stage=True)
    need(p.get('prepare_ready') is True and p['uid_candidate']==s.service_uid,'PREFLIGHT_DRIFT')
    raw=safe_read(STAGE/'private/config.json',4*1024*1024,private=True)
    need(sha(raw)==m['config_sha256'],'CONFIG_PIN')
    if s.role=='EDGE':
        d=Journal(STAGE/'private').load();need(d['pending'] is None,'PROFILE_PENDING');model=decode(d['current']);need(not model.profiles,'STAGE_PROFILE_COUNT')
        expected=config(s,model.local,model.peer); key=model.peer.credential
    else:
        d=read_json(STAGE/'private/egress-state.json');need(d['schema']==1,'EGRESS_STATE');expected=config(s,Local(**d['local']),credential=d['credential']);key=d['credential']
    need(json.loads(raw)==expected,'MODEL_DRIFT')
    from firewall_coexist import batch
    need(safe_read(STAGE/'templates/firewall.nft.json',65536,private=True)==batch(s),'TEMPLATE_DRIFT')
    need(sha(safe_read(STAGE/'components/xray',prep.MAX_ARCHIVE_BYTES,private=True))==prep.BIN_PIN,'XRAY_PIN')
    return m,s,status,key

def mac(key,tag,nonce):return hmac.digest(key.encode('ascii'),b'OUR-CASCADE-KIT-WITNESS-v1\0'+tag+nonce,'sha256')
def recv_exact(sock,n,deadline):
    out=b''
    while len(out)<n:
        remaining=deadline-time.monotonic();need(remaining>0,'WITNESS_TIMEOUT');sock.settimeout(remaining)
        b=sock.recv(n-len(out));need(bool(b),'WITNESS_EOF');out+=b
    return out

def server_exchange(sock,key,deadline=None):
    deadline=deadline if deadline is not None else time.monotonic()+5
    nonce=secrets.token_bytes(32);sock.sendall(nonce)
    need(hmac.compare_digest(recv_exact(sock,32,deadline),mac(key,b'edge',nonce)),'WITNESS_AUTH')
    sock.sendall(mac(key,b'egress',nonce))
    need(hmac.compare_digest(recv_exact(sock,32,deadline),mac(key,b'ack',nonce)),'WITNESS_ACK')

def client_exchange(sock,key):
    deadline=time.monotonic()+5
    nonce=recv_exact(sock,32,deadline);sock.sendall(mac(key,b'edge',nonce))
    need(hmac.compare_digest(recv_exact(sock,32,deadline),mac(key,b'egress',nonce)),'WITNESS_AUTH')
    sock.sendall(mac(key,b'ack',nonce))

def witness(mode):
    with stage_lock():
        m,s,status,key=prepared();need((mode=='witness-listen')==(s.role=='EGRESS'),'WITNESS_ROLE')
        if s.role=='EGRESS':
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(('0.0.0.0',s.listen_port));listener.listen(4)
                deadline=time.monotonic()+120
                print('WITNESS_READY: 120s; RUN EDGE WITNESS-CONNECT',flush=True)
                while True:
                    remaining=deadline-time.monotonic();need(remaining>0,'WITNESS_TIMEOUT');listener.settimeout(remaining)
                    conn,addr=listener.accept()
                    with conn:
                        if addr[0]!=s.peer_address:continue
                        conn.settimeout(min(5,max(0.1,deadline-time.monotonic())))
                        server_exchange(conn,key,min(deadline,time.monotonic()+5));break
        else:
            with socket.create_connection((s.peer_address,s.peer_port),timeout=10) as conn:
                conn.settimeout(5);client_exchange(conn,key)
        status['witness']={'role':s.role,'stage_sha256':sha(safe_read(STAGE/'stage.json',4*1024*1024,private=True)),'time':int(time.time())}
        atomic_json(STATUS,status)
        print('PEER_TCP_WITNESS_PASS',flush=True)

def witness_valid(s,status,stage_pin,now):
    w=status.get('witness',{})
    return w.get('role')==s.role and w.get('stage_sha256')==stage_pin and type(w.get('time')) is int and 0<=now-w['time']<=MAX_AGE

def target_control(s):
    # TLS1.3/H2 proof from EGRESS before activation. Pin the resolved global IPv4.
    ips={x[4][0] for x in socket.getaddrinfo(s.target_host,443,socket.AF_INET,socket.SOCK_STREAM)}
    need(bool(ips) and all(ipaddress.IPv4Address(x).is_global and not ipaddress.IPv4Address(x).is_multicast for x in ips),'TARGET_ADDRESS_SCOPE')
    out=text(['/usr/bin/curl','--disable','--noproxy','*','-4','--tlsv1.3','--tls-max','1.3','--http2','--connect-timeout','15','--max-time','25','--silent','--show-error','--head','--output','/dev/null','--write-out','%{http_version}','--resolve',s.target_host+':443:'+sorted(ips)[0],'https://'+s.target_host+'/'],timeout=30)
    need(out=='2','TARGET_H2_NOT_PROVEN')

def install_files(s,m):
    for p,mode in ((ROOT,0o755),(CONF,0o700),(STATE,0o700),(ROOT/'lib',0o700),(STATE/'traffic',0o700)):
        p.mkdir(mode=mode);os.chmod(p,mode);sync_dir(p.parent)
    atomic_json(STATE/'node.json',dataclasses.asdict(s));pins={}
    def put(p,data,mode):write_new(p,data,mode);pins[str(p)]=sha(data)
    for n in prep.ASSETS:
        raw=safe_read(STAGE/'components'/n,prep.MAX_ARCHIVE_BYTES,private=True)
        need(sha(raw)==m['files']['components/'+n],'ASSET_DRIFT');put(ROOT/n,raw,0o755 if n=='xray' else 0o644)
    for n in SOURCES:put(ROOT/'lib'/(n+'.py'),safe_read(SRC/(n+'.py'),1024*1024),0o600)
    raw=safe_read(STAGE/'private/config.json',4*1024*1024,private=True);need(sha(raw)==m['config_sha256'],'CONFIG_DRIFT');write_new(CONF/'config.json',raw)
    n='profile-state.json' if s.role=='EDGE' else 'egress-state.json'
    data=safe_read(STAGE/'private'/n,4*1024*1024,private=True);need(sha(data)==m['files']['private/'+n],'STATE_DRIFT');write_new(STATE/n,data)
    TrafficStore(STATE/'traffic').initialize(s.traffic_iface)
    if s.role=='EGRESS':
        from service_dns import NAME, RESOLVER
        put(ROOT/NAME,RESOLVER,0o644)
    put(CONF/'guard.py',wrapper('live_guard','main'),0o600)
    put(ENTRY,wrapper('live_runtime','main'),0o700);put(TOOL,wrapper('live_runtime','traffic_main'),0o700)
    for n,data in ((GUARD,GUARD_UNIT),(TRAFFIC,TRAFFIC_UNIT),(CHECKPOINT,CHECKPOINT_UNIT),(TIMER,TIMER_UNIT),(UNIT,unit(s))):put(SYS/n,data,0o644)
    atomic_json(REC,{'schema':1,'role':s.role,'status':'READY','config_sha256':sha(raw),'artifacts':pins})

def wait_runtime(s):
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        need(sysctl('is-active',UNIT)=='active','XRAY_INACTIVE')
        if not listen_free(s):return verify()
        time.sleep(.2)
    raise prep.Stop('LISTENER_TIMEOUT')

def apply(*, sequential=False):
    with stage_lock():
        m,s,status,key=prepared();pin=sha(safe_read(STAGE/'stage.json',4*1024*1024,private=True))
        if not sequential:
            need(witness_valid(s,status,pin,int(time.time())),'FRESH_WITNESS_REQUIRED')
        if s.role=='EGRESS':target_control(s)
        elif sequential:
            from installer_acceptance import peer_before_apply
            peer_before_apply(STAGE)
        # Recheck after network probe; no changes prior to durable intent.
        m2,s2,status2,_=prepared();need(m==m2 and s==s2 and status==status2,'STAGE_CHANGED')
        if not sequential:
            need(witness_valid(s,status,pin,int(time.time())),'WITNESS_EXPIRED')
        else:
            status=dict(status,activation_mode='SEQUENTIAL_V1',peer_gate='TARGET_ONLY_EDGE_PENDING' if s.role=='EGRESS' else 'AUTHENTICATED_PEER_HTTPS_PASS')
        atomic_json(STATUS,dict(status,status='APPLY_IN_PROGRESS'))
        units_owned=False
        try:
            run(['/usr/sbin/groupadd','--system','kit-xray'])
            run(['/usr/sbin/useradd','--system','--uid',str(s.service_uid),'--gid','kit-xray','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','kit-xray'])
            from live_guard import spec as live_spec
            need(pwd.getpwnam('kit-xray').pw_uid==s.service_uid,'UID_ALLOCATION')
            install_files(s,m);units_owned=True;need(live_spec()==s,'ACCOUNT_DRIFT')
            run(['/usr/bin/systemd-analyze','verify',*[str(SYS/u) for u in (GUARD,TRAFFIC,CHECKPOINT,TIMER,UNIT)]],timeout=60)
            sysctl('daemon-reload');sysctl('enable',GUARD,TRAFFIC,TIMER,UNIT)
            sysctl('start',GUARD);apply_or_verify(s)
            sysctl('start',TRAFFIC);sysctl('start',TIMER);sysctl('start',UNIT);wait_runtime(s)
            atomic_json(STATUS,dict(status,status='LOCAL_ACTIVE_DATA_PLANE_UNTESTED'))
            print('LOCAL_ACTIVE_DATA_PLANE_UNTESTED',flush=True)
        except BaseException:
            # Keep own guard and all evidence. Never flush firewall, remove accounts,
            # erase state or retry uncertain operations. Stop/disable Xray if owned.
            if units_owned:
                try:
                    sysctl('stop',UNIT);sysctl('disable',UNIT);need(listen_free(s),'PORT_NOT_FREE')
                    atomic_json(STATUS,dict(status,status='APPLY_FAILED_STOPPED_REVIEW'))
                except BaseException:raise prep.Stop('APPLY_FAILED_STOP_UNCERTAIN_REVIEW') from None
            raise prep.Stop('APPLY_INCOMPLETE_REVIEW') from None

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('witness-listen','witness-connect','apply','verify'));a=p.parse_args()
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        if a.mode.startswith('witness'):witness(a.mode)
        elif a.mode=='apply':apply()
        else:verify();print('LOCAL_RUNTIME_VERIFIED_DATA_PLANE_NOT_PROVEN')
        return 0
    except BaseException as e:
        msg=str(e) if isinstance(e,prep.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+msg,file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
