"""Universal final-path backend; no network probes on CLI open."""
import json, os, sys, tempfile, time
from pathlib import Path
from cascade_model import Local
from deployment import config
from installer_prepare import need, sha, run, text, safe_read, canonical_json, ports, BIN_PIN
from local_state import private_dir, atomic_json, read_json, sync_dir
from profile_journal import Journal, decode
from live_guard import spec, apply_or_verify, STATE
from traffic_linux import TrafficStore
from traffic_entry import display
from runtime_b import BootSafeController
from cli_candidate import menu

ROOT=Path('/opt/our-cascade-kit'); CONF=Path('/etc/our-cascade-kit'); SYS=Path('/etc/systemd/system')
UNIT='our-cascade-kit-xray.service'; GUARD='our-cascade-kit-guard.service'; TRAFFIC='our-cascade-kit-traffic.service'
CHECKPOINT='our-cascade-kit-checkpoint.service'; TIMER='our-cascade-kit-checkpoint.timer'
REC=STATE/'runtime.json'

def sysctl(*a):return text(['/usr/bin/systemctl',*a],timeout=60)
def raw_config():return safe_read(CONF/'config.json',4*1024*1024,private=True)
def listen_free(s):return s.listen_port not in ports(text(['/usr/bin/ss','-H','-ltn']))

def record():
    r=read_json(REC);need(r['status']=='READY','RUNTIME_NOT_READY');return r

def static(s):
    r=record();need(r['role']==s.role,'ROLE_DRIFT')
    for name,pin in r['artifacts'].items():
        p=Path(name);need(p.resolve()==p and p.stat().st_uid==0 and not p.stat().st_mode&0o022 and sha(safe_read(p,100*1024*1024))==pin,'ARTIFACT_DRIFT')
    need(sha(safe_read(ROOT/'xray',100*1024*1024))==BIN_PIN,'BINARY_PIN')
    for u in (UNIT,GUARD,TRAFFIC,CHECKPOINT,TIMER):
        need(sysctl('is-enabled',u)==('static' if u==CHECKPOINT else 'enabled'),'UNIT_DISABLED')
        need(sysctl('show','-p','NeedDaemonReload','--value',u)=='no','UNIT_RELOAD_REQUIRED')
        need(not sysctl('show','-p','DropInPaths','--value',u),'UNIT_DROPIN_DRIFT')
        need(sysctl('show','-p','FragmentPath','--value',u)==str(SYS/u),'UNIT_PATH_DRIFT')
    return r

def expected(s):
    if s.role=='EDGE':
        doc=Journal(STATE).load();need(doc['pending'] is None,'PROFILE_PENDING');model=decode(doc['current'])
        return config(s,model.local,model.peer,profiles=model.profiles)
    doc=read_json(STATE/'egress-state.json');need(doc['schema']==1,'EGRESS_STATE')
    return config(s,Local(**doc['local']),credential=doc['credential'])

def boot_check(loaded=None):
    marker=STATE/'peer-change.json'
    if os.path.lexists(marker):
        need(read_json(marker).get('phase')=='VERIFY','PEER_CHANGE_INCOMPLETE')
    s=spec();r=static(s);raw=raw_config()
    need(sha(raw)==r['config_sha256'] and json.loads(raw)==expected(s),'CONFIG_MODEL_DRIFT')
    if loaded is not None:need(Path(loaded).read_bytes()==raw,'CREDENTIAL_DRIFT')
    apply_or_verify(s);need(sysctl('is-active',GUARD)=='active','GUARD_INACTIVE')
    need(sysctl('is-active',TRAFFIC)=='active','TRAFFIC_INACTIVE')
    return s

def verify():
    s=boot_check();need(sysctl('is-active',UNIT)=='active','XRAY_INACTIVE')
    need(sysctl('is-active',TIMER)=='active','CHECKPOINT_TIMER_INACTIVE')
    pid=int(sysctl('show','-p','MainPID','--value',UNIT));need(pid>0,'XRAY_PID')
    p=Path('/proc')/str(pid)
    need((p/'exe').resolve()==ROOT/'xray','XRAY_EXE')
    uid=next(x for x in (p/'status').read_text().splitlines() if x.startswith('Uid:')).split()[1:]
    need(len(uid)==4 and all(int(v)==s.service_uid for v in uid),'XRAY_UID')
    loaded=p/'root/run/credentials'/UNIT/'config.json'
    need(loaded.read_bytes()==raw_config(),'LOADED_CONFIG_DRIFT')
    lines=text(['/usr/bin/ss','-H','-ltnp','sport','=',':'+str(s.listen_port)]).splitlines()
    need(bool(lines) and all(f'pid={pid},' in line for line in lines),'LISTENER_OWNER')
    need(int(sysctl('show','-p','MainPID','--value',UNIT))==pid,'PID_CHANGED')
    return s

class Backend:
    def __init__(self):self.journal=Journal(STATE);need(spec().role=='EDGE','EDGE_ONLY')
    def lock(self):return self.journal.lock()
    def verify(self,model):
        need(not os.path.lexists(STATE/'peer-change.json'),'PEER_CHANGE_INCOMPLETE')
        s=verify();need(json.loads(raw_config())==config(s,model.local,model.peer,profiles=model.profiles),'MODEL_DRIFT')
    def validate(self,cfg):
        raw=canonical_json(cfg)
        with tempfile.TemporaryDirectory(prefix='.validate-',dir=CONF) as d:
            p=Path(d)/'candidate.json';p.write_bytes(raw);p.chmod(0o600)
            run([str(ROOT/'xray'),'run','-test','-config',str(p)],timeout=25)
        return raw
    def halt(self):
        sysctl('stop',UNIT);need(listen_free(spec()),'PORT_NOT_FREE')
    def store(self,raw):
        need(listen_free(spec()),'PORT_NOT_FREE');private_dir(CONF)
        fd,p=tempfile.mkstemp(prefix='.config-',dir=CONF)
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(p,CONF/'config.json');sync_dir(CONF)
        finally:
            if os.path.lexists(p):os.unlink(p)
    def record(self,raw):
        r=record();r['config_sha256']=sha(raw);atomic_json(REC,r)
    def start(self):
        s=boot_check();sysctl('start',UNIT)
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            need(sysctl('is-active',UNIT)=='active','XRAY_INACTIVE')
            if not listen_free(s):verify();return
            time.sleep(.2)
        raise RuntimeError('LISTENER_TIMEOUT')

def main():
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        if len(sys.argv)==3 and sys.argv[1]=='--boot-check':boot_check(sys.argv[2]);return 0
        need(len(sys.argv)==1,'CLI_ARGUMENTS');need(not os.path.lexists(STATE/'peer-change.json'),'PEER_CHANGE_INCOMPLETE');s=verify()
        if s.role=='EDGE':menu(BootSafeController(Backend()))
        else:
            print('OUR-CASCADE KIT | EGRESS | VLESS + REALITY')
            print('Служба и защита: ACTIVE (локальная проверка)');display()
        return 0
    except Exception:
        print('STOP: состояние требует проверки. Не повторяйте операцию вслепую.',file=sys.stderr);return 1

def traffic_main():
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED');TrafficStore(STATE/'traffic').update();return 0
    except Exception:
        print('STOP: TRAFFIC_CHECKPOINT_FAILED',file=sys.stderr);return 1
