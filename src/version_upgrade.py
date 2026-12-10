"""V1.0 narrow 09-RC1 transition: CLI files and runtime pins only.
Caller owns installer stage lock and EDGE operation lock. Normal upgrade never
changes services. Explicit recovery may start stopped Xray after boot verification.
No firewall, package, config, profile, stage or traffic writes by the upgrade.
"""
import base64
import json
import os
import re
import secrets
from pathlib import Path

import installer_apply as a
import installer_prepare as p
import installer_recovery as r
from dns_upgrade import read_owned, replace_owned
from local_state import atomic_json, read_json, sync_dir
from profile_journal import Journal
from traffic_linux import TrafficStore

OLD = {
    'cli_candidate.py': '124fd624de7b797948a63844fb88615f5a568d2ffc414ea2b4dd7448573d2656',
    'profile_runtime.py': 'c6273ef4948ba1ecba222da5b0e06214adde6d37633475af5abfa43e72273d4e',
}


def marker():
    return a.STATE / 'v10-upgrade-incomplete.json'


def paths():
    return {n: a.ROOT / 'lib' / n for n in OLD}


def pins(s):
    m = p.verify_stage(p.STAGE)
    new = r.installed_pins(s, m)
    old = dict(new)
    old.update({str(q): OLD[n] for n, q in paths().items()})
    p.need(old != new and all(old[str(q)] != new[str(q)] for q in paths().values()), 'UPDATE_BUILD_NOT_DISTINCT')
    return old, new


def receipt(s):
    raw = read_owned(a.REC, 0o600)
    d = json.loads(raw)
    p.need(set(d) == {'schema','role','status','config_sha256','artifacts'} and type(d['schema']) is int
           and d['schema'] == 1 and d['role'] == s.role and d['status'] == 'READY'
           and isinstance(d['artifacts'],dict) and isinstance(d['config_sha256'],str)
           and re.fullmatch('[a-f0-9]{64}',d['config_sha256']), 'UPDATE_RECEIPT_FORMAT')
    return raw, d


def identify(s):
    old, new = pins(s)
    _, d = receipt(s)
    if d['artifacts'] == old:
        return '09-RC1'
    if d['artifacts'] == new:
        return 'V1.0'
    # Retain the prior specialized DNS maintenance path for a known matching
    # current-source installation. An earlier unpinned version is not upgraded.
    if s.role == 'EGRESS' and d['artifacts'] == r.installed_pins(s,p.verify_stage(p.STAGE),private_dns=False):
        return 'LEGACY_DNS'
    raise p.Stop('EXISTING_RELEASE_PINS_MISMATCH')


def pending_clear(s):
    for q in (a.STATE/'peer-change.json', a.STATE/'firewall-intent.json',
              a.STATE/'dns-upgrade-incomplete.json', Path('/var/lib/our-cascade-kit-bootstrap-incomplete')):
        p.need(not os.path.lexists(q),'UPDATE_OTHER_TRANSACTION_PENDING')
    if s.role == 'EDGE':
        p.need(Journal(a.STATE).load()['pending'] is None,'PROFILE_PENDING')


def preserved(s):
    """Immutable during this update (the caller holds the profile lock)."""
    state = 'profile-state.json' if s.role == 'EDGE' else 'egress-state.json'
    return tuple(p.sha(p.safe_read(q,4*1024*1024,private=True)) for q in (
        a.CONF/'config.json', a.STATE/state, a.STATE/'node.json', a.STATUS,
        p.STAGE/'stage.json'))


def traffic(s):
    # Atomic read of the existing checkpoint. Never reset, replace or hold the
    # traffic writer lock: independent periodic checkpoints may continue.
    store = TrafficStore(a.STATE/'traffic')
    name,total = store._load()
    p.need(name == s.traffic_iface,'UPDATE_TRAFFIC_INTERFACE')
    return total.rx,total.tx,total.gaps


def check_traffic(before, after):
    p.need(all(b <= c for b,c in zip(before,after)),'UPDATE_TRAFFIC_REGRESSION')


def known_files(s, old, new):
    """During recovery, only the two known files may be mixed old/new."""
    mutable = {str(q) for q in paths().values()}
    for name,pin in old.items():
        q = Path(name)
        p.need(q.resolve()==q and q.stat().st_uid==0 and not q.stat().st_mode&0o022,'UPDATE_ARTIFACT_OWNERSHIP')
        raw = read_owned(q,0o600) if name in mutable else p.safe_read(q,100*1024*1024)
        p.need(p.sha(raw) in (pin,new[name]),'UPDATE_UNKNOWN_ARTIFACT_DRIFT')
    p.need({q.name for q in (a.ROOT/'lib').iterdir()}=={n+'.py' for n in a.SOURCES},'EXISTING_LIB_SET_REVIEW')
    # A legitimate profile change after an interrupted but coherent update must
    # never be undone by restoring an obsolete config hash.
    from peer_change import model_config
    state = read_json(a.STATE/('profile-state.json' if s.role=='EDGE' else 'egress-state.json'))
    raw = p.canonical_json(model_config(s,state))
    _, d = receipt(s)
    p.need(d['artifacts'] in (old,new) and d['config_sha256']==p.sha(raw)
           and p.safe_read(a.CONF/'config.json',4*1024*1024,private=True)==raw,'UPDATE_CONFIG_OR_RECEIPT_DRIFT')


def backup_data(s, old):
    saved = {}
    for n,q in paths().items():
        raw=read_owned(q,0o600)
        p.need(p.sha(raw)==old[str(q)],'UPDATE_OLD_FILE_PIN')
        saved[n]=base64.b64encode(raw).decode('ascii')
    return {'schema':1,'from':'09-RC1','to':'V1.0','role':s.role,'files':saved,
            'original_receipt':receipt(s)[1], 'id':secrets.token_hex(16)}


def load_backup(s, old):
    d=read_json(marker())
    p.need(set(d)=={'schema','from','to','role','files','original_receipt','id'} and d['schema']==1
           and d['from']=='09-RC1' and d['to']=='V1.0' and d['role']==s.role
           and isinstance(d['id'],str) and re.fullmatch('[a-f0-9]{32}',d['id'])
           and set(d['files'])==set(OLD) and d['original_receipt']['artifacts']==old,'UPDATE_BACKUP_FORMAT')
    saved={n:base64.b64decode(v,validate=True) for n,v in d['files'].items()}
    p.need(all(p.sha(saved[n])==OLD[n] for n in OLD),'UPDATE_BACKUP_PIN')
    return d,saved


def finish(d, result):
    # Atomic retirement of the intent; keep a single private rollback record
    # per attempt. No automatic deletion of previous backups.
    dest=a.STATE/('v10-upgrade-'+result+'-'+d['id']+'.json')
    p.need(not os.path.lexists(dest),'UPDATE_BACKUP_DESTINATION_EXISTS')
    os.rename(marker(),dest)
    sync_dir(a.STATE)


def rollback(s, *, recover_start=False):
    """Explicit or exception recovery, never replay the update."""
    pending_clear(s)
    old,new=pins(s)
    d,saved=load_backup(s,old)
    known_files(s,old,new)
    before=preserved(s); totals=traffic(s)
    raw,rec=receipt(s)
    for n,q in paths().items():
        current=read_owned(q,0o600)
        if current!=saved[n]:
            p.need(p.sha(current)==new[str(q)],'UPDATE_ROLLBACK_UNKNOWN_DRIFT')
            replace_owned(q,current,saved[n],0o600)
    if rec['artifacts']!=old:
        replace_owned(a.REC,raw,p.canonical_json(dict(rec,artifacts=old)),0o600)
    try:
        p.need(r.inspect(source_pins=OLD)[0]==s,'UPDATE_ROLLBACK_NODE_DRIFT')
    except p.Stop as e:
        # Only the explicit recovery menu authorizes starting Xray. Never start
        # over a failed integrity, firewall, or configuration check.
        if not recover_start or str(e)!='XRAY_INACTIVE':raise
        p.need(r.inspect(source_pins=OLD,boot_only=True)[0]==s,'UPDATE_ROLLBACK_BOOT_DRIFT')
        p.need(a.sysctl('show','-p','ActiveState','--value',a.UNIT) in ('inactive','failed')
               and a.sysctl('show','-p','MainPID','--value',a.UNIT)=='0'
               and a.listen_free(s),'UPDATE_ROLLBACK_START_UNCERTAIN')
        a.sysctl('start',a.UNIT)
        p.need(a.wait_runtime(s)==s and r.inspect(source_pins=OLD)[0]==s,'UPDATE_ROLLBACK_RUNTIME_UNVERIFIED')
    p.need(preserved(s)==before,'UPDATE_ROLLBACK_STATE_DRIFT')
    check_traffic(totals,traffic(s))
    finish(d,'rolled-back')
    print('RESULT: UPDATE_ROLLED_BACK; LOCAL_RUNTIME_VERIFIED',flush=True)


def upgrade(s):
    pending_clear(s)
    p.need(not os.path.lexists(marker()),'UPDATE_INCOMPLETE_REVIEW')
    p.need(identify(s)=='09-RC1','UPDATE_SOURCE_VERSION')
    p.need(r.inspect(source_pins=OLD)[0]==s,'UPDATE_NODE_DRIFT')
    old,new=pins(s)
    known_files(s,old,new)
    before=preserved(s); totals=traffic(s)
    raw,rec=receipt(s)
    d=backup_data(s,old)
    candidates={n:p.safe_read(a.SRC/n,1024*1024) for n in OLD}
    p.need(all(p.sha(candidates[n])==new[str(q)] for n,q in paths().items()),'UPDATE_CANDIDATE_PIN')
    for n,blob in candidates.items():compile(blob,n,'exec')
    p.need(preserved(s)==before and receipt(s)[0]==raw,'UPDATE_PRECONDITION_DRIFT')
    atomic_json(marker(),d)
    try:
        _,saved=load_backup(s,old)
        for n,q in paths().items():replace_owned(q,saved[n],candidates[n],0o600)
        replace_owned(a.REC,raw,p.canonical_json(dict(rec,artifacts=new)),0o600)
        p.need(r.inspect()[0]==s,'UPDATE_NODE_DRIFT')
        p.need(preserved(s)==before,'UPDATE_PRESERVED_STATE_DRIFT')
        check_traffic(totals,traffic(s))
    except BaseException:
        try:rollback(s)
        except BaseException:raise p.Stop('UPDATE_ROLLBACK_UNCERTAIN_REVIEW') from None
        raise p.Stop('UPDATE_FAILED_ROLLED_BACK') from None
    finish(d,'committed')
    print('RESULT: UPDATE_V1_0_LOCAL_PASS; PROFILE_CONFIG_STAGE_UNCHANGED; TRAFFIC_NONDECREASING; CLIENT_TEST_REQUIRED',flush=True)
