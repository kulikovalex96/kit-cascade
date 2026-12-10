"""One two-node maintenance transaction, with private durable undo state.
Only the installed KIT service, active JSON and owned nft table are changed.
A pre-existing stage is a historical installation receipt, never rewritten.
No automatic replay; interrupted changes have a single explicit rollback action.
"""
import dataclasses as dc
import json, os, stat, tempfile
from pathlib import Path

import installer_apply as a
import installer_prepare as p
import installer_acceptance as ac
import firewall_coexist as fw
import extra_ipv4 as extra
from cascade_model import Local, Peer, Edge
from deployment import NodeSpec, config
from profile_journal import decode, encode
from local_state import atomic_json, read_json, sync_dir


def marker():return a.STATE/'peer-change.json'


def files(role):
    return {'node':a.STATE/'node.json',
            'state':a.STATE/('profile-state.json' if role=='EDGE' else 'egress-state.json'),
            'config':a.CONF/'config.json', 'receipt':a.STATE/'firewall-observed.json',
            'runtime':a.REC}


def receipt(s):
    return {'schema':2,'batch_sha256':p.sha(fw.batch(s)),'policy':fw.own_canonical(fw.model(s))}


def model_config(s,d):
    if s.role=='EDGE':
        p.need(set(d)=={'schema','current','pending'} and d['schema']==1 and d['pending'] is None,'PROFILE_PENDING')
        model=decode(d['current'])
        return config(s,model.local,model.peer,profiles=model.profiles)
    p.need(set(d)=={'schema','local','credential'} and d['schema']==1,'EGRESS_STATE')
    return config(s,Local(**d['local']),credential=d['credential'])


def candidate(old,s,state):
    cfg=model_config(s,state)
    return {'node':dc.asdict(s),'state':state,'config':cfg,'receipt':receipt(s),
            'runtime':dict(old['runtime'],config_sha256=p.sha(p.canonical_json(cfg)))}


def validate_snapshot(snap):
    p.need(isinstance(snap,dict) and set(snap)==set(files('EDGE')),'CHANGE_SNAPSHOT_FORMAT')
    s=NodeSpec(**snap['node'])
    p.need(snap==candidate(snap,s,snap['state']),'CHANGE_SNAPSHOT_DRIFT')
    r=snap['runtime']
    p.need(r.get('schema')==1 and r.get('status')=='READY' and r.get('role')==s.role,'CHANGE_RUNTIME_FORMAT')
    return s


def snapshot(s):
    d={k:read_json(v) for k,v in files(s.role).items()}
    p.need(validate_snapshot(d)==s,'CHANGE_NODE_DRIFT')
    for key,path in files(s.role).items():
        p.need(p.safe_read(path,4*1024*1024,private=True)==p.canonical_json(d[key]),'CHANGE_NONCANONICAL_STATE')
    return d


def edge_candidate(old,peer,dev):
    s=validate_snapshot(old);p.need(s.role=='EDGE','EDGE_ONLY')
    m=decode(old['state']['current'])
    p.need(peer.server_name==m.local.server_name,'PEER_TARGET_SNI_MISMATCH')
    # Local keys, port, address, SNI and all profile credentials are unchanged.
    new=Edge(m.local,peer,m.profiles)
    ns=dc.replace(s,peer_address=peer.address,peer_port=peer.port,peer_iface=dev)
    return candidate(old,ns,{'schema':1,'current':encode(new),'pending':None})


def egress_candidate(old,address,managed):
    s=validate_snapshot(old);p.need(s.role=='EGRESS','EGRESS_ONLY')
    ns=dc.replace(s,address=address,bind_ipv4=True,managed_ipv4=managed)
    state=dict(old['state'],local=dc.asdict(dc.replace(Local(**old['state']['local']),address=address)))
    return candidate(old,ns,state)


def envelope(s,state):
    local=Local(**state['local'])
    return {'schema':1,'edge_address':s.peer_address,'edge_port':s.peer_port,
            'peer':dc.asdict(Peer(local.address,local.port,local.server_name,local.password,local.short_id,state['credential']))}


def validate_transition(d):
    p.need(isinstance(d,dict) and set(d)=={'schema','phase','old','new','add_new'} and d['schema']==1
           and d['phase'] in ('APPLY','VERIFY') and type(d['add_new']) is bool,'CHANGE_JOURNAL_FORMAT')
    old,new=d['old'],d['new'];s,t=validate_snapshot(old),validate_snapshot(new)
    p.need(s.role==t.role and (s!=t or old['state']!=new['state']),'CHANGE_NOT_NEEDED')
    if s.role=='EDGE':
        m=decode(new['state']['current'])
        p.need(not d['add_new'] and new==edge_candidate(old,m.peer,t.peer_iface),'CHANGE_SCOPE_DRIFT')
    else:
        p.need(new==egress_candidate(old,t.address,t.managed_ipv4),'CHANGE_SCOPE_DRIFT')
        p.need(not d['add_new'] or (t.managed_ipv4 and t.address!=s.address),'EXTRA_IPV4_OWNERSHIP_REQUIRED')
    p.need(a.unit(s)==a.unit(t),'CHANGE_UNIT_DRIFT')
    return s,t


def known_files(d):
    s,t=validate_transition(d)
    for k,path in files(s.role).items():
        raw=p.safe_read(path,4*1024*1024,private=True)
        p.need(raw in (p.canonical_json(d['old'][k]),p.canonical_json(d['new'][k])),'CHANGE_UNKNOWN_FILE_STATE')
    return s,t


def installed_pins(d):
    # Never trust a journal to authorize arbitrary artifact paths. Require the
    # same release and historical install stage as the active package.
    from installer_recovery import installed_pins as expected
    s,t=validate_transition(d)
    m=p.verify_stage(p.STAGE)
    p.need(NodeSpec(**m['spec']).role==s.role,'CHANGE_STAGE_ROLE')
    pins=expected(s,m)
    p.need(d['old']['runtime']['artifacts']==pins and d['new']['runtime']['artifacts']==pins,'CHANGE_RELEASE_PIN_MISMATCH')
    p.need(a.STATE.resolve()==a.STATE and a.CONF.resolve()==a.CONF,'CHANGE_UNTRUSTED_PATH')
    for name,pin in pins.items():
        path=Path(name);p.need(path.resolve()==path and path.stat().st_uid==0 and not path.stat().st_mode&0o022 and p.sha(p.safe_read(path,100*1024*1024))==pin,'CHANGE_ARTIFACT_DRIFT')


def stopped(s):
    p.need(a.sysctl('show',a.UNIT,'-p','MainPID','--value')=='0','CHANGE_XRAY_STILL_RUNNING')
    p.need(a.sysctl('show',a.UNIT,'-p','ActiveState','--value') in ('inactive','failed'),'CHANGE_XRAY_STILL_RUNNING')
    p.need(a.listen_free(s),'CHANGE_PORT_STILL_BUSY')


def known_firewall(s,t):
    mode,foreign,own=fw.observe(allow_owned=True)
    if own:
        actual=fw.own_canonical(own)
        p.need(actual in (fw.own_canonical(fw.model(s)),fw.own_canonical(fw.model(t))),'CHANGE_UNKNOWN_FIREWALL')
    return mode,foreign,own


def replacement_batch(target,exists):
    data=json.loads(fw.batch(target))
    if exists:data['nftables'].insert(0,{'delete':{'table':{'family':'inet','name':fw.TABLE}}})
    return p.canonical_json(data)


def switch_firewall(s,t,target, *, dry=False):
    mode,foreign,own=known_firewall(s,t)
    wanted=fw.own_canonical(fw.model(target))
    if own and fw.own_canonical(own)==wanted:return
    batch=replacement_batch(target,bool(own))
    p.run([fw.NFT,'-j','-c','-f','-'],input=batch)
    if dry:return
    stopped(s)
    m,f,current=known_firewall(s,t)
    p.need((m,f,fw.own_canonical(current))==(mode,foreign,fw.own_canonical(own)),'CHANGE_FIREWALL_SNAPSHOT_DRIFT')
    p.run([fw.NFT,'-j','-f','-'],input=batch)
    m,f,current=fw.observe(allow_owned=True)
    p.need((m,f)==(mode,foreign),'CHANGE_FOREIGN_FIREWALL_DRIFT')
    fw.verify_owned(target,current)


def validate_config(cfg):
    with tempfile.TemporaryDirectory(prefix='.peer-validate-',dir=a.CONF) as d:
        path=Path(d)/'candidate.json';p.write_new(path,p.canonical_json(cfg))
        p.run([str(a.ROOT/'xray'),'run','-test','-config',str(path)],timeout=25)


def exit_ip(socks,expected):
    args=['/usr/bin/curl','--disable','-4','--fail','--silent','--show-error','--noproxy','',
          '--proxy',f'socks5h://127.0.0.1:{socks}','--connect-timeout','12','--max-time','20',
          '--max-filesize','128','https://api.ipify.org/']
    out=p.run(args,timeout=24)
    p.need(out.decode('ascii','strict').strip()==expected,'NEW_EGRESS_EXIT_IP_MISMATCH')


def preflight_peer(model):
    with ac.temporary_config_client(lambda port:ac.peer_client_config(port,model),a.ROOT/'xray',a.CONF) as socks:
        p.need(ac.positive(ac.curl_sample(socks=socks)),'NEW_PEER_AUTHENTICATED_HTTPS_FAILED')
        exit_ip(socks,model.peer.address)
    print('NEW_PEER_AUTHENTICATED_HTTPS_AND_EXIT_IP: PASS',flush=True)


def after_change(t,new):
    if t.role=='EGRESS':
        ac.egress() # includes source-bound HTTPS, DNS and negative ingress probe
        print('EGRESS_LOCAL_CHECK: PASS; EDGE_SWITCH_REQUIRED',flush=True)
    else:
        m=decode(new['state']['current'])
        if m.profiles:
            with ac.temporary_client(m,m.profiles[0]) as socks:
                p.need(ac.positive(ac.curl_sample(socks=socks)),'NEW_CASCADE_HTTPS_FAILED')
                exit_ip(socks,m.peer.address)
            print('EXISTING_PROFILE_HTTPS_AND_EXIT_IP: PASS',flush=True)
        else:
            print('NO_ACTIVE_PROFILE: FULL_CASCADE_NOT_TESTED',flush=True)


def move(d, target):
    """Both forward and rollback. Caller holds stage and EDGE journal lock."""
    s,t=known_files(d);new=d[target];desired=NodeSpec(**new['node'])
    installed_pins(d)
    known_firewall(s,t)
    # Block startup while any persistent state may be partially replaced.
    d=dict(d,phase='APPLY');atomic_json(marker(),d)
    a.sysctl('stop',a.UNIT);stopped(s)
    if desired.bind_ipv4:
        extra.ensure(desired,allow_add=True)
        extra.source_routes(desired)
    fw.check_route(desired)
    switch_firewall(s,t,desired)
    for key,path in files(s.role).items():atomic_json(path,new[key])
    if target=='old' and d['add_new']:extra.remove_added(t)
    p.need(known_files(d)==(s,t),'CHANGE_VERIFY_FILES')
    p.need(snapshot(desired)==new,'CHANGE_TARGET_STATE_MISMATCH')
    # State and firewall now fully coherent. Guard will still independently
    # validate exact receipt and config at ExecStartPre and on boot.
    atomic_json(marker(),dict(d,phase='VERIFY'))
    a.sysctl('reset-failed',a.GUARD,a.UNIT)
    a.sysctl('start',a.GUARD)
    a.sysctl('start',a.TRAFFIC)
    a.sysctl('start',a.TIMER)
    a.sysctl('start',a.UNIT)
    p.need(a.wait_runtime(desired)==desired,'CHANGE_RUNTIME_NOT_RESTORED')
    return desired


def finish():
    marker().unlink();sync_dir(a.STATE)


def rollback():
    d=read_json(marker());validate_transition(d)
    try:
        move(d,'old');finish()
    except BaseException:
        # Do not try to repair an unknown state. The private journal is retained.
        try:a.sysctl('stop',a.UNIT)
        except BaseException:pass
        raise p.Stop('PEER_CHANGE_RECOVERY_REVIEW') from None
    print('RESULT: PREVIOUS_CONFIGURATION_RESTORED; REMOTE_CONNECTIVITY_NOT_PROVEN',flush=True)


def apply_change(old,new, *, add_new=False):
    d={'schema':1,'phase':'APPLY','old':old,'new':new,'add_new':add_new}
    s,t=validate_transition(d)
    p.need(not os.path.lexists(marker()),'PEER_CHANGE_INCOMPLETE')
    p.need(snapshot(s)==old,'CHANGE_BASELINE_DRIFT')
    installed_pins(d)
    validate_config(new['config'])
    switch_firewall(s,t,t,dry=True)
    fw.check_route(t)
    if t.role=='EDGE':preflight_peer(decode(new['state']['current']))
    else:
        present=extra.location(t)
        p.need((present is None)==add_new,'EXTRA_IPV4_BASELINE_DRIFT')
        if present is not None:extra.source_routes(t)
    p.need(snapshot(s)==old and not os.path.lexists(marker()),'CHANGE_BASELINE_DRIFT')
    # Durable undo state before the first service or address mutation.
    atomic_json(marker(),d)
    try:
        actual=move(d,'new');after_change(actual,new)
        p.need(snapshot(actual)==new,'CHANGE_FINAL_STATE_DRIFT')
        a.verify()
    except BaseException as e:
        import re
        code=str(e) if isinstance(e,p.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('PEER_CHANGE_DETAIL:',code,flush=True)
        # Recover only a verified old/new state. No blind replay of apply.
        rollback()
        raise p.Stop('PEER_CHANGE_ROLLED_BACK') from None
    finish()
    print('RESULT: PEER_CHANGE_LOCAL_COMMIT_PASS',flush=True)
    return t


def private_transfer(path):
    p.trusted_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        p.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and 0<st.st_size<=65536,'UNSAFE_PRIVATE_INPUT')
        if st.st_mode&0o077:os.fchmod(fd,0o600);os.fsync(fd)
    finally:os.close(fd)
    return p.read_peer_transfer(path)


def replace_peer(s,path):
    from installer_request import route_device
    from installer_guided import public_ipv4
    d,peer=private_transfer(path)
    p.need(d['edge_address']==s.address,'PEER_EDGE_MISMATCH')
    # edge_port is historical metadata on EGRESS; its ingress ACL matches EDGE IP.
    # A previous EDGE alternate port must never be changed by peer replacement.
    if d['edge_port']!=s.listen_port:print('EDGE_LISTEN_PORT_UNCHANGED; PEER_METADATA_PORT_IGNORED',flush=True)
    public_ipv4(peer.address)
    old=snapshot(s)
    dev=route_device(p.text(['/usr/sbin/ip','-j','-4','route','get',peer.address]))
    new=edge_candidate(old,peer,dev)
    if new==old:
        print('RESULT: PEER_ALREADY_CURRENT; NO_CHANGES',flush=True);return
    apply_change(old,new)
    print('CLIENT_PROFILES_AND_LINKS_PRESERVED: YES',flush=True)


def change_ipv4(s,address,managed,path):
    from installer_guided import public_ipv4
    from installer_recovery import publish_peer,peer_bytes
    public_ipv4(address)
    old=snapshot(s)
    if address==s.address:
        print('RESULT: IPV4_ALREADY_CURRENT; NO_CHANGES',flush=True);return
    new=egress_candidate(old,address,managed)
    ns=NodeSpec(**new['node']);absent=extra.location(ns) is None
    p.need(not absent or managed,'EXTRA_IPV4_NOT_CONFIGURED')
    if not absent and managed:
        # Already configured by OS/provider, do not claim ownership of it.
        new=egress_candidate(old,address,False)
        ns=NodeSpec(**new['node'])
    previous=envelope(s,old['state']);current=envelope(ns,new['state'])
    if os.path.lexists(path):
        previous_raw=peer_bytes(path)
        p.need(json.loads(previous_raw) in (previous,current),'PEER_EXPORT_UNRELATED')
    else:previous_raw=None
    actual=apply_change(old,new,add_new=absent)
    # Export is recoverable independently after commit. No stale backup is
    # required for the exact prior envelope; the operator can re-export.
    try:
        if previous_raw is None:publish_peer(path,current)
        else:
            p.need(peer_bytes(path)==previous_raw,'PEER_EXPORT_INPUT_CHANGED')
            atomic_json(path,current)
    except BaseException:
        print('IPV4_CHANGE_COMMITTED: YES; USE_MENU_EXPORT',flush=True)
        raise p.Stop('PEER_EXPORT_RETRY_ONLY') from None
    print('RESULT: EGRESS_IPV4_CHANGED; TRANSFER_PEER_AND_SWITCH_EDGE',flush=True)
    return actual
