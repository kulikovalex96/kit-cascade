"""V1.0 portable state backup; explicit restore to a KIT-free matching host.
Never extract archive-supplied executables. Use pinned release assets and existing
installer activation. Caller serializes installer and EDGE operations.
"""
import dataclasses as dc
import datetime
import ipaddress
import json
import os
import secrets
import tempfile
from pathlib import Path

import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import firewall_coexist as fw
from cascade_model import Local, Peer
from deployment import NodeSpec
from local_state import atomic_json, read_json, sync_dir
from profile_journal import Journal, decode
from traffic_linux import TrafficStore, sample_linux
from traffic_state import Traffic
from peer_change import model_config
from version_upgrade import pending_clear

INPUT = Path('/root/KIT-Cascade-backup.json')
LIMIT = 16 * 1024 * 1024


def history_names(role):
    common={'stage.json','prepare-status.json','private/config.json',
            'templates/firewall.nft.json','templates/xray.service'}
    return common | ({'private/profile-state.json','private/operation.lock'} if role=='EDGE'
                     else {'private/egress-state.json','private/peer-for-edge.json'})


def strict_json(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            p.need(k not in d,'BACKUP_DUPLICATE_KEY');d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:p.need(False,'BACKUP_JSON_CONSTANT'))


def history(s):
    m=p.verify_stage(p.STAGE)
    names=history_names(s.role)
    p.need(set(m['files'])==names-{'stage.json','prepare-status.json'} | {'components/'+n for n in p.ASSETS},'BACKUP_STAGE_SET')
    return {n:p.safe_read(p.STAGE/n,4*1024*1024,private=True,allow_empty=True).decode('utf-8') for n in sorted(names)}


def validate(d):
    """Pure validation, excluding the release asset byte check in build_stage."""
    p.need(isinstance(d,dict) and set(d)=={'schema','version','created_utc','node','state','traffic','history'}
           and type(d['schema']) is int and d['schema']==1 and d['version']=='V1.0','BACKUP_FORMAT')
    dt=datetime.datetime.fromisoformat(d['created_utc'])
    p.need(dt.utcoffset()==datetime.timedelta(0),'BACKUP_TIME')
    s=NodeSpec(**d['node']);p.need(100<=s.service_uid<=999,'BACKUP_UID')
    p.need(all(ipaddress.IPv4Address(x).is_global and not ipaddress.IPv4Address(x).is_multicast for x in (s.address,s.peer_address)),'BACKUP_PUBLIC_IPV4')
    cfg=model_config(s,d['state'])
    h=d['history'];p.need(isinstance(h,dict) and set(h)==history_names(s.role) and all(isinstance(v,str) for v in h.values()),'BACKUP_HISTORY_SET')
    m=strict_json(h['stage.json']);orig=NodeSpec(**m['spec'])
    expected=(dc.replace(orig,peer_address=s.peer_address,peer_port=s.peer_port,peer_iface=s.peer_iface) if s.role=='EDGE'
              else dc.replace(orig,address=s.address,bind_ipv4=s.bind_ipv4,managed_ipv4=s.managed_ipv4))
    p.need(s==expected,'BACKUP_NODE_DRIFT')
    p.need(set(m['files'])==set(h)-{'stage.json','prepare-status.json'} | {'components/'+n for n in p.ASSETS},'BACKUP_STAGE_SET')
    for n,raw in h.items():
        if n not in ('stage.json','prepare-status.json'):
            p.need(p.sha(raw.encode())==m['files'][n],'BACKUP_HISTORY_PIN')
    p.need(m['stage']=='PREPARED_NOT_ACTIVATED' and m['activation_authorized'] is False,'BACKUP_STAGE_STATUS')
    st=strict_json(h['prepare-status.json'])
    gate='AUTHENTICATED_PEER_HTTPS_PASS' if s.role=='EDGE' else 'TARGET_ONLY_EDGE_PENDING'
    p.need(st.get('schema')==1 and st.get('activation_mode')=='SEQUENTIAL_V1' and st.get('peer_gate')==gate and st.get('status')==r.ACCEPTED,'BACKUP_ACCEPTANCE_STATUS')
    n='private/profile-state.json' if s.role=='EDGE' else 'private/egress-state.json'
    initial=strict_json(h[n]);raw=p.canonical_json(model_config(orig,initial))
    p.need(raw==h['private/config.json'].encode() and p.sha(raw)==m['config_sha256'],'BACKUP_STAGE_CONFIG')
    p.need(h['templates/firewall.nft.json'].encode()==fw.batch(orig),'BACKUP_STAGE_FIREWALL')
    from deployment import xray_unit
    p.need(h['templates/xray.service']==xray_unit(orig),'BACKUP_STAGE_UNIT')
    if s.role=='EDGE':
        first=decode(initial['current']);current=decode(d['state']['current'])
        p.need(not first.profiles and first.local==current.local and h['private/operation.lock']=='','BACKUP_EDGE_IDENTITY')
    else:
        loc=Local(**initial['local']);peer=Peer(loc.address,loc.port,loc.server_name,loc.password,loc.short_id,initial['credential'])
        p.need(strict_json(h['private/peer-for-edge.json'])==dc.asdict(peer),'BACKUP_PEER_DRIFT')
        p.need(d['state']==dict(initial,local=dc.asdict(dc.replace(loc,address=s.address))),'BACKUP_EGRESS_IDENTITY')
    t=d['traffic'];p.need(set(t)=={'schema','interface','traffic'} and t['schema']==1 and t['interface']==s.traffic_iface,'BACKUP_TRAFFIC_FORMAT')
    total=Traffic.from_dict(t['traffic'])
    return s,m,cfg,st,total


def encode_backup(d):
    validate(d)
    raw=p.canonical_json({'payload':d,'sha256':p.sha(p.canonical_json(d))})
    p.need(len(raw)<=LIMIT,'BACKUP_SIZE');return raw


def load(path):
    r.trusted_private_dir(path.parent)
    raw=p.safe_read(path,LIMIT,private=True)
    env=strict_json(raw)
    p.need(set(env)=={'payload','sha256'} and p.sha(p.canonical_json(env['payload']))==env['sha256'],'BACKUP_CHECKSUM')
    validate(env['payload']);return env['payload']


def create(s, home=Path('/root')):
    r.trusted_private_dir(home);pending_clear(s)
    p.need(not os.path.lexists(a.STATE/'v10-upgrade-incomplete.json'),'BACKUP_UPDATE_PENDING')
    _,st,_=r.inspect();p.need(st['status']==r.ACCEPTED,'BACKUP_ACCEPTANCE_STATUS')
    statefile=a.STATE/('profile-state.json' if s.role=='EDGE' else 'egress-state.json')
    state=read_json(statefile);h=history(s)
    store=TrafficStore(a.STATE/'traffic')
    # Capture an up-to-date total without writing the live checkpoint. Independent
    # checkpoint writer is serialized for this brief read/sample only.
    with store.lock():
        name,old=store._load();total=old.update(store.reader(name))
    d={'schema':1,'version':'V1.0','created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
       'node':dc.asdict(s),'state':state,'history':h,'traffic':{'schema':1,'interface':name,'traffic':total.to_dict()}}
    raw=encode_backup(d)
    p.need(r.inspect()[0]==s and read_json(statefile)==state and history(s)==h,'BACKUP_STATE_CHANGED')
    path=home/('KIT-Cascade-'+s.role+'-'+secrets.token_hex(8)+'.json')
    r.durable_new(path,raw);p.need(load(path)==d,'BACKUP_READBACK')
    print('Резервная копия: '+str(path)+' (0600). Содержит секреты; храните вне VPS в защищённом месте.',flush=True)
    print('RESULT: PORTABLE_BACKUP_CREATED; RESTORE_NOT_TESTED',flush=True)
    return path


def build_stage(d, root, assets):
    s,m,cfg,st,total=validate(d)
    p.need(set(assets)==p.ASSETS,'BACKUP_ASSET_SET')
    for n,raw in assets.items():
        p.need(p.sha(raw)==m['files']['components/'+n],'BACKUP_RELEASE_ASSET_PIN')
    p.need(p.sha(assets['xray'])==p.BIN_PIN,'BACKUP_XRAY_PIN')
    for sub in ('private','components','templates'):(root/sub).mkdir(mode=0o700)
    for n,raw in assets.items():p.write_new(root/'components'/n,raw,0o700 if n=='xray' else 0o600)
    for n,raw in d['history'].items():p.write_new(root/n,raw.encode())
    p.need(p.verify_stage(root)==m,'BACKUP_STAGE_VERIFY')
    return s,m,cfg,st,total


def host_gate(s):
    # Reuse the normal read-only preflight, without changing packages or routes.
    req=p.Request(**{k:v for k,v in dc.asdict(s).items() if k in p.Request.__dataclass_fields__})
    report=p.preflight(req)
    p.need(report.get('prepare_ready') is True and not report['missing_packages'],'RESTORE_PREREQUISITES')
    p.need(report['uid_candidate']==s.service_uid,'RESTORE_UID_MISMATCH')
    matching_network(s)
    fw.syntax_check(s)


def matching_network(s):
    # Also used BEFORE quarantining an installed node for recovery.
    rows=json.loads(p.text(['/usr/sbin/ip','-j','-4','address','show']))
    matches=[(r.get('ifname'),v.get('scope')) for r in rows for v in r.get('addr_info',[]) if v.get('family')=='inet' and v.get('local')==s.address]
    p.need(matches==[(s.traffic_iface,'global')],'RESTORE_ADDRESS_NOT_PRESENT')
    sample_linux(s.traffic_iface);sample_linux(s.peer_iface)
    if s.bind_ipv4:
        from extra_ipv4 import source_routes
        source_routes(s)


def rebaseline(total,sample):
    # Never attribute counter growth while KIT was absent; keep old totals and
    # record one continuity gap even when restoration occurs in the same boot.
    return Traffic(sample,total.rx,total.tx,total.gaps+1)


def restore(d, archive, home=Path('/root')):
    """Only a clean KIT-free host, same network identity, existing dependencies.
    On incomplete restore leave durable evidence and stop only the newly owned Xray.
    Never overwrite an existing KIT installation or resurrect live revoked users.
    """
    r.trusted_private_dir(home)
    s,m,cfg,st,total=validate(d)
    host_gate(s)
    assets=p.asset_bytes(p.safe_read(archive,p.MAX_ARCHIVE_BYTES))
    with tempfile.TemporaryDirectory(prefix='.kit-restore-',dir=home) as tmp:
        root=Path(tmp)/'stage';root.mkdir(mode=0o700)
        build_stage(d,root,assets)
        candidate=Path(tmp)/'active.json';p.write_new(candidate,p.canonical_json(cfg))
        p.run([str(root/'components/xray'),'run','-test','-config',str(candidate)],timeout=25)
        # For EDGE prove current (not historical stage) peer before activation.
        if s.role=='EDGE':
            from installer_acceptance import temporary_config_client,peer_client_config,curl_sample,positive
            model=decode(d['state']['current'])
            with temporary_config_client(lambda port:peer_client_config(port,model),root/'components/xray',Path(tmp)) as port:
                p.need(positive(curl_sample(socks=port)),'RESTORE_PEER_NOT_PROVEN')
        else:a.target_control(s)
        host_gate(s)
        # Reserve stage path without replacing any existing path. Publish only
        # validated fixed members, durable intent before any account/unit changes.
        p.STAGE.mkdir(mode=0o700);sync_dir(p.STAGE.parent)
        atomic_json(a.STATUS,dict(st,status='RESTORE_IN_PROGRESS'))
        for sub in ('private','components','templates'):(p.STAGE/sub).mkdir(mode=0o700)
        for n in m['files']:
            p.write_new(p.STAGE/n,(root/n).read_bytes(),0o700 if n=='components/xray' else 0o600)
        p.write_new(p.STAGE/'stage.json',(root/'stage.json').read_bytes())
        p.need(p.verify_stage(p.STAGE)==m,'RESTORE_STAGE_VERIFY')
        units_owned=False
        with a.stage_lock():
            try:
                p.run(['/usr/sbin/groupadd','--system','kit-xray'])
                p.run(['/usr/sbin/useradd','--system','--uid',str(s.service_uid),'--gid','kit-xray','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','kit-xray'])
                a.install_files(s,m);units_owned=True
                atomic_json(a.CONF/'config.json',cfg)
                atomic_json(a.STATE/('profile-state.json' if s.role=='EDGE' else 'egress-state.json'),d['state'])
                rec=read_json(a.REC);rec['config_sha256']=p.sha(p.canonical_json(cfg));atomic_json(a.REC,rec)
                store=TrafficStore(a.STATE/'traffic')
                with store.lock():store._save(s.traffic_iface,rebaseline(total,sample_linux(s.traffic_iface)))
                from live_guard import spec
                p.need(spec()==s,'RESTORE_ACCOUNT_DRIFT')
                p.run(['/usr/bin/systemd-analyze','verify',*[str(a.SYS/u) for u in p.UNITS]],timeout=60)
                a.sysctl('daemon-reload');a.sysctl('enable',a.GUARD,a.TRAFFIC,a.TIMER,a.UNIT)
                a.sysctl('start',a.GUARD);a.apply_or_verify(s)
                a.sysctl('start',a.TRAFFIC);a.sysctl('start',a.TIMER);a.sysctl('start',a.UNIT)
                p.need(a.wait_runtime(s)==s,'RESTORE_RUNTIME')
                # Historical acceptance is carried forward, not repeated; client
                # connectivity is explicitly required after recovery.
                atomic_json(a.STATUS,st)
                p.need(r.inspect()[0]==s,'RESTORE_INSPECT')
                print('RESULT: RESTORE_LOCAL_PASS; CLIENT_TEST_REQUIRED; TRAFFIC_GAP_RECORDED',flush=True)
            except BaseException:
                stopped=True
                if units_owned:
                    try:a.sysctl('stop',a.UNIT);a.sysctl('disable',a.UNIT);p.need(a.listen_free(s),'RESTORE_PORT_BUSY')
                    except BaseException:stopped=False
                # Attempt the stop even when recording failure itself may fail.
                try:atomic_json(a.STATUS,dict(st,status='RESTORE_INCOMPLETE_REVIEW'))
                except BaseException:raise p.Stop('RESTORE_STATUS_WRITE_FAILED_REVIEW') from None
                if not stopped:raise p.Stop('RESTORE_STOP_UNCERTAIN_REVIEW') from None
                raise p.Stop('RESTORE_INCOMPLETE_REVIEW') from None


def restore_menu():
    d=load(INPUT);s,*_=validate(d)
    print('Восстановление '+s.role+' из копии '+d['created_utc']+'. Только при отсутствии KIT на VPS.',flush=True)
    print('ВНИМАНИЕ: позднее созданные профили могут исчезнуть, отозванные — снова активироваться; трафик после даты копии может быть потерян. Проверьте актуальность копии. Старый узел должен быть выключен. Требуются прежний IPv4, интерфейсы, свободный UID и зависимости.',flush=True)
    host_gate(s)
    if r.ask('Подтвердите восстановление (RESTORE): ')!='RESTORE':return
    restore(d,a.SRC.parent/'payload/Xray-linux-64.zip')
