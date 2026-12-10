"""Explicit quarantine of recognizable KIT components; no recursive deletion.
Unknown ownership, live damaged services, incomplete APT or cleanup: STOP.
Run only from the verified installer while its bootstrap lock is held.
"""
import dataclasses as dc
import grp
import os
import pwd
import re
import stat
import tempfile
from contextlib import ExitStack
from pathlib import Path

import installer_apply as a
import installer_prepare as p
import installer_recovery as r
import firewall_coexist as fw
from deployment import NodeSpec
from local_state import atomic_json, exclusive, read_json, sync_dir

INTENT=Path('/var/lib/our-cascade-kit-cleanup-incomplete')
BOOT=Path('/var/lib/our-cascade-kit-bootstrap-incomplete')
HOME=Path('/root')


def exists(q): return os.path.lexists(q)


def roots():
    return (p.STAGE,a.ROOT,a.CONF,a.STATE,a.ENTRY,a.TOOL,*(a.SYS/u for u in p.UNITS))


def safe_entry(q, device):
    st=q.lstat()
    p.need(q.resolve()==q and st.st_uid==0 and not st.st_mode&0o022 and st.st_dev==device,
           'CLEANUP_UNTRUSTED_PATH')
    p.need(stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) and st.st_nlink==1,
           'CLEANUP_UNTRUSTED_TYPE')
    # mountinfo also detects same-device bind mounts (ismount alone cannot).
    mountpoints={re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),line.split()[4])
                 for line in Path('/proc/self/mountinfo').read_text().splitlines()}
    p.need(str(q) not in mountpoints and not os.path.ismount(q),'CLEANUP_MOUNT_POINT')
    return stat.S_ISDIR(st.st_mode)


def state_member(name):
    if name in {'node.json','runtime.json','profile-state.json','egress-state.json',
                'operation.lock','firewall-observed.json','firewall-intent.json',
                'traffic','traffic/traffic.json','traffic/traffic.lock',
                'v10-upgrade-incomplete.json','peer-change.json','dns-upgrade-incomplete.json'}:
        return True
    if re.fullmatch(r'v10-upgrade-(committed|rolled-back)-[a-f0-9]+\.json',name):return True
    if re.fullmatch(r'dns-upgrade-backup-[a-zA-Z0-9_-]+(?:/(?:old.service|runtime.json|new.service|new-runtime.json|resolv.conf|result.json))?',name):return True
    return False


def tree(q,allowed,device):
    p.need(safe_entry(q,device),'CLEANUP_EXPECTED_DIRECTORY')
    for child in q.rglob('*'):
        p.need(allowed(str(child.relative_to(q))),'CLEANUP_UNKNOWN_MEMBER')
        safe_entry(child,device)


def unit_state(name):
    keys=('LoadState','ActiveState','MainPID','FragmentPath','DropInPaths','Names',
          'NeedDaemonReload','BoundBy','RequiredBy','ConsistsOf','PropagatesStopTo','Job')
    raw=a.sysctl('show',name,*(v for k in keys for v in ('-p',k)))
    d=dict(x.split('=',1) for x in raw.splitlines() if '=' in x)
    p.need(set(keys)-{'MainPID','Job'}<=set(d),'CLEANUP_UNIT_PROPERTIES')
    return d


def unit_plan(s):
    known={a.GUARD:{a.GUARD_UNIT},a.TRAFFIC:{a.TRAFFIC_UNIT},
           a.CHECKPOINT:{a.CHECKPOINT_UNIT},a.TIMER:{a.TIMER_UNIT},
           a.UNIT:{a.unit(s),a.unit(s,private_dns=False)}}
    active=[];present=[]
    for name in p.UNITS:
        q=a.SYS/name;d=unit_state(name)
        p.need(not d['DropInPaths'] and d.get('Job','') in ('','0') and set(d['Names'].split())<= {name},'CLEANUP_UNIT_OVERRIDE')
        p.need(all(set(d[k].split())<=set(p.UNITS) for k in ('BoundBy','RequiredBy','ConsistsOf','PropagatesStopTo')),
               'CLEANUP_FOREIGN_DEPENDENCY')
        if exists(q):
            p.need(p.safe_read(q,1024*1024) in known[name],'CLEANUP_UNKNOWN_UNIT')
            present.append(name)
            p.need(d['LoadState'] in ('loaded','not-found') and d['FragmentPath'] in ('',str(q)), 'CLEANUP_UNIT_PATH')
            if d['LoadState']=='loaded':p.need(d['FragmentPath']==str(q),'CLEANUP_UNIT_PATH')
        else:
            p.need(d['LoadState']=='not-found' and not d['FragmentPath'],'CLEANUP_UNOWNED_UNIT')
        if d['ActiveState'] not in ('inactive','failed'):
            p.need(d['ActiveState']=='active' and name in present and d['NeedDaemonReload']=='no','CLEANUP_UNIT_BUSY')
            active.append(name)
        else:p.need(d.get('MainPID','0') in ('','0'),'CLEANUP_UNIT_BUSY')
    return tuple(present),tuple(active)


def account(s):
    try:u=pwd.getpwnam('kit-xray')
    except KeyError:u=None
    try:g=grp.getgrnam('kit-xray')
    except KeyError:g=None
    if g is not None:
        p.need(u is not None,'CLEANUP_GROUP_ONLY_OWNERSHIP_REVIEW')
        p.need(not g.gr_mem and all(v.pw_gid!=g.gr_gid or v.pw_name=='kit-xray' for v in pwd.getpwall())
               and all(v.gr_gid!=g.gr_gid or v.gr_name=='kit-xray' for v in grp.getgrall()),'CLEANUP_SHARED_GROUP')
        p.need(any(line.split(':',1)[0]=='kit-xray' for line in Path('/etc/group').read_text().splitlines()),'CLEANUP_NONLOCAL_GROUP')
    if u is not None:
        p.need(g is not None and 100<=u.pw_uid<=999 and u.pw_uid==s.service_uid and u.pw_gid==g.gr_gid and u.pw_dir=='/nonexistent' and u.pw_shell=='/usr/sbin/nologin','CLEANUP_ACCOUNT_DRIFT')
        p.need(all(v.pw_uid!=u.pw_uid or v.pw_name=='kit-xray' for v in pwd.getpwall()),'CLEANUP_SHARED_UID')
        p.need(not any('kit-xray' in v.gr_mem for v in grp.getgrall()),'CLEANUP_SUPPLEMENTARY_GROUP')
        p.need(any(line.split(':',1)[0]=='kit-xray' for line in Path('/etc/passwd').read_text().splitlines()),'CLEANUP_NONLOCAL_ACCOUNT')
    return u,g


def no_account_processes(u,g):
    if not u and not g:return
    for q in Path('/proc').glob('[0-9]*/status'):
        try: lines=q.read_text().splitlines()
        except FileNotFoundError:continue
        for line in lines:
            key,_,raw=line.partition(':')
            if key=='Uid' and u:p.need(str(u.pw_uid) not in raw.split(),'CLEANUP_UID_BUSY')
            if key in ('Gid','Groups') and g:p.need(str(g.gr_gid) not in raw.split(),'CLEANUP_GID_BUSY')


def firewall(s):
    own,foreign=fw.partition(p.text([fw.NFT,'-j','list','ruleset']))
    if own:
        fw.verify_owned(s,own)
        receipt=a.STATE/'firewall-observed.json';intent=a.STATE/'firewall-intent.json'
        expected={'schema':2,'batch_sha256':p.sha(fw.batch(s)),'policy':fw.own_canonical(fw.model(s))}
        p.need((exists(receipt) and read_json(receipt)==expected) or
               (not exists(receipt) and exists(intent) and read_json(intent)=={'schema':1,'batch_sha256':expected['batch_sha256'],'status':'APPLY_IN_PROGRESS'}),'CLEANUP_FIREWALL_OWNERSHIP')
    return bool(own),fw.canonical(foreign)


def release_assets():
    return p.asset_bytes(p.safe_read(a.SRC.parent/'payload/Xray-linux-64.zip',p.MAX_ARCHIVE_BYTES))


def plan(home=HOME):
    p.need(os.geteuid()==0,'ROOT_REQUIRED')
    p.need(not exists(INTENT) and not exists(BOOT),'CLEANUP_INCOMPLETE_OR_BOOTSTRAP_REVIEW')
    r.trusted_private_dir(home);device=home.stat().st_dev
    for q in roots():p.trusted_dir(q.parent)
    p.need(exists(p.STAGE),'CLEANUP_STAGE_REQUIRED')
    # Verify an independently pinned historical stage, not a path list supplied by runtime.json.
    from portable_backup import history_names
    names={'private','components','templates','stage.json','prepare-status.json'}
    names|=history_names('EDGE')|history_names('EGRESS')|{'components/'+n for n in p.ASSETS}
    tree(p.STAGE,lambda x:x in names,device)
    m=p.verify_stage(p.STAGE);orig=NodeSpec(**m['spec'])
    asset_blob=release_assets()
    p.need(set(m['files'])==history_names(orig.role)-{'stage.json','prepare-status.json'} | {'components/'+n for n in p.ASSETS},'CLEANUP_STAGE_SET')
    p.need(all(m['files']['components/'+n]==p.sha(raw) for n,raw in asset_blob.items()),'CLEANUP_STAGE_RELEASE')
    st=read_json(a.STATUS)
    p.need(st.get('schema')==1 and st.get('status') in ('PREPARED_NOT_ACTIVATED','APPLY_IN_PROGRESS','APPLY_FAILED_STOPPED_REVIEW','RESTORE_IN_PROGRESS','RESTORE_INCOMPLETE_REVIEW',r.ACCEPTED,r.ACTIVE),'CLEANUP_STAGE_STATUS')
    s=orig
    if exists(a.STATE):
        tree(a.STATE,state_member,device)
        if exists(a.STATE/'node.json'):
            s=NodeSpec(**read_json(a.STATE/'node.json'))
            expected=dc.replace(orig,peer_address=s.peer_address,peer_port=s.peer_port,peer_iface=s.peer_iface) if orig.role=='EDGE' else dc.replace(orig,address=s.address,bind_ipv4=s.bind_ipv4,managed_ipv4=s.managed_ipv4)
            p.need(s==expected,'CLEANUP_NODE_DRIFT')
        # Prefer dedicated rollback for transactional operations rather than cleanup.
        p.need(not any(exists(a.STATE/n) for n in ('peer-change.json','v10-upgrade-incomplete.json','dns-upgrade-incomplete.json')),'CLEANUP_TRANSACTION_REVIEW')
    if exists(a.ROOT):
        from service_dns import NAME
        allowed=set(p.ASSETS)|{'lib',NAME}|{'lib/'+n+'.py' for n in a.SOURCES}
        tree(a.ROOT,lambda x:x in allowed,device)
    if exists(a.CONF):tree(a.CONF,lambda x:x in ('config.json','guard.py'),device)
    for q,raw in ((a.ENTRY,a.wrapper('live_runtime','main')),(a.TOOL,a.wrapper('live_runtime','traffic_main'))):
        if exists(q):p.need(not safe_entry(q,device) and p.safe_read(q,1024*1024)==raw,'CLEANUP_UNKNOWN_WRAPPER')
    for name in p.UNITS:
        q=a.SYS/name
        if exists(q):p.need(not safe_entry(q,device),'CLEANUP_UNKNOWN_UNIT')
    present,active=unit_plan(s);u,g=account(s)
    p.need(not (u or g) or st['status']!='PREPARED_NOT_ACTIVATED','CLEANUP_ACCOUNT_OWNERSHIP')
    own,foreign=firewall(s)
    if active:
        # Never execute an unknown ExecStop (traffic checkpoint). When Xray is
        # active, insist on full runtime verification; when only helper units
        # remain active, require the entire executable set to be independently
        # pinned even if the config/receipt itself is damaged.
        from version_upgrade import OLD
        p.need(u is not None and g is not None,'CLEANUP_ACTIVE_ACCOUNT')
        new=r.installed_pins(s,m);old=dict(new)
        old.update({str(a.ROOT/'lib'/name):pin for name,pin in OLD.items()})
        actual={name:p.sha(p.safe_read(Path(name),100*1024*1024)) for name in new}
        p.need(actual in (new,old),'CLEANUP_ACTIVE_UNKNOWN')
        if a.UNIT in active:
            p.need(s.role!='EDGE' or exists(a.STATE/'operation.lock'),'CLEANUP_EDGE_LOCK_MISSING')
            p.need(r.inspect(source_pins=OLD if actual==old else None)[0]==s,'CLEANUP_ACTIVE_UNKNOWN')
    else:
        no_account_processes(u,g)
    if a.UNIT not in active:p.need(a.listen_free(s),'CLEANUP_LISTENER_BUSY')
    return s,tuple(q for q in roots() if exists(q)),present,active,u,g,own,foreign


def check_backup_ready(s,u):
    from portable_backup import matching_network
    p.need(not p.package_status(s.role),'CLEANUP_RESTORE_DEPENDENCIES')
    occupied={v.pw_uid for v in pwd.getpwall() if not (u and v.pw_name=='kit-xray' and v.pw_uid==u.pw_uid)}
    candidate=next((v for v in range(999,99,-1) if v not in occupied),None)
    p.need(candidate==s.service_uid,'CLEANUP_RESTORE_UID_MISMATCH')
    matching_network(s)


def quarantine(home=HOME, *, require_backup=False):
    """Show exact paths and require explicit consent. Preserve every moved byte."""
    with ExitStack() as locks:
        # Hold existing installer stage and EDGE operation lock, without creating
        # a missing lock file on a damaged/partial install.
        p.need(exists(p.STAGE),'CLEANUP_STAGE_REQUIRED')
        locks.enter_context(a.stage_lock())
        if exists(a.STATE/'operation.lock'):
            r.trusted_private_dir(a.STATE);safe_entry(a.STATE/'operation.lock',home.stat().st_dev)
            locks.enter_context(exclusive(a.STATE/'operation.lock'))
        initial=plan(home);s,paths,present,active,u,g,own,foreign=initial
        from portable_backup import INPUT, load, validate
        backup=None
        if exists(INPUT) or require_backup:
            backup=load(INPUT);p.need(validate(backup)[0]==s,'CLEANUP_BACKUP_NODE_MISMATCH')
            check_backup_ready(s,u)
            if a.UNIT in active:
                current=read_json(a.STATE/('profile-state.json' if s.role=='EDGE' else 'egress-state.json'))
                p.need(backup['state']==current,'CLEANUP_BACKUP_PROFILE_STATE_STALE')
            print('Проверена копия '+backup['created_utc']+'; будет использована только при следующем запуске.',flush=True)
        p.need(a.UNIT not in active or backup is not None,'CLEANUP_ACTIVE_BACKUP_REQUIRED')
        print('Очистка '+s.role+': компоненты будут перемещены в закрытый карантин /root, не удалены.',flush=True)
        for q in paths:print('  '+str(q),flush=True)
        print('Службы KIT: '+(', '.join(present) or 'нет')+'; активные: '+(', '.join(active) or 'нет'),flush=True)
        print('Системная учётная запись/группа KIT: '+('да' if u or g else 'нет')+'; собственная таблица firewall: '+('да' if own else 'нет'),flush=True)
        print('ВНИМАНИЕ: туннель остановится, чистая установка выдаст новые ключи/профили. Для сохранения ссылок нужна актуальная копия. Карантин не является готовой переносимой копией.',flush=True)
        if r.ask('Для очистки введите CLEAN KIT: ')!='CLEAN KIT':return False
        p.need(plan(home)==initial,'CLEANUP_PLAN_CHANGED')
        if backup is not None:
            p.need(load(INPUT)==backup,'CLEANUP_BACKUP_CHANGED')
            check_backup_ready(s,u)
            if a.UNIT in active:
                current=read_json(a.STATE/('profile-state.json' if s.role=='EDGE' else 'egress-state.json'))
                p.need(backup['state']==current,'CLEANUP_BACKUP_PROFILE_STATE_STALE')
        # Journal BEFORE any service/account/firewall changes. No blind resume.
        dest=Path(tempfile.mkdtemp(prefix='KIT-Cascade-quarantine-',dir=home));sync_dir(home)
        atomic_json(dest/'plan.json',{'schema':1,'status':'CLEANUP_IN_PROGRESS','paths':[str(q) for q in paths],'role':s.role})
        p.write_new(INTENT,p.canonical_json({'schema':1,'quarantine':str(dest)}))
        # Known active install only: stop Xray first, then checkpoint and remaining KIT units.
        for name in (a.UNIT,a.TIMER,a.CHECKPOINT,a.TRAFFIC,a.GUARD):
            if name in active:a.sysctl('stop',name)
        p.need(not unit_plan(s)[1],'CLEANUP_STOP_UNCERTAIN')
        p.need(a.listen_free(s),'CLEANUP_LISTENER_BUSY')
        no_account_processes(u,g)
        for name in present:
            if unit_state(name)['ActiveState']=='failed':a.sysctl('reset-failed',name)
            if name!=a.CHECKPOINT:a.sysctl('disable',name)
        p.need(firewall(s)==(own,foreign),'CLEANUP_FIREWALL_DRIFT')
        if own:
            p.run([fw.NFT,'delete','table','inet',fw.TABLE])
            p.need(firewall(s)==(False,foreign),'CLEANUP_FIREWALL_RESULT')
        p.need(account(s)==(u,g),'CLEANUP_ACCOUNT_CHANGED')
        if u:p.run(['/usr/sbin/userdel','kit-xray'])
        try:remaining=grp.getgrnam('kit-xray')
        except KeyError:remaining=None
        if remaining is not None:
            p.need(g==remaining,'CLEANUP_GROUP_CHANGED');p.run(['/usr/sbin/groupdel','kit-xray'])
        p.need(account(s)==(None,None),'CLEANUP_ACCOUNT_REMAINS')
        for i,q in enumerate(paths):
            # Fixed allowlist; never follow arbitrary paths from the receipt.
            target=dest/(str(i)+'-'+q.name)
            p.need(not exists(target),'CLEANUP_DESTINATION_EXISTS')
            os.rename(q,target);sync_dir(q.parent);sync_dir(dest)
        a.sysctl('daemon-reload')
        p.need(not any(exists(q) for q in roots()) and not unit_plan(s)[0] and not unit_plan(s)[1]
               and all(unit_state(n)['ActiveState']=='inactive' for n in p.UNITS),'CLEANUP_RESIDUAL')
        atomic_json(dest/'plan.json',{'schema':1,'status':'CLEANUP_COMPLETE','paths':[str(q) for q in paths],'role':s.role})
        INTENT.unlink();sync_dir(INTENT.parent)
        print('Карантин: '+str(dest)+' (содержит секреты). Запустите тот же установщик снова для чистой установки или восстановления.',flush=True)
        print('RESULT: KIT_QUARANTINED; INSTALLATION_NOT_RUN',flush=True)
        return True


def menu():
    print('Конфликтующая установка KIT.\n1. Проверить возможность безопасной очистки KIT\n0. Выход',flush=True)
    if r.ask('Выберите действие: ')=='1':quarantine()
