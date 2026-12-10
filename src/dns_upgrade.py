"""RC6 known installed EGRESS migration, with durable backup and rollback.
Only the KIT-owned Xray unit, runtime pins and resolver file change. Caller
holds the existing installer stage lock. No package/firewall/SSH writes.
A killed process leaves an intent and a private backup for operator review.
"""
import json
import os
import stat
import re
import tempfile
from pathlib import Path

import installer_apply as apply
import installer_prepare as prep
import installer_recovery as recovery
import installer_acceptance as acceptance
import live_runtime as live
from local_state import atomic_json, read_json, sync_dir
from service_dns import NAME, RESOLVER


def marker():
    return apply.STATE/'dns-upgrade-incomplete.json'


def read_owned(path, mode):
    path=Path(path); prep.trusted_dir(path.parent)
    st=path.lstat()
    prep.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode, 'DNS_UPGRADE_FILE_OWNERSHIP')
    return prep.safe_read(path,4*1024*1024,private=mode==0o600)


def replace_owned(path, expected, raw, mode):
    prep.need(read_owned(path,mode)==expected,'DNS_UPGRADE_FILE_DRIFT')
    fd,tmp=tempfile.mkstemp(prefix='.kit-dns-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(raw);f.flush();os.fsync(f.fileno())
        prep.need(read_owned(path,mode)==expected,'DNS_UPGRADE_FILE_DRIFT')
        os.replace(tmp,path);sync_dir(path.parent)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)


def absent(path):
    return not os.path.lexists(path)


def restore(s, unit_path, resolver_path, old_unit, new_unit, old_rec, new_rec):
    # Never overwrite third-party modifications, even during rollback.
    current_unit=read_owned(unit_path,0o644)
    current_rec=read_owned(apply.REC,0o600)
    prep.need(current_unit in (old_unit,new_unit) and current_rec in (old_rec,new_rec),'DNS_ROLLBACK_UNKNOWN_DRIFT')
    prep.need(absent(resolver_path) or read_owned(resolver_path,0o644)==RESOLVER,'DNS_ROLLBACK_UNKNOWN_RESOLVER')
    apply.sysctl('stop',apply.UNIT)
    prep.need(apply.listen_free(s) and apply.sysctl('show','-p','MainPID','--value',apply.UNIT)=='0','DNS_ROLLBACK_STOP_UNCERTAIN')
    if current_unit!=old_unit:replace_owned(unit_path,current_unit,old_unit,0o644)
    if current_rec!=old_rec:replace_owned(apply.REC,current_rec,old_rec,0o600)
    if not absent(resolver_path):
        prep.need(read_owned(resolver_path,0o644)==RESOLVER,'DNS_ROLLBACK_UNKNOWN_RESOLVER')
        resolver_path.unlink();sync_dir(resolver_path.parent)
    apply.sysctl('daemon-reload');apply.sysctl('start',apply.UNIT)
    prep.need(apply.wait_runtime(s)==s,'DNS_ROLLBACK_RUNTIME_UNVERIFIED')


def upgrade(s, status, envelope):
    prep.need(s.role=='EGRESS' and status.get('status')==recovery.ACCEPTED,'DNS_UPGRADE_ACCEPTED_EGRESS_REQUIRED')
    prep.need(recovery.inspect(allow_legacy=True)==(s,status,envelope),'DNS_UPGRADE_STATE_CHANGED')
    stage=prep.verify_stage(prep.STAGE)
    rec=read_json(apply.REC)
    prep.need(rec['artifacts']==recovery.installed_pins(s,stage,private_dns=False),'DNS_UPGRADE_LEGACY_PINS_REQUIRED')
    unit_path=apply.SYS/apply.UNIT;resolver_path=apply.ROOT/NAME
    prep.need(absent(resolver_path) and absent(marker()),'DNS_UPGRADE_EXISTING_FILE_REVIEW')
    old_unit=read_owned(unit_path,0o644);old_rec=read_owned(apply.REC,0o600)
    new_unit=apply.unit(s)
    new_rec=prep.canonical_json(dict(rec,artifacts=recovery.installed_pins(s,stage)))
    prep.need(old_unit==apply.unit(s,private_dns=False) and json.loads(old_rec)==rec,'DNS_UPGRADE_INPUT_DRIFT')
    # Validate unit syntax before interrupting Xray. Actual private mount and DNS
    # reachability are checked after start; inability to prove them rolls back.
    for cmd in ('/usr/bin/nsenter','/usr/bin/getent','/usr/sbin/runuser','/usr/bin/systemd-analyze'):
        prep.need(os.access(cmd,os.X_OK),'DNS_UPGRADE_TOOL_MISSING')
    prep.need(Path('/etc/resolv.conf').is_file(),'DNS_UPGRADE_HOST_RESOLVER_MISSING')
    backup=Path(tempfile.mkdtemp(prefix='dns-upgrade-backup-',dir=apply.STATE))
    prep.write_new(backup/'old.service',old_unit)
    prep.write_new(backup/'runtime.json',old_rec)
    prep.write_new(backup/'new.service',new_unit)
    prep.write_new(backup/'new-runtime.json',new_rec)
    prep.write_new(backup/'resolv.conf',RESOLVER)
    sync_dir(apply.STATE)
    # systemd-analyze verify may report missing source path before installation;
    # the directive itself is parsed against the actual installed unit graph.
    with tempfile.TemporaryDirectory(prefix='.unit-check-',dir=backup) as tmp:
        candidate=Path(tmp)/apply.UNIT;prep.write_new(candidate,new_unit,0o644)
        prep.run(['/usr/bin/systemd-analyze','verify',str(candidate)],timeout=60)
    prep.need(recovery.inspect(allow_legacy=True)==(s,status,envelope),'DNS_UPGRADE_STATE_CHANGED')
    intent={'schema':1,'status':'APPLY_IN_PROGRESS','backup':str(backup),'old_unit_sha256':prep.sha(old_unit),'old_record_sha256':prep.sha(old_rec),'new_unit_sha256':prep.sha(new_unit),'new_record_sha256':prep.sha(new_rec)}
    prep.write_new(marker(),prep.canonical_json(intent))
    print('DNS_UPGRADE_BACKUP_READY:',str(backup),flush=True)
    try:
        apply.sysctl('stop',apply.UNIT)
        prep.need(apply.listen_free(s) and apply.sysctl('show','-p','MainPID','--value',apply.UNIT)=='0','DNS_UPGRADE_STOP_UNCERTAIN')
        prep.write_new(resolver_path,RESOLVER,0o644)
        replace_owned(unit_path,old_unit,new_unit,0o644)
        replace_owned(apply.REC,old_rec,new_rec,0o600)
        apply.sysctl('daemon-reload');apply.sysctl('start',apply.UNIT)
        prep.need(apply.wait_runtime(s)==s,'DNS_UPGRADE_RUNTIME_UNVERIFIED')
        acceptance.egress()
        prep.need(recovery.inspect(upgrade_in_progress=True)==(s,status,envelope),'DNS_UPGRADE_POSTCHECK_DRIFT')
    except BaseException as e:
        reason=str(e) if isinstance(e,prep.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('DNS_UPGRADE_DETAIL:',reason,flush=True)
        try:
            restore(s,unit_path,resolver_path,old_unit,new_unit,old_rec,new_rec)
            prep.need(recovery.inspect(allow_legacy=True,upgrade_in_progress=True)==(s,status,envelope),'DNS_ROLLBACK_STATE_UNVERIFIED')
            atomic_json(marker(),dict(intent,status='ROLLED_BACK_REVIEW'))
        except BaseException:
            raise prep.Stop('DNS_UPGRADE_ROLLBACK_UNCERTAIN_REVIEW') from None
        print('DNS_UPGRADE_ROLLBACK: OLD_SERVICE_VERIFIED',flush=True)
        raise prep.Stop('DNS_UPGRADE_FAILED_ROLLED_BACK_REVIEW') from None
    # Record outcome before removing the intent. If receipt write or removal
    # is interrupted, the operator can still inspect the durable backup.
    atomic_json(backup/'result.json',dict(intent,status='COMMITTED'))
    marker().unlink();sync_dir(apply.STATE)
    print('RESULT: EGRESS_DNS_UPGRADE_PASS; AUTHENTICATED_PEER_NOT_TESTED',flush=True)
