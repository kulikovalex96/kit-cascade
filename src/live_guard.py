"""08B own-table guard. No flush, no foreign writes. Boot gate, not a monitor."""
import os,pwd,grp,sys
from pathlib import Path
from deployment import NodeSpec
from installer_prepare import need,text,run,sha
from local_state import read_json,atomic_json,sync_dir
import firewall_coexist as fw

STATE=Path('/var/lib/our-cascade-kit')

def spec():
    s=NodeSpec(**read_json(STATE/'node.json'))
    p=pwd.getpwnam('kit-xray');g=grp.getgrnam('kit-xray')
    need(p.pw_uid==s.service_uid and p.pw_gid==g.gr_gid and p.pw_shell=='/usr/sbin/nologin','ACCOUNT_DRIFT')
    return s

def environment(s):
    mode,foreign,own=fw.observe(allow_owned=True)
    fw.check_route(s)
    if s.bind_ipv4:
        from extra_ipv4 import source_routes
        source_routes(s)
    return mode,foreign,own

def apply_or_verify(s,apply=False):
    marker=STATE/'peer-change.json'
    if os.path.lexists(marker):need(read_json(marker).get('phase')=='VERIFY','PEER_CHANGE_INCOMPLETE')
    receipt=STATE/'firewall-observed.json';intent=STATE/'firewall-intent.json'
    expected={'schema':2,'batch_sha256':sha(fw.batch(s)),'policy':fw.own_canonical(fw.model(s))}
    need(not os.path.lexists(intent),'FIREWALL_INTENT_REVIEW')
    if os.path.lexists(receipt):need(read_json(receipt)==expected,'FIREWALL_RECEIPT_DRIFT')
    if s.bind_ipv4 and apply:
        from extra_ipv4 import location,ensure
        if location(s) is None:
            # Restore only a previously committed provider-routed extra address.
            need(os.path.lexists(receipt) and read_json(receipt)==expected,'EXTRA_IPV4_RECEIPT_REQUIRED')
            _,_,present=fw.observe(allow_owned=True)
            if present:fw.verify_owned(s,present)
            fw.check_route(s)
            need(text(['/usr/bin/systemctl','show','our-cascade-kit-xray.service','-p','MainPID','--value'])=='0','XRAY_MUST_NOT_BE_RUNNING')
            ensure(s,allow_add=True)
    mode,foreign,own=environment(s)
    if own:
        need(os.path.lexists(receipt),'UNOWNED_OR_PARTIAL_FIREWALL')
        fw.verify_owned(s,own)
        return
    need(apply,'GUARD_NOT_READY')
    # Only add a missing own table with Xray stopped. No merge or delete.
    need(text(['/usr/bin/systemctl','show','our-cascade-kit-xray.service','-p','ActiveState','--value']) in ('inactive','failed','activating'),'XRAY_MUST_NOT_BE_RUNNING')
    # During dependency-driven boot Xray can be activating but must have no PID.
    need(text(['/usr/bin/systemctl','show','our-cascade-kit-xray.service','-p','MainPID','--value'])=='0','XRAY_MUST_NOT_BE_RUNNING')
    fw.syntax_check(s)
    mode2,foreign2,own2=environment(s)
    need((mode2,foreign2,own2)==(mode,foreign,[]),'FIREWALL_BASELINE_DRIFT')
    atomic_json(intent,{'schema':1,'batch_sha256':expected['batch_sha256'],'status':'APPLY_IN_PROGRESS'})
    run([fw.NFT,'-j','-f','-'],input=fw.batch(s))
    mode2,foreign2,own2=environment(s)
    need((mode2,foreign2)==(mode,foreign),'FOREIGN_FIREWALL_DRIFT_AFTER_APPLY')
    fw.verify_owned(s,own2)
    atomic_json(receipt,expected)
    intent.unlink();sync_dir(STATE)

def main():
    try:
        need(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1] in ('apply','verify'),'GUARD_ARGUMENTS')
        apply_or_verify(spec(),sys.argv[1]=='apply');return 0
    except Exception as e:
        from installer_prepare import Stop
        print('STOP: GUARD_NOT_VERIFIED:'+str(e) if isinstance(e,Stop) else 'STOP: GUARD_NOT_VERIFIED',file=sys.stderr);return 1
