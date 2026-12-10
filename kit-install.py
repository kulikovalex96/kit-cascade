#!/usr/bin/python3 -I
"""Private 07F development entry point. Verify release bytes before execution."""
import os, stat, sys
from pathlib import Path

def main():
    if len(sys.argv)<2 or sys.argv[1] not in ('request','preflight','prepare','witness-listen','witness-connect','apply','verify','deps-build','deps-apply','deps-online','accept-edge','accept-egress','check-host','guided','check-firewall','check-guided','port-listen-egress','port-listen-edge','port-connect-egress','existing','check-stale-peer'):
        print('Usage: kit-install.py {request,preflight,prepare,witness-listen,witness-connect,apply,verify,deps-build,deps-apply,deps-online,accept-edge,accept-egress,check-host,guided,check-firewall,check-guided,port-listen-egress,port-listen-edge,port-connect-egress} ...')
        return 2
    root=Path(__file__).absolute().parent
    source=root/'src'
    try:
        if os.geteuid()!=0 or root.resolve()!=root:raise ValueError()
        for p in (root,source):
            s=p.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:raise ValueError()
        for p in source.glob('*.py'):
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:raise ValueError()
    except (OSError,ValueError):
        print('STOP: UNTRUSTED_SOURCE_OR_NOT_ROOT',file=sys.stderr);return 1
    sys.dont_write_bytecode=True;sys.path.insert(0,str(source))
    if sys.argv[1]=='check-stale-peer':
        from installer_recovery import check_stale_peer as action
    elif sys.argv[1]=='existing':
        from installer_recovery import main as action
    elif sys.argv[1] in ('port-listen-egress','port-listen-edge','port-connect-egress'):
        from port_probe import main as action
    elif sys.argv[1] in ('check-host','guided','check-firewall','check-guided'):
        from installer_guided import main as action
    elif sys.argv[1]=='request':
        from installer_request import main as action
    elif sys.argv[1] in ('preflight','prepare'):
        from installer_prepare import main as action
    elif sys.argv[1].startswith('deps-'):
        from installer_dependencies import main as action
    elif sys.argv[1].startswith('accept-'):
        from installer_acceptance import main as action
    else:
        from installer_apply import main as action
    return action()
if __name__=='__main__':raise SystemExit(main())
