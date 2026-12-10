"""07D local request helper. No external address inference or network writes."""
import argparse, dataclasses, json, os, re, sys
from pathlib import Path
import installer_prepare as p
from deployment import address,iface,choose_port


def route_device(raw):
    routes=json.loads(raw)
    p.need(isinstance(routes,list) and len(routes)==1 and routes[0].get('type','unicast')=='unicast','PEER_ROUTE_AMBIGUOUS')
    return iface(routes[0].get('dev'))


def default_device(raw):
    routes=json.loads(raw)
    p.need(isinstance(routes,list) and bool(routes) and all(isinstance(r,dict) and r.get('type','unicast')=='unicast' and not r.get('multipath') and r.get('dev') for r in routes),'TRAFFIC_INTERFACE_REVIEW')
    devs={iface(r['dev']) for r in routes}
    p.need(len(devs)==1,'TRAFFIC_INTERFACE_REVIEW')
    return next(iter(devs))


def make_request(role,local,peer,peer_port,listen,target,traffic=None):
    address(local);address(peer)
    p.need(local!=peer,'DISTINCT_NODES')
    dev=route_device(p.text(['/usr/sbin/ip','-j','-4','route','get',peer]))
    if traffic is None:traffic=default_device(p.text(['/usr/sbin/ip','-j','-4','route','show','default']))
    traffic=iface(traffic)
    req=p.Request(role,local,listen,peer,peer_port,dev,traffic,target)
    # Free locally is NOT externally reachable. Never silently select a new port.
    busy=p.ports(p.text(['/usr/bin/ss','-H','-tan']));decision=choose_port(listen,busy)
    return req,decision


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('mode',choices=('request',));parser.add_argument('--role',required=True,choices=('EDGE','EGRESS'));parser.add_argument('--address',required=True);parser.add_argument('--peer-address',required=True);parser.add_argument('--peer-port',required=True,type=int);parser.add_argument('--listen-port',type=int,default=443);parser.add_argument('--target',default='deb.debian.org');parser.add_argument('--traffic-interface');parser.add_argument('--output',required=True,type=Path);v=parser.parse_args()
    try:
        p.need(os.geteuid()==0,'ROOT_REQUIRED')
        p.host_platform()
        p.need(p.text(['/usr/bin/dpkg','--print-architecture'])=='amd64' and not p.text(['/usr/bin/dpkg','--print-foreign-architectures']),'UNSUPPORTED_ARCH')
        req,decision=make_request(v.role,v.address,v.peer_address,v.peer_port,v.listen_port,v.target,v.traffic_interface)
        if decision['decision']!='LOCAL_CANDIDATE':
            print('PORT_REVIEW_REQUIRED:',decision['port']);return 2
        dest=v.output.absolute();p.trusted_dir(dest.parent);p.write_new(dest,p.canonical_json(dataclasses.asdict(req)))
        print('REQUEST_CREATED; PORT_LOCAL_CANDIDATE; EXTERNAL_REACHABILITY_NOT_TESTED');return 0
    except BaseException as e:
        code=str(e) if isinstance(e,p.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+code,file=sys.stderr);return 1
