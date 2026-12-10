"""Bounded, opt-in pre-install TCP probe. No packages, firewall or service writes.
Only public IPv4, TCP 443, one specified endpoint. Not a proxy or Xray test.
"""
import argparse
import ipaddress
import os
import re
import socket
import sys
import time
import installer_prepare as prep

PORT=443
DURATION=120
MAGIC=b'OUR-CASCADE-KIT-TCP-PROBE-V1\n'


def public(value):
    try:
        a=ipaddress.IPv4Address(value)
        prep.need(a.is_global and not a.is_multicast and str(a)==value,'PUBLIC_IPV4_REQUIRED')
    except (ValueError,TypeError):raise prep.Stop('PUBLIC_IPV4_REQUIRED') from None
    return value


def listener(address, expected, *, port=PORT, duration=DURATION):
    """EGRESS: verify source and identify the probe to EDGE; EDGE: observe TCP only.
    Caller validates host and IP. Parameters allow isolated loopback unit tests.
    """
    hits=0; deadline=time.monotonic()+duration
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as server:
        try:server.bind((address,port));server.listen(8)
        except OSError:raise prep.Stop('PORT_BIND_FAILED_OR_ADDRESS_NOT_LOCAL') from None
        print(f'PORT_LISTENER_READY: TCP {port}; MAX_SECONDS: {duration}',flush=True)
        while time.monotonic()<deadline:
            server.settimeout(max(0.001,deadline-time.monotonic()))
            try:conn,peer=server.accept()
            except socket.timeout:break
            with conn:
                if expected is not None and peer[0]!=expected:continue
                conn.settimeout(max(0.001,min(2,deadline-time.monotonic())))
                try:
                    if expected is not None:conn.sendall(MAGIC)
                    # Wait briefly for client to close first. No command/data processing.
                    conn.recv(1)
                except OSError:
                    if expected is not None:continue
                hits+=1
                if expected is not None:
                    print('TCP_PROBE: EXPECTED_EDGE_SOURCE_OBSERVED',flush=True)
                    break
                # EDGE stays up for the full window: background scans cannot end it early.
                print('TCP_PROBE: INBOUND_CONNECTION_OBSERVED; CHECK_CLIENT_RESULT',flush=True)
    prep.need(hits>0,'PORT_PROBE_NO_EXPECTED_CONNECTION')
    print('RESULT: PORT_LISTENER_CLOSED; NO_INSTALLATION',flush=True)


def connect(source,target,*,port=PORT):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        try:sock.bind((source,0))
        except OSError:raise prep.Stop('PORT_PROBE_SOURCE_NOT_LOCAL') from None
        try:sock.connect((target,port))
        except socket.timeout:raise prep.Stop('PORT_PROBE_TCP_TIMEOUT') from None
        except ConnectionRefusedError:raise prep.Stop('PORT_PROBE_TCP_REFUSED') from None
        except OSError:raise prep.Stop('PORT_PROBE_TCP_CONNECT_FAILED') from None
        data=b'';deadline=time.monotonic()+5
        try:
            while len(data)<len(MAGIC):
                sock.settimeout(max(0.001,deadline-time.monotonic()))
                part=sock.recv(len(MAGIC)-len(data))
                if not part:break
                data+=part
                if time.monotonic()>=deadline:break
        except OSError:raise prep.Stop('PORT_PROBE_REPLY_MISSING') from None
        prep.need(data==MAGIC,'PORT_PROBE_UNEXPECTED_REPLY')
    print('RESULT: EDGE_TO_EGRESS_TCP_PROBE_PASS; NO_INSTALLATION',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('port-listen-egress','port-listen-edge','port-connect-egress'))
    parser.add_argument('addresses',nargs='+')
    args=parser.parse_args()
    try:
        prep.need(os.geteuid()==0,'ROOT_REQUIRED');prep.host_platform()
        values=[public(v) for v in args.addresses]
        prep.need(len(values)==(1 if args.action=='port-listen-edge' else 2) and len(set(values))==len(values),'PORT_PROBE_ARGUMENTS')
        if args.action=='port-connect-egress':connect(values[1],values[0])
        else:
            # Check all listening sockets, not only the requested public address.
            prep.need(PORT not in prep.ports(prep.text(['/usr/bin/ss','-H','-ltn'])),'PORT_ALREADY_LISTENING')
            listener(values[0],values[1] if args.action=='port-listen-egress' else None)
        return 0
    except KeyboardInterrupt:
        print('PORT_PROBE_CANCELLED; LISTENER_CLOSED; NO_INSTALLATION',file=sys.stderr,flush=True);return 130
    except (prep.Stop,OSError,ValueError) as e:
        code=str(e) if isinstance(e,prep.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+code+'; NO_INSTALLATION',file=sys.stderr,flush=True);return 1
