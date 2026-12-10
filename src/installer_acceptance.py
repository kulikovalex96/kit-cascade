"""07D explicit installer-only local acceptance. Not a network monitor.
On an empty, exclusively administered installed EDGE creates/revokes one
throwaway profile; proves authenticated HTTPS through a loopback client and
proves a root-controlled direct UID denial. EGRESS checks restricted ingress.
External client and two-node outage remain separate independent VPS gates.
"""
import argparse, contextlib, ipaddress, json, os, re, secrets, socket, subprocess, sys, tempfile, time
from pathlib import Path
from installer_prepare import Stop, need, run, text, ENV, canonical_json, write_new
import live_runtime as live
from cascade_model import FLOW
from runtime_b import BootSafeController

HOST='deb.debian.org'
URL='https://deb.debian.org/debian/dists/bookworm/InRelease'


def client_config(socks,model,profile):
    l=model.local
    return {'log':{'loglevel':'warning','access':'none'},
        'inbounds':[{'listen':'127.0.0.1','port':socks,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],
        'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':l.port,'users':[{'id':profile.credential,'flow':FLOW,'encryption':'none'}]}]},'streamSettings':{'network':'raw','security':'reality','realitySettings':{'serverName':l.server_name,'fingerprint':'chrome','password':l.password,'shortId':l.short_id}}}]}


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]


def curl_sample(*,socks=None,address=None,uid=False,source=None):
    need((socks is None)!=(address is None),'PROBE_MODE')
    args=['/usr/sbin/runuser','-u','kit-xray','--'] if uid else []
    args+=['/usr/bin/curl','--disable','-4','--fail','--silent','--show-error','--connect-timeout','25','--max-time','32','--output','/dev/null','--write-out','%{http_code} %{time_connect} %{time_appconnect} %{time_total}']
    if socks is not None:args+=['--noproxy','','--proxy','socks5h://127.0.0.1:'+str(socks)]
    else:args+=['--noproxy','*','--resolve',HOST+':443:'+address]
    if source is not None:args+=['--interface',source]
    q=subprocess.run(args+[URL],capture_output=True,env=ENV,timeout=38)
    a=q.stdout.decode('ascii','strict').split();need(len(a)==4 and re.fullmatch(r'\d{3}',a[0]) and all(re.fullmatch(r'\d+\.\d+',v) for v in a[1:]),'CURL_OUTPUT')
    return {'rc':q.returncode,'http':a[0],'tcp':a[1],'tls':a[2],'total':a[3]}


def positive(v):return v['rc']==0 and v['http']=='200'
def negative(v):return v['rc'] in (7,28,35,52,55,56,97) and v['http']=='000'


def public_ip():
    ips={a[4][0] for a in socket.getaddrinfo(HOST,443,socket.AF_INET,socket.SOCK_STREAM)}
    need(bool(ips) and all(ipaddress.IPv4Address(x).is_global and not ipaddress.IPv4Address(x).is_multicast for x in ips),'PROBE_ADDRESS_SCOPE')
    return sorted(ips)[0]


def drop_count(chain):
    from firewall_coexist import count
    need(chain in ('KIT_XRAY_OUT','KIT_XRAY_IN'),'CHAIN')
    return count('output_denied' if chain=='KIT_XRAY_OUT' else 'ingress_denied')


def direct_edge():
    address=public_ip();a=curl_sample(address=address);need(positive(a),'ROOT_DIRECT_CONTROL_FAILED')
    before=drop_count('KIT_XRAY_OUT');b=curl_sample(address=address,uid=True)
    need(negative(b) and drop_count('KIT_XRAY_OUT')>before,'EDGE_DIRECT_DENIAL_NOT_PROVEN')
    print('EDGE_UID_DIRECT_DENIAL_PROVEN',flush=True)


@contextlib.contextmanager
def temporary_config_client(factory, binary, parent):
    with tempfile.TemporaryDirectory(prefix='.accept-',dir=parent) as tmp:
        p=Path(tmp)/'client.json';port=free_port();write_new(p,canonical_json(factory(port)))
        run([str(binary),'run','-test','-config',str(p)],timeout=25)
        q=subprocess.Popen([str(binary),'run','-config',str(p)],cwd=binary.parent,env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            end=time.monotonic()+8
            while time.monotonic()<end:
                need(q.poll() is None,'CLIENT_EXIT')
                raw=text(['/usr/bin/ss','-H','-ltnp','sport','=',':'+str(port)])
                if raw:
                    need(all('127.0.0.1:'+str(port) in row and 'pid='+str(q.pid)+',' in row for row in raw.splitlines()),'CLIENT_LISTENER_OWNER')
                    break
                time.sleep(.15)
            else:raise Stop('CLIENT_LISTENER_TIMEOUT')
            yield port
            need(q.poll() is None,'CLIENT_EXIT_DURING_PROBE')
            raw=text(['/usr/bin/ss','-H','-ltnp','sport','=',':'+str(port)])
            need(bool(raw) and all('127.0.0.1:'+str(port) in row and 'pid='+str(q.pid)+',' in row for row in raw.splitlines()),'CLIENT_LISTENER_LOST')
        finally:
            if q.poll() is None:
                q.terminate()
                try:q.wait(timeout=5)
                except subprocess.TimeoutExpired:q.kill();q.wait(timeout=5)



def temporary_client(model,profile):
    return temporary_config_client(lambda port:client_config(port,model,profile),live.ROOT/'xray',live.CONF)


def peer_client_config(port, model):
    # The same VLESS outbound used by EDGE, with no direct/freedom fallback.
    from cascade_model import edge_config
    out=edge_config(model)['outbounds']
    return {'log':{'loglevel':'warning','access':'none'},
        'inbounds':[{'tag':'probe-in','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],
        'outbounds':out,'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','inboundTag':['probe-in'],'outboundTag':'egress'}]}}


def peer_before_apply(stage):
    from profile_journal import Journal,decode
    d=Journal(stage/'private').load();need(d['pending'] is None,'STAGE_PROFILE_PENDING')
    model=decode(d['current']);need(not model.profiles,'STAGE_PROFILE_COUNT')
    # Outside the pinned stage; no stage manifest drift, no new network listener on public interfaces.
    with temporary_config_client(lambda port:peer_client_config(port,model),stage/'components/xray',Path('/root')) as port:
        v=curl_sample(socks=port)
        print('PRE_APPLY_AUTHENTICATED_PEER_HTTPS',json.dumps(v),flush=True)
        need(positive(v),'AUTHENTICATED_PEER_HTTPS_FAILED')

def edge():
    s=live.verify();need(s.role=='EDGE','EDGE_ONLY')
    direct_edge()
    controller=BootSafeController(live.Backend());original=controller.snapshot();need(not original.profiles,'ACCEPTANCE_REQUIRES_EMPTY_PROFILES')
    name='kit-accept-'+secrets.token_hex(8)
    # No link/credential is printed. If create is uncertain the controller's
    # durable state is retained; no blind retry or cleanup of another profile.
    controller.change('create',name)
    current=controller.snapshot();need(len(current.profiles)==1 and current.profiles[0].name==name,'ACCEPTANCE_PROFILE_DRIFT');profile=current.profiles[0]
    try:
        with temporary_client(current,profile) as port:
            v=curl_sample(socks=port);print('LOCAL_AUTHENTICATED_HTTPS',json.dumps(v),flush=True);need(positive(v),'AUTHENTICATED_HTTPS_FAILED')
    finally:
        current2=controller.snapshot();need(current2==current,'ACCEPTANCE_CONCURRENT_CHANGE')
        controller.change('revoke',profile)
        need(controller.snapshot()==original,'ACCEPTANCE_PROFILE_NOT_REMOVED')
    # Positive proof was obtained before revoke. Fresh client must not succeed.
    with temporary_client(current,profile) as port:
        v=curl_sample(socks=port);print('LOCAL_REVOKED_HTTPS',json.dumps(v),flush=True);need(negative(v),'REVOKE_DENIAL_NOT_PROVEN')
    live.verify();print('LOCAL_EDGE_DATA_PLANE_AND_REVOKE_PASS_EXTERNAL_OUTAGE_UNTESTED')


def egress():
    s=live.verify();need(s.role=='EGRESS','EGRESS_ONLY')
    from service_dns import probe
    pid=int(live.sysctl('show','-p','MainPID','--value',live.UNIT))
    address=probe(pid,HOST)
    need(int(live.sysctl('show','-p','MainPID','--value',live.UNIT))==pid,'PID_CHANGED_DURING_DNS_PROBE')
    print('EGRESS_PRIVATE_DNS_LOOKUP_PASS',flush=True)
    need(positive(curl_sample(address=address)),'ROOT_DIRECT_CONTROL_FAILED');need(positive(curl_sample(address=address,uid=True,**({'source':s.address} if s.bind_ipv4 else {}))),'EGRESS_UID_HTTPS_FAILED')
    before=drop_count('KIT_XRAY_IN')
    try:
        with socket.create_connection(('127.0.0.1',s.listen_port),timeout=4):connected=True
    except OSError:connected=False
    need(not connected and drop_count('KIT_XRAY_IN')>before,'EGRESS_INGRESS_DENIAL_NOT_PROVEN')
    live.verify();print('LOCAL_EGRESS_UID_HTTPS_AND_LOOPBACK_INGRESS_DENIAL_PASS')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('accept-edge','accept-egress'));a=p.parse_args()
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        (edge if a.mode=='accept-edge' else egress)();return 0
    except BaseException as e:
        msg=str(e) if isinstance(e,Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+msg+'; RETAIN_ACTUAL_STATE; DO_NOT_REPLAY',file=sys.stderr);return 1
