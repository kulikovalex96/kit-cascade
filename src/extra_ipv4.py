"""Explicit, provider-routed additional IPv4 support. No netplan, DHCP, gateway,
SSH, host DNS or foreign rule changes. Only KIT's own guard may re-add /32.
An address must already be allocated/routed by the provider; never guess one.
"""
import ipaddress
import json
import installer_prepare as prep

IP='/usr/sbin/ip'


def location(s):
    """Return prefix of the advertised IPv4 on the expected interface, or None.
    Any duplicate or assignment to another interface is ambiguous and stops.
    """
    prep.need(s.bind_ipv4 and s.role=='EGRESS','EGRESS_BIND_REQUIRED')
    addr=ipaddress.IPv4Address(s.address)
    prep.need(addr.is_global and not addr.is_multicast,'PUBLIC_IPV4_REQUIRED')
    prep.need(s.peer_iface==s.traffic_iface and s.peer_iface not in ('lo','tailscale0'),'EXTRA_IPV4_INTERFACE_REVIEW')
    rows=json.loads(prep.text([IP,'-j','-4','address','show']))
    prep.need(isinstance(rows,list) and any(x.get('ifname')==s.peer_iface for x in rows),'EXTRA_IPV4_INTERFACE_MISSING')
    matches=[(r.get('ifname'),a.get('prefixlen'),a.get('scope'))
             for r in rows for a in r.get('addr_info',[]) if a.get('family')=='inet' and a.get('local')==s.address]
    if not matches:return None
    prep.need(len(matches)==1 and matches[0][0]==s.peer_iface and matches[0][2]=='global'
              and type(matches[0][1]) is int and 0<=matches[0][1]<=32,'EXTRA_IPV4_ASSIGNMENT_CONFLICT')
    return matches[0][1]


def ensure(s, *, allow_add=False):
    if not s.bind_ipv4:return False
    existing=location(s)
    if existing is not None:return False
    prep.need(allow_add and s.managed_ipv4,'EXTRA_IPV4_NOT_CONFIGURED')
    # No replacement, no flush, no default route; /32 only, existing iface.
    prep.run([IP,'-4','address','add',s.address+'/32','dev',s.peer_iface,'noprefixroute'])
    prep.need(location(s)==32,'EXTRA_IPV4_ADD_NOT_CONFIRMED')
    return True


def source_routes(s):
    if not s.bind_ipv4:return
    ensure(s)
    for dest in (s.peer_address,'1.1.1.1'):
        rows=json.loads(prep.text([IP,'-j','-4','route','get',dest,'from',s.address,'uid',str(s.service_uid)]))
        prep.need(len(rows)==1 and rows[0].get('dev')==s.traffic_iface and rows[0].get('type','unicast')=='unicast','EXTRA_IPV4_SOURCE_ROUTE_REVIEW')


def remove_added(s):
    """Only called by rollback for a recorded, originally absent KIT /32."""
    prep.need(s.managed_ipv4 and s.bind_ipv4,'EXTRA_IPV4_OWNERSHIP_REQUIRED')
    prefix=location(s)
    if prefix is None:return
    prep.need(prefix==32,'EXTRA_IPV4_ROLLBACK_CONFLICT')
    prep.run([IP,'-4','address','del',s.address+'/32','dev',s.peer_iface])
    prep.need(location(s) is None,'EXTRA_IPV4_ROLLBACK_NOT_CONFIRMED')
