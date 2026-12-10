"""RC6 EGRESS-only resolver view. No host DNS or firewall writes.
The existing Xray binary uses Go; force the pure Go resolver so it reads the
service's resolv.conf rather than using host NSS/IPC. External DNS is IPv4.
"""
import ipaddress
from pathlib import Path
import installer_prepare as prep

NAME = 'resolv.conf'
RESOLVER = b'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions timeout:2 attempts:2\n'
ENV_SETTING = 'GODEBUG=netdns=go'


def directives(root):
    return f'Environment={ENV_SETTING}\nBindReadOnlyPaths={root / NAME}:/etc/resolv.conf\n'


def namespace(pid):
    prep.need(type(pid) is int and pid > 0, 'DNS_XRAY_PID')
    return ['/usr/bin/nsenter', '--target', str(pid), '--mount', '--root', '--wdns=/', '--']


def parse_addresses(raw):
    try:
        ips = {ipaddress.IPv4Address(line.split()[0]) for line in raw.splitlines() if line.strip()}
    except (ValueError, IndexError):
        raise prep.Stop('EGRESS_PRIVATE_DNS_RESPONSE_INVALID') from None
    prep.need(bool(ips) and all(ip.is_global and not ip.is_multicast for ip in ips), 'EGRESS_PRIVATE_DNS_ADDRESS_SCOPE')
    return str(sorted(ips)[0])


def probe(pid, host):
    # Use the running service's mount namespace and its existing UID. getent
    # explicitly uses the DNS NSS backend, not systemd-resolved's NSS IPC.
    # This proves actual resolver file visibility + DNS lookup, not Xray
    # application-level DNS; authenticated peer HTTPS is a separate gate.
    env = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    prep.need(ENV_SETTING.encode() in env, 'EGRESS_DNS_GO_RESOLVER_NOT_ACTIVE')
    prefix = namespace(pid)
    prep.need(prep.run(prefix + ['/usr/bin/cat', '/etc/resolv.conf'], timeout=5) == RESOLVER,
              'EGRESS_DNS_NAMESPACE_MISMATCH')
    try:
        raw = prep.text(prefix + ['/usr/sbin/runuser', '-u', 'kit-xray', '--',
                                 '/usr/bin/getent', '-s', 'dns', 'ahostsv4', host], timeout=20)
    except prep.Stop:
        raise prep.Stop('EGRESS_PRIVATE_DNS_LOOKUP_FAILED') from None
    return parse_addresses(raw)
