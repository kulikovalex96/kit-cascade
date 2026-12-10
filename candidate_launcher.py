"""Private KIT candidate launcher. Verify outer SHA256 independently BEFORE executing."""
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

FILES = frozenset({
    '__main__.py', 'kit-install.py', 'INSTALL.md', 'NOTICE.md',
    'payload/Xray-linux-64.zip',
    'src/cascade_model.py', 'src/cli_candidate.py', 'src/deployment.py',
    'src/installer_acceptance.py', 'src/installer_apply.py',
    'src/installer_dependencies.py', 'src/installer_guided.py', 'src/installer_recovery.py',
    'src/version_upgrade.py', 'src/portable_backup.py', 'src/conflict_recovery.py', 'src/service_dns.py', 'src/dns_upgrade.py', 'src/installer_prepare.py', 'src/installer_request.py', 'src/live_guard.py',
    'src/live_runtime.py', 'src/local_state.py', 'src/local_tools.py',
    'src/package_inventory.py', 'src/profile_journal.py', 'src/profile_runtime.py',
    'src/runtime_b.py', 'src/security_model.py', 'src/traffic_entry.py',
    'src/extra_ipv4.py', 'src/peer_change.py', 'src/traffic_linux.py', 'src/traffic_state.py', 'src/firewall_coexist.py', 'src/port_probe.py',
})


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def checked(z):
    names = z.namelist()
    need(len(names) == len(set(names)) and set(names) == FILES | {'SHA256SUMS'}, 'PACKAGE_FILE_SET')
    need(all(not i.is_dir() and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG) and i.file_size <= 100*1024*1024 for i in z.infolist()), 'PACKAGE_MEMBER_TYPE_OR_SIZE')
    need(sum(i.file_size for i in z.infolist()) <= 110*1024*1024 and z.getinfo('SHA256SUMS').file_size < 16384, 'PACKAGE_SIZE')
    pins = {}
    for line in z.read('SHA256SUMS').decode('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  (\S+)', line)
        need(match is not None, 'PACKAGE_MANIFEST_FORMAT')
        pin, name = match.groups()
        need(name in FILES and name not in pins, 'PACKAGE_MANIFEST_MEMBER')
        pins[name] = pin
    need(set(pins) == FILES, 'PACKAGE_MANIFEST_SET')
    need(z.testzip() is None, 'PACKAGE_CRC')
    data = {n: z.read(n) for n in FILES}
    need(all(hashlib.sha256(raw).hexdigest() == pins[n] for n, raw in data.items()), 'PACKAGE_MEMBER_PIN')
    return data


def main():
    try:
        need(os.geteuid() == 0, 'ROOT_REQUIRED')
        need(sys.flags.isolated and sys.flags.dont_write_bytecode, 'USE_PYTHON3_I_B')
        path = Path(sys.argv[0]).absolute()
        need(path.is_file() and not path.is_symlink(), 'REGULAR_RELEASE_FILE_REQUIRED')
        with zipfile.ZipFile(path) as z:
            data = checked(z)
        home = Path('/root'); s = home.lstat()
        need(home.resolve() == home and stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o077, 'UNTRUSTED_ROOT_HOME')
        print('RELEASE_INTERNAL_PINS: MATCH; VERIFY_OUTER_SHA256_SEPARATELY', flush=True)
        if sys.argv[1:] == ['package-check']:
            print('RESULT: PACKAGE_CHECK_COMPLETE; NO_INSTALLATION', flush=True)
            return 0
        with tempfile.TemporaryDirectory(prefix='kit09-release-', dir=home) as tmp:
            root = Path(tmp)
            for name, raw in sorted(data.items()):
                if name == '__main__.py':
                    continue
                dest = root / name
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with dest.open('xb') as f:
                    f.write(raw)
                    os.fchmod(f.fileno(), 0o600)
            return subprocess.call([sys.executable, '-I', '-B', str(root/'kit-install.py'), *sys.argv[1:]], cwd=home, env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C.UTF-8','HOME':'/root'})
    except BaseException as e:
        code = str(e) if isinstance(e, RuntimeError) and re.fullmatch(r'[A-Z0-9_]{1,100}', str(e)) else type(e).__name__
        print('STOP: ' + code + '; NO_AUTOMATIC_REPLAY', file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
