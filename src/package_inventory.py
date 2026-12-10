#!/usr/bin/env python3
"""KIT-02: check local archive against a reviewed upstream digest; no extraction/run."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

XRAY_VERSION = 'v26.11.9'
XRAY_NAME = 'Xray-linux-64.zip'
XRAY_SHA256 = 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'
XRAY_URL = 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip'
PLATFORMS = {('debian', '12'): '4.1.1-1', ('ubuntu', '24.04'): '4.1.1-1build2'}
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024


def verify_file(path, expected, max_bytes=MAX_ARCHIVE_BYTES):
    """Fixed pin supplied by reviewed code, not by the candidate archive."""
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            return 'NOT_REGULAR'
        if not 0 < before.st_size <= max_bytes:
            return 'SIZE_INVALID'
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return 'SIZE_INVALID'
            h.update(chunk)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or total != before.st_size:
            return 'CHANGED_DURING_READ'
        return 'HASH_MATCH' if h.hexdigest() == expected else 'HASH_MISMATCH'
    except FileNotFoundError:
        return 'MISSING'
    except OSError:
        return 'UNREADABLE_OR_UNSAFE'
    finally:
        if fd is not None:
            os.close(fd)


def inventory(directory, os_id, version, arch):
    qr = PLATFORMS.get((os_id, version))
    platform_candidate = qr is not None and arch in ('x86_64', 'amd64')
    return {
        'mode': 'SOURCE_INVENTORY_ONLY',
        'platform_candidate': platform_candidate,
        'xray': {'version': XRAY_VERSION, 'archive': XRAY_NAME,
                 'status': verify_file(Path(directory) / XRAY_NAME, XRAY_SHA256)},
        'qrencode': {'candidate_version': qr, 'status': 'UNPINNED_DEPENDENCY_CLOSURE'},
        'os_dependencies': 'UNVERIFIED',
        'package_verified': False, # No complete trusted dependency closure yet.
        'install_authorized': False,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    p.add_argument('--os', required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--arch', required=True)
    a = p.parse_args()
    r = inventory(a.directory, a.os, a.version, a.arch)
    print(json.dumps(r, ensure_ascii=False, indent=2))
    return 2  # Not an install-ready package.

if __name__ == '__main__':
    raise SystemExit(main())
