"""Offline filesystem primitives. No systemd, networking, package or firewall writes.
Use only a dedicated private directory owned by the current operator. Not a live adapter.
"""
import contextlib
import fcntl
import json
import os
import stat
import tempfile
from pathlib import Path

class StateError(RuntimeError): pass

def private_dir(path):
    p=Path(path)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
        raise StateError('UNTRUSTED_DIRECTORY')
    return p

def _check_file(fd):
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077 or s.st_nlink!=1:
        raise StateError('UNTRUSTED_FILE')

def read_json(path):
    path=Path(path); private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        _check_file(fd)
        with os.fdopen(fd,'r',encoding='utf-8',closefd=False) as f:
            raw=f.read(4*1024*1024+1)
            if len(raw)>4*1024*1024: raise StateError('STATE_TOO_LARGE')
            return json.loads(raw)
    finally: os.close(fd)

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def atomic_json(path,value):
    path=Path(path); private_dir(path.parent)
    raw=json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True).encode()+b'\n'
    if len(raw)>4*1024*1024: raise StateError('STATE_TOO_LARGE')
    if os.path.lexists(path):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try: _check_file(fd)
        finally: os.close(fd)
    fd,tmp=tempfile.mkstemp(prefix='.kit-stage-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); sync_dir(path.parent)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)

@contextlib.contextmanager
def exclusive(path):
    path=Path(path); private_dir(path.parent)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        _check_file(fd)
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise StateError('BUSY') from None
        yield
    finally: os.close(fd)
