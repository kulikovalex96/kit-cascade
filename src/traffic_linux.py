"""Local Linux interface sampling and private persistence, no service installation.
Explicit interface selection. Never silently initialize a missing state on update.
"""
import re
from pathlib import Path
from uuid import UUID
from local_state import private_dir, atomic_json, read_json, exclusive, StateError
from traffic_state import Sample, Traffic


def interface_name(name):
    if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',name) or name=='lo':
        raise ValueError('INVALID_INTERFACE')
    return name


def number(path):
    value=path.read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[0-9]{1,20}',value):
        raise ValueError('INVALID_COUNTER')
    result=int(value)
    if result>=2**64: raise ValueError('INVALID_COUNTER')
    return result


def sample_linux(name,sysnet=Path('/sys/class/net'),proc=Path('/proc')):
    name=interface_name(name)
    p=Path(sysnet)/name
    proc=Path(proc)
    def identity():
        boot=str(UUID((proc/'sys/kernel/random/boot_id').read_text(encoding='ascii').strip()))
        ns=(proc/'self/ns/net').stat().st_ino
        index=number(p/'ifindex'); link=number(p/'iflink')
        if index==0 or link==0: raise ValueError('INVALID_INTERFACE_IDENTITY')
        return f'{boot}:{ns}:{index}:{link}'
    first=identity()
    rx=number(p/'statistics/rx_bytes'); tx=number(p/'statistics/tx_bytes')
    if identity()!=first: raise StateError('INTERFACE_CHANGED_DURING_SAMPLE')
    return Sample(first,rx,tx)


class TrafficStore:
    def __init__(self,root,reader=sample_linux):
        self.root=private_dir(root); self.path=self.root/'traffic.json'; self.reader=reader
    def lock(self): return exclusive(self.root/'traffic.lock')
    def initialize(self,name):
        name=interface_name(name)
        with self.lock():
            if self.path.exists() or self.path.is_symlink(): raise StateError('ALREADY_INITIALIZED')
            total=Traffic(self.reader(name)); self._save(name,total); return total
    def _save(self,name,total):
        atomic_json(self.path,{'schema':1,'interface':name,'traffic':total.to_dict()})
    def _load(self):
        d=read_json(self.path)
        if not isinstance(d,dict) or set(d)!={'schema','interface','traffic'} or type(d['schema']) is not int or d['schema']!=1:
            raise StateError('INVALID_TRAFFIC_STATE')
        return interface_name(d['interface']),Traffic.from_dict(d['traffic'])
    def read(self):
        with self.lock(): return self._load()[1]
    def update(self):
        with self.lock():
            name,old=self._load()
            total=old.update(self.reader(name)); self._save(name,total); return total
    def rebind(self,name):
        # Explicit operator action only; always records loss of continuity.
        name=interface_name(name)
        with self.lock():
            oldname,old=self._load()
            if oldname==name: raise StateError('INTERFACE_UNCHANGED')
            total=Traffic(self.reader(name),old.rx,old.tx,old.gaps+1)
            self._save(name,total); return total


def summary(total):
    return {'rx_bytes':total.rx,'tx_bytes':total.tx,'total_bytes':total.rx+total.tx,'gaps':total.gaps,
            'measurement':'OBSERVED_LOWER_BOUND_NOT_PROVIDER_BILLING'}
