"""Durable journal for offline profile transaction exercises. No runtime operations.
One atomic state document, including pending candidate. No automatic replay/rollback.
Future runtime adapter must hold the same lock through validation, mutation and proof.
"""
from dataclasses import asdict
from pathlib import Path
from cascade_model import Edge, Local, Peer, Profile
from local_state import atomic_json, read_json, exclusive, private_dir, StateError

def decode(d):
    if not isinstance(d,dict) or set(d)!={'local','peer','profiles'}:
        raise StateError('INVALID_MODEL')
    try:
        if not isinstance(d['profiles'],list): raise ValueError()
        return Edge(Local(**d['local']),Peer(**d['peer']),tuple(Profile(**p) for p in d['profiles']))
    except (ValueError,TypeError,KeyError): raise StateError('INVALID_MODEL') from None

def encode(edge):
    d=asdict(edge); d['profiles']=list(d['profiles']); return d

class Journal:
    def __init__(self,root):
        self.root=private_dir(root); self.path=self.root/'profile-state.json'
    def lock(self): return exclusive(self.root/'operation.lock')
    def initialize(self,edge):
        with self.lock():
            if self.path.exists() or self.path.is_symlink(): raise StateError('ALREADY_INITIALIZED')
            atomic_json(self.path,{'schema':1,'current':encode(edge),'pending':None})
    def load(self):
        d=read_json(self.path)
        if not isinstance(d,dict) or set(d)!={'schema','current','pending'} or type(d['schema']) is not int or d['schema']!=1:
            raise StateError('INVALID_SCHEMA')
        current=decode(d['current']); p=d['pending']
        if p is not None:
            if not isinstance(p,dict) or set(p)!={'action','candidate'}: raise StateError('INVALID_JOURNAL')
            candidate=decode(p['candidate'])
            if self.action(current,candidate)!=p['action']: raise StateError('INVALID_JOURNAL')
        return d
    @staticmethod
    def action(old,new):
        if old.local!=new.local or old.peer!=new.peer: raise StateError('OUT_OF_SCOPE')
        if len(new.profiles)==len(old.profiles)+1 and new.profiles[:-1]==old.profiles: return 'create'
        if len(old.profiles)==len(new.profiles)+1 and any(old.profiles[:i]+old.profiles[i+1:]==new.profiles for i in range(len(old.profiles))): return 'revoke'
        raise StateError('INVALID_TRANSITION')
    def begin(self,old,new):
        # Caller holds lock. No auto resume or forced commit.
        d=self.load()
        if d['pending'] is not None: raise StateError('RECONCILE_REQUIRED')
        if decode(d['current'])!=old: raise StateError('STATE_DRIFT')
        d['pending']={'action':self.action(old,new),'candidate':encode(new)}
        atomic_json(self.path,d)
    def review(self,observed):
        # Observed is a synthetic/external model; this does NOT verify Xray or live state.
        d=self.load(); p=d['pending']
        if p is None: return 'NO_PENDING' if observed==decode(d['current']) else 'STOP_DRIFT'
        if observed==decode(p['candidate']): return 'CANDIDATE_OBSERVED_PROOF_REQUIRED'
        if observed==decode(d['current']): return 'OLD_OBSERVED_DO_NOT_REPLAY'
        return 'STOP_UNKNOWN_STATE'
    # Deliberately no finish/activation method until real verification contract exists.
