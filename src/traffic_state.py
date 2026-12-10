"""Pure cumulative interface accounting. No interface discovery or daemon.
One explicitly chosen interface per node. Epoch includes boot + interface generation.
Never treat unknown resets as exact totals; never combine both VPS counters.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class Sample:
    epoch: str
    rx: int
    tx: int
    def __post_init__(self):
        if not isinstance(self.epoch,str) or not self.epoch or any(type(x) is not int or x<0 for x in (self.rx,self.tx)):
            raise ValueError('INVALID_SAMPLE')

@dataclass(frozen=True)
class Traffic:
    last: Sample
    rx: int=0
    tx: int=0
    gaps: int=0
    def __post_init__(self):
        if not isinstance(self.last,Sample) or any(type(x) is not int or x<0 for x in (self.rx,self.tx,self.gaps)):
            raise ValueError('INVALID_TOTAL')
    def update(self,sample):
        if not isinstance(sample,Sample): raise ValueError('INVALID_SAMPLE')
        if sample.epoch!=self.last.epoch:
            # Conservative baseline after reboot/replacement: no pre-baseline bytes attributed.
            return Traffic(sample,self.rx,self.tx,self.gaps+1)
        if sample.rx<self.last.rx or sample.tx<self.last.tx:
            # Cannot infer precise wrap/reset or tail. Rebaseline both.
            return Traffic(sample,self.rx,self.tx,self.gaps+1)
        return Traffic(sample,self.rx+sample.rx-self.last.rx,self.tx+sample.tx-self.last.tx,self.gaps)
    def to_dict(self):
        return {'schema':1,'last':{'epoch':self.last.epoch,'rx':self.last.rx,'tx':self.last.tx},'rx':self.rx,'tx':self.tx,'gaps':self.gaps}
    @classmethod
    def from_dict(cls,d):
        if not isinstance(d,dict) or set(d)!={'schema','last','rx','tx','gaps'} or type(d['schema']) is not int or d['schema']!=1:
            raise ValueError('INVALID_SCHEMA')
        return cls(Sample(**d['last']),d['rx'],d['tx'],d['gaps'])
