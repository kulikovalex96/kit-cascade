from profile_runtime import Controller, need, OperationStopped
from profile_journal import decode, encode
from local_state import atomic_json
from cascade_model import profile_link
from security_model import secured_edge_config

class BootSafeController(Controller):
    def change(self, action, value):
        b=self.b
        with b.lock():
            doc=b.journal.load()
            need(doc['pending'] is None,'RECONCILE_REQUIRED')
            old=decode(doc['current']); b.verify(old)
            if action=='create': new,profile=old.create(value)
            elif action=='revoke':
                need(value in old.profiles,'PROFILE_CHANGED')
                new=old.revoke(old.profiles.index(value));profile=None
            else: raise ValueError('UNKNOWN_ACTION')
            raw=b.validate(secured_edge_config(new))
            try:
                b.halt()
                b.journal.begin(old,new)
                b.store(raw)
                b.record(raw)
                pending=b.journal.load()
                need(pending['current']==encode(old) and pending['pending']=={'action':action,'candidate':encode(new)},'JOURNAL_DRIFT')
                # Durable commit before start: boot gate NEVER authorizes a pending candidate.
                atomic_json(b.journal.path,{'schema':1,'current':encode(new),'pending':None})
                b.start()
                b.verify(new)
            except BaseException:
                try:b.halt()
                except BaseException:raise OperationStopped('RECONCILE_REQUIRED_STOP_UNCERTAIN') from None
                raise OperationStopped('RECONCILE_REQUIRED_SERVICE_STOPPED') from None
            return profile_link(new,profile) if profile else None
