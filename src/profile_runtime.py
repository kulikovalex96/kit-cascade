"""KIT-06A: journal-controlled profile mutations; runtime proof, not data-plane proof."""
from profile_journal import decode, encode
from local_state import atomic_json
from cascade_model import profile_link
from security_model import secured_edge_config

class OperationStopped(RuntimeError): pass

def need(ok, code):
    if not ok: raise OperationStopped(code)

class Controller:
    def __init__(self, backend): self.b=backend
    def snapshot(self):
        b=self.b
        with b.lock():
            doc=b.journal.load()
            need(doc['pending'] is None,'RECONCILE_REQUIRED')
            current=decode(doc['current']); b.verify(current)
            return current
    def export(self, profile):
        """Return the existing link only while the selected profile is active."""
        b=self.b
        with b.lock():
            doc=b.journal.load()
            need(doc['pending'] is None,'RECONCILE_REQUIRED')
            current=decode(doc['current']); b.verify(current)
            need(profile in current.profiles,'PROFILE_CHANGED')
            return profile_link(current,profile)
    def change(self, action, value):
        b=self.b
        with b.lock():
            doc=b.journal.load()
            need(doc['pending'] is None,'RECONCILE_REQUIRED')
            old=decode(doc['current']); b.verify(old)
            if action=='create':
                new,profile=old.create(value)
            elif action=='revoke':
                need(value in old.profiles,'PROFILE_CHANGED')
                new=old.revoke(old.profiles.index(value)); profile=None
            else: raise ValueError('UNKNOWN_ACTION')
            raw=b.validate(secured_edge_config(new))
            # Begin before mutation. No automatic replay or restoration of revoked credentials.
            try:
                b.journal.begin(old,new)
                b.activate(raw)
                b.record(raw)
                b.verify(new)
                pending=b.journal.load()
                need(pending['current']==encode(old) and pending['pending']=={'action':action,'candidate':encode(new)},'JOURNAL_DRIFT')
                atomic_json(b.journal.path,{'schema':1,'current':encode(new),'pending':None})
            except BaseException:
                # Commit fsync/SSH may be uncertain; never reissue or overwrite journal.
                try: b.halt()
                except BaseException: raise OperationStopped('RECONCILE_REQUIRED_STOP_UNCERTAIN') from None
                raise OperationStopped('RECONCILE_REQUIRED_SERVICE_STOPPED') from None
            return profile_link(new,profile) if profile else None
