"""V1.0 profile re-export: private synthetic data, no live services or network."""
import tempfile, unittest, base64, uuid
from pathlib import Path
from unittest.mock import Mock, patch
from cascade_model import Local, Peer, Edge, profile_link
from profile_journal import Journal, encode
from runtime_b import BootSafeController
from profile_runtime import OperationStopped
from local_state import atomic_json
from cli_candidate import menu

def key(n):
    return base64.urlsafe_b64encode(bytes([n])*32).decode().rstrip('=')

class Export(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.journal=Journal(Path(self.tmp.name))
        l=Local('8.8.8.8',443,'example.com','example.com:443',key(1),key(2),'11'*8)
        p=Peer('9.9.9.9',443,'example.com',key(3),'22'*8,str(uuid.uuid4()))
        self.model,self.a=Edge(l,p).create('alpha')
        self.model,self.b=self.model.create('beta')
        self.journal.initialize(self.model)
        self.backend=Mock(); self.backend.journal=self.journal
        self.backend.lock.side_effect=self.journal.lock
        self.controller=BootSafeController(self.backend)
    def assert_no_mutation(self):
        for n in ('halt','start','store','record','validate','activate'):
            getattr(self.backend,n).assert_not_called()
    def test_exact_link_and_unchanged_journal(self):
        raw=self.journal.path.read_bytes(); before=self.journal.path.stat()
        self.assertEqual(self.controller.export(self.b),profile_link(self.model,self.b))
        self.assertEqual(raw,self.journal.path.read_bytes())
        self.assertEqual(before.st_mtime_ns,self.journal.path.stat().st_mtime_ns)
        self.backend.verify.assert_called_once_with(self.model); self.assert_no_mutation()
    def test_revoked_after_selection(self):
        with self.journal.lock(): atomic_json(self.journal.path,{'schema':1,'current':encode(self.model.revoke(1)),'pending':None})
        with self.assertRaisesRegex(OperationStopped,'PROFILE_CHANGED'): self.controller.export(self.b)
        self.assert_no_mutation()
    def test_pending_refused(self):
        with self.journal.lock(): self.journal.begin(self.model,self.model.revoke(1))
        with self.assertRaisesRegex(OperationStopped,'RECONCILE_REQUIRED'): self.controller.export(self.b)
        self.backend.verify.assert_not_called(); self.assert_no_mutation()
    def test_verify_failure_no_export(self):
        self.backend.verify.side_effect=RuntimeError('DRIFT')
        with self.assertRaisesRegex(RuntimeError,'DRIFT'): self.controller.export(self.b)
        self.assert_no_mutation()
    def exercise(self,choices,qr):
        out=[]; values=iter(choices)
        with patch('traffic_entry.display'):
            menu(self.controller,read=lambda _:next(values),write=out.append,qr=qr)
        return out
    def test_menu_list_link_and_qr(self):
        link=profile_link(self.model,self.b); qr=Mock(return_value='QR_TEST')
        raw=self.journal.path.read_bytes(); out=self.exercise(['3','2','0'],qr)
        self.assertIn('[1] alpha',out); self.assertIn('[2] beta',out)
        self.assertIn(link,out); self.assertIn('QR_TEST',out)
        self.assertNotIn(profile_link(self.model,self.a),out)
        qr.assert_called_once_with(link); self.assertEqual(raw,self.journal.path.read_bytes()); self.assert_no_mutation()
    def test_qr_failure_link_still_available(self):
        qr=Mock(side_effect=RuntimeError('QR_FAILURE')); out=self.exercise(['3','1','0'],qr)
        self.assertIn(profile_link(self.model,self.a),out); self.assertIn('QR недоступен. Используйте ссылку.',out); self.assert_no_mutation()
    def test_menu_back_invalid_no_links(self):
        qr=Mock(); out=self.exercise(['3','0','3','99','0'],qr)
        self.assertFalse(any('vless://' in x for x in out)); qr.assert_not_called(); self.assert_no_mutation()

if __name__=='__main__': unittest.main()
