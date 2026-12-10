import hashlib,io,unittest,zipfile
from unittest.mock import patch
import candidate_launcher as c


def fixture(*,tamper=False,extra=None,omit=None,duplicate=False):
    data={n:b'x' for n in c.FILES if n!=omit}
    sums=''.join(hashlib.sha256(raw).hexdigest()+'  '+n+'\n' for n,raw in sorted(data.items())).encode()
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:
        for n,v in data.items():z.writestr(n,b'y' if tamper and n=='kit-install.py' else v)
        z.writestr('SHA256SUMS',sums)
        if extra:z.writestr(extra,b'x')
        if duplicate:z.writestr('kit-install.py',b'x')
    return zipfile.ZipFile(b)


class CandidateTests(unittest.TestCase):
    def test_exact_package(self):
        with fixture() as z:self.assertEqual(set(c.checked(z)),c.FILES)
    def test_bad_hash(self):
        with fixture(tamper=True) as z,self.assertRaisesRegex(RuntimeError,'PACKAGE_MEMBER_PIN'):c.checked(z)
    def test_traversal(self):
        with fixture(extra='../outside') as z,self.assertRaisesRegex(RuntimeError,'PACKAGE_FILE_SET'):c.checked(z)
    def test_missing(self):
        with fixture(omit='kit-install.py') as z,self.assertRaisesRegex(RuntimeError,'PACKAGE_FILE_SET'):c.checked(z)
    def test_duplicate(self):
        with self.assertWarns(UserWarning):z=fixture(duplicate=True)
        with z,self.assertRaisesRegex(RuntimeError,'PACKAGE_FILE_SET'):c.checked(z)
