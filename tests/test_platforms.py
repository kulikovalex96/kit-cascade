"""07E: common platform and repository routing, no host package writes."""
import tempfile, unittest, json, dataclasses
from pathlib import Path
from unittest.mock import patch
import installer_prepare as p
import installer_dependencies as d


def platform(os_id,version,codename=None,machine='x86_64'):
    raw=f'ID={os_id}\nVERSION_ID="{version}"\n'
    if codename is not None:raw+=f'VERSION_CODENAME={codename}\n'
    return p.select_platform(raw,machine)


class PlatformTests(unittest.TestCase):
    def test_primary_ubuntu(self):
        for version,code in [('24.04','noble'),('26.04','resolute')]:
            with self.subTest(version=version):
                x=platform('ubuntu',version,code)
                self.assertEqual((x.tag,x.tier,x.keyring_package),(f'ubuntu{version}-amd64','PRIMARY','ubuntu-keyring'))
    def test_secondary_debian(self):
        for version,code in [('12','bookworm'),('13','trixie')]:
            with self.subTest(version=version):
                x=platform('debian',version,code)
                self.assertEqual((x.tag,x.tier,x.keyring_package),(f'debian{version}-amd64','SECONDARY','debian-archive-keyring'))
    def test_unknown_not_promoted_by_id_like(self):
        with self.assertRaisesRegex(p.Stop,'UNSUPPORTED_PLATFORM'):
            p.select_platform('ID=linuxmint\nID_LIKE="ubuntu debian"\nVERSION_ID=24.04\n','x86_64')
    def test_old_ubuntu_not_required(self):
        with self.assertRaisesRegex(p.Stop,'UNSUPPORTED_PLATFORM'):platform('ubuntu','22.04')
    def test_architecture(self):
        with self.assertRaisesRegex(p.Stop,'UNSUPPORTED_ARCH'):platform('ubuntu','26.04',machine='aarch64')
    def test_codename_conflict(self):
        with self.assertRaisesRegex(p.Stop,'OS_CODENAME_MISMATCH'):platform('ubuntu','26.04','noble')
    def test_duplicate_identity(self):
        with self.assertRaisesRegex(p.Stop,'OS_RELEASE_DUPLICATE'):
            p.select_platform('ID=ubuntu\nID=debian\nVERSION_ID=13\n','x86_64')
    def test_ubuntu_repositories(self):
        for version,code in [('24.04','noble'),('26.04','resolute')]:
            with self.subTest(version=version):
                x=platform('ubuntu',version);raw=d.repository_sources(x)
                self.assertEqual(raw.count('signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg'),3)
                self.assertIn(f'https://archive.ubuntu.com/ubuntu {code} main universe',raw)
                self.assertIn(f'https://archive.ubuntu.com/ubuntu {code}-updates main universe',raw)
                self.assertIn(f'https://security.ubuntu.com/ubuntu {code}-security main universe',raw)
                self.assertNotIn('debian.org',raw)
    def test_debian_repositories(self):
        for version,code in [('12','bookworm'),('13','trixie')]:
            with self.subTest(version=version):
                x=platform('debian',version);raw=d.repository_sources(x)
                self.assertEqual(raw.count('signed-by=/usr/share/keyrings/debian-archive-keyring.gpg'),3)
                self.assertIn(f'https://deb.debian.org/debian {code}-updates main',raw)
                self.assertIn(f'https://deb.debian.org/debian-security {code}-security main',raw)
                self.assertNotIn('ubuntu.com',raw)
    def test_repository_rejects_forged_codename(self):
        x=dataclasses.replace(platform('ubuntu','24.04'),codename='resolute')
        with self.assertRaisesRegex(p.Stop,'UNSUPPORTED_PLATFORM'):d.repository_sources(x)
    def test_bundle_rejects_cross_platform_even_same_inventory(self):
        before={};missing=['qrencode'];m={'schema':1,'platform':'ubuntu24.04-amd64','role':'EDGE','baseline':d.fingerprint(before),'requested':missing,'plan':{'qrencode':['1.0','all']},'files':{}}
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);raw=p.canonical_json(m);(root/'manifest.json').write_bytes(raw)
            for x in (platform('ubuntu','26.04'),platform('debian','12'),platform('debian','13')):
                with self.subTest(platform=x.tag),patch.object(p,'host_platform',return_value=x),patch.object(d,'package_files') as read:
                    with self.assertRaisesRegex(p.Stop,'BUNDLE_PLATFORM_MISMATCH'):d.verify_bundle(root,p.sha(raw),before,missing,'EDGE')
                    read.assert_not_called()
    def test_offline_never_uses_online_repository(self):
        with tempfile.TemporaryDirectory() as t,patch.object(p,'host_platform',side_effect=AssertionError('unexpected platform lookup')):
            d.apt_config(Path(t),False)
            self.assertEqual((Path(t)/'sources.list').read_text(),'')
