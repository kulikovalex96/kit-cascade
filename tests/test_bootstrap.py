"""Shell bootstrap contract tests. No real package application or firewall mutation."""
import os, subprocess, tempfile, unittest, shutil, hashlib, zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
HEADER=ROOT/'bootstrap.sh'

def shell(body,*args):
    return subprocess.run(['bash','-c','source "$1"; shift; '+body,'_',str(HEADER),*map(str,args)],text=True,capture_output=True,timeout=30)

class BootstrapTests(unittest.TestCase):
    def fixture(self, before, plan):
        with tempfile.TemporaryDirectory() as t:
            a=Path(t)/'installed';b=Path(t)/'simulation';a.write_text(before);b.write_text(plan)
            return shell('parse_plan "$1" "$2"',a,b)
    def valid(self):
        return ('0 upgraded, 2 newly installed, 0 to remove and 4 not upgraded.\n'
                'Inst python3 (3.12.3 Ubuntu:24.04/noble [amd64])\n'
                'Inst ca-certificates (20240203 Ubuntu:24.04/noble [all])\n'
                'Conf python3 (3.12.3 Ubuntu:24.04/noble [amd64])\n'
                'Conf ca-certificates (20240203 Ubuntu:24.04/noble [all])\n')
    def test_additions(self):
        q=self.fixture('apt\tamd64\t2.7.14\tii \n',self.valid())
        self.assertEqual(q.returncode,0,q.stderr)
        self.assertEqual(q.stdout,'ca-certificates\tall\t20240203\npython3\tamd64\t3.12.3\n')
    def test_upgrade(self):
        self.assertNotEqual(self.fixture('python3\tamd64\t3.11\tii \n',self.valid()).returncode,0)
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid().replace('Inst python3 (','Inst python3 [3.11] (')).returncode,0)
    def test_removal(self):
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid()+'Remv apt [2.7]\n').returncode,0)
    def test_unmatched_config(self):
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid().replace('Conf python3 (3.12.3','Conf python3 (3.12.4')).returncode,0)
    def test_bad_summary(self):
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid().replace('2 newly','3 newly')).returncode,0)
    def test_duplicate_or_foreign(self):
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid()+'Inst python3 (3.12.3 Ubuntu [amd64])\n').returncode,0)
        self.assertNotEqual(self.fixture('apt\tamd64\t2.7\tii \n',self.valid().replace('[amd64]','[arm64]')).returncode,0)
    def test_service_plan(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'plan';p.write_text('nftables\tamd64\t1.0\npython3\tamd64\t3.12\n')
            self.assertEqual(shell('plan_allowed "$1"',p).returncode,0)
            p.write_text('openssh-server\tamd64\t1.0\n')
            self.assertNotEqual(shell('plan_allowed "$1"',p).returncode,0)
    def test_ipv4_syntax(self):
        for s in ('1.2.3.4','255.255.255.255','0.0.0.0'):
            self.assertEqual(shell('ipv4_syntax "$1"',s).returncode,0)
        for s in ('1.2.3.256','01.2.3.4','1.2.3','a.2.3.4','1.2.3.4;echo'):
            self.assertNotEqual(shell('ipv4_syntax "$1"',s).returncode,0)
    def test_present_packages_no_apt(self):
        q=shell('clean_host(){ :; }; trusted_dir(){ :; }; trusted_file(){ :; }; package_installed(){ :; }; base_tools(){ :; }; apt_cmd(){ exit 99; }; keypkg=ubuntu-keyring; keyring=/test; bootstrap')
        self.assertEqual(q.returncode,0,q.stderr);self.assertIn('ALL_BASE_PACKAGES_PRESENT',q.stdout)
    def test_missing_trust_anchor_no_apt(self):
        q=shell('clean_host(){ :; }; trusted_dir(){ :; }; package_installed(){ [[ $1 != ubuntu-keyring ]]; }; apt_cmd(){ exit 99; }; keypkg=ubuntu-keyring; keyring=/test; bootstrap')
        self.assertNotEqual(q.returncode,0);self.assertIn('TRUSTED_OS_BASE_REQUIRED',q.stderr)
    def test_existing_policy_preserved(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'policy';p.write_bytes(b'owner policy')
            q=shell('clean_host(){ :; }; trusted_dir(){ :; }; trusted_file(){ :; }; package_installed(){ [[ $1 != python3 ]]; }; apt_cmd(){ exit 99; }; keypkg=ubuntu-keyring; keyring=/test; policy=$1; bootstrap',p)
            self.assertNotEqual(q.returncode,0);self.assertIn('EXISTING_POLICY_RC_D_REVIEW_REQUIRED',q.stderr);self.assertEqual(p.read_bytes(),b'owner policy')
    def test_real_apt_simulation_add_only(self):
        # Actual apt on development Debian 13, using a local package; no writes to dpkg database.
        if not (shutil.which('apt-get') and shutil.which('dpkg-deb')): self.skipTest('APT unavailable')
        with tempfile.TemporaryDirectory(prefix='kit-r2-apt-') as t:
            root=Path(t);root.chmod(0o755);pkg=root/'pkg';(pkg/'DEBIAN').mkdir(parents=True)
            (pkg/'DEBIAN/control').write_text('Package: kit-r2-fixture-test\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n')
            deb=root/'kit-r2-fixture-test.deb';subprocess.run(['dpkg-deb','--build',str(pkg),str(deb)],check=True,capture_output=True)
            for d in ('empty','lists','archives'): (root/d).mkdir()
            (root/'sources').write_text('')
            body='work=$1; inventory > "$work/before"; make_apt_config "$work/config" "$work/sources"; apt_cmd "$work/config" --no-install-recommends --no-upgrade --no-remove -s install "$2" > "$work/sim"; parse_plan "$work/before" "$work/sim"; inventory > "$work/after"; cmp -s "$work/before" "$work/after"'
            q=shell(body,root,deb)
            self.assertEqual(q.returncode,0,q.stdout+q.stderr);self.assertEqual(q.stdout,'kit-r2-fixture-test\tall\t1.0\n')
    def mock_transaction(self,fail):
        # Execute full shell branch with real temporary marker/policy files and fake APT apply.
        with tempfile.TemporaryDirectory(prefix='kit-r2-mock-') as t:
            root=Path(t);pkg=root/'pkg';(pkg/'DEBIAN').mkdir(parents=True)
            (pkg/'DEBIAN/control').write_text('Package: python3\nVersion: 3.12.3\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: fixture only\n')
            deb=root/'python3.deb';subprocess.run(['dpkg-deb','--build',str(pkg),str(deb)],check=True,capture_output=True)
            body=r'''
            sandbox=$1; fixture=$2; fail=$3
            policy=$sandbox/policy-rc.d; intent=$sandbox/intent
            keypkg=ubuntu-keyring; keyring=/test; os_id=ubuntu; suite=noble
            trap cleanup EXIT
            clean_host(){ [[ ! -e $intent ]] || stop MOCK_INTENT_DRIFT; }
            trusted_dir(){ :; }; trusted_file(){ :; }
            package_installed(){ [[ $1 != python3 || -f $sandbox/applied ]]; }
            check_units(){ :; }; check_firewall_available(){ :; }; base_tools(){ :; }
            inventory(){ printf 'apt\tamd64\t2.7.14\tii \n'; if [[ -f $sandbox/applied ]]; then printf 'python3\tamd64\t3.12.3\tii \n'; fi; }
            apt_cmd(){
                shift
                case " $* " in
                    *' update '*) :;;
                    *' -s '*) printf '0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst python3 (3.12.3 fixture [amd64])\nConf python3 (3.12.3 fixture [amd64])\n';;
                    *' --download-only '*) cp "$fixture" "$work/archives/python3.deb";;
                    *' -y install '*)
                        [[ -f $intent/status && -x $policy ]] || return 55
                        [[ $(cat "$intent/status") == APPLY_IN_PROGRESS ]] || return 56
                        [[ $(tail -n1 "$policy") == 'exit 101' ]] || return 57
                        if [[ $fail == yes ]]; then return 42; fi
                        touch "$sandbox/applied";;
                    *) return 99;;
                esac
            }
            bootstrap
            '''
            q=shell(body,root,deb,'yes' if fail else 'no')
            self.assertFalse((root/'policy-rc.d').exists(),q.stdout+q.stderr)
            if fail:
                self.assertNotEqual(q.returncode,0,q.stdout+q.stderr)
                self.assertIn('BOOTSTRAP_APPLY_INCOMPLETE_REVIEW',q.stderr)
                self.assertEqual((root/'intent/status').read_text(),'APPLY_IN_PROGRESS\n')
                self.assertTrue((root/'intent/apply.log').is_file())
                self.assertFalse((root/'applied').exists())
            else:
                self.assertEqual(q.returncode,0,q.stdout+q.stderr)
                self.assertIn('BASE_PACKAGES_INSTALLED_AND_VERIFIED',q.stdout)
                self.assertTrue((root/'applied').is_file());self.assertFalse((root/'intent').exists())
    def test_missing_python_mock_success(self): self.mock_transaction(False)
    def test_missing_python_mock_apply_failure(self): self.mock_transaction(True)
