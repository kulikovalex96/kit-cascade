"""RC5 dependency planner for supported amd64 candidates.
Build authenticated package closure against an exact installed-package baseline;
install the same verified local .deb files in ONLINE and OFFLINE modes.
No host sources edits, OS upgrade, automatic removal or silent retry.
"""
import argparse, contextlib, fcntl, hashlib, json, os, re, stat, subprocess, sys, tempfile
from pathlib import Path
import installer_prepare as prep
from installer_prepare import Stop, need, sha, safe_read, canonical_json, write_new
from local_state import atomic_json, sync_dir, read_json, private_dir

WORK=prep.DEPS
APT='/usr/bin/apt-get'
# Bootstrap tools are necessary to verify the existing host firewall before writes.
BOOTSTRAP={'python3','systemd','iproute2','iptables','nftables','passwd','util-linux','ca-certificates','apt'}
MAX_DEB=128*1024*1024
MAX_TOTAL=512*1024*1024
NAME=re.compile(r'[a-z0-9][a-z0-9+.-]*')
VERSION=re.compile(r'[0-9][a-zA-Z0-9.+:~\-]*')
FILE=re.compile(r'[a-zA-Z0-9_.+%~\-]+\.deb')
HEX=re.compile(r'[0-9a-f]{64}')


def apt_detail(stderr):
    # Fixed codes only, not arbitrary package-manager output.
    for needles,code in (
        ((b'Pathname to install is not absolute',),'LOCAL_ARCHIVE_PATH'),
        ((b'Could not get lock',b'Unable to acquire the dpkg frontend lock'),'PACKAGE_MANAGER_BUSY'),
        ((b'Temporary failure resolving',b'Could not resolve'),'DNS_FAILURE'),
        ((b'Failed to fetch',b'Unable to fetch some archives'),'ACQUISITION_FAILED'),
        ((b'No space left on device',b'not enough free space'),'DISK_SPACE'),
        ((b'Unmet dependencies',b'unmet dependencies',b'Unable to correct problems'),'DEPENDENCY_CONFLICT'),
        ((b'dpkg was interrupted',),'DPKG_INTERRUPTED'),
        ((b'Sub-process /usr/bin/dpkg returned an error code',),'DPKG_FAILED'),
        ((b'not signed',b'NO_PUBKEY',b'EXPKEYSIG'),'REPOSITORY_TRUST_FAILED'),
    ):
        if any(n in stderr for n in needles):return code
    return 'APT_FAILED'


def command(args, *, cfg=None, timeout=90):
    env=dict(prep.ENV,DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l')
    if cfg is not None: env['APT_CONFIG']=str(cfg)
    try:q=subprocess.run(args,capture_output=True,timeout=timeout,env=env)
    except (OSError,subprocess.TimeoutExpired):raise Stop('DEPENDENCY_COMMAND_UNCERTAIN') from None
    if q.returncode != 0 and args[0] == APT:
        # Do not print raw stderr: it can include private paths or repository credentials.
        detail = apt_detail(q.stderr)
        print('APT_DETAIL:', detail, 'EXIT:', q.returncode, flush=True)
    need(q.returncode==0,'DEPENDENCY_COMMAND_FAILED_'+Path(args[0]).name.upper().replace('-','_'))
    return q.stdout.decode('utf-8','strict')


def installed():
    raw=command(['/usr/bin/dpkg-query','-W','-f=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\\n'])
    result={}
    for row in raw.splitlines():
        n,a,v,s=row.split('\t');need(NAME.fullmatch(n) and VERSION.fullmatch(v),'PACKAGE_INVENTORY_FORMAT')
        if s.startswith('ii ') or s.startswith('hi '):
            need(a in ('amd64','all'),'MULTIARCH_UNSUPPORTED')
            need(n not in result,'PACKAGE_DUPLICATE')
            result[n]=[v,a,s]
    return result


def fingerprint(before):return sha(canonical_json(before))


def baseline(role):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(role in ('EDGE','EGRESS'),'ROLE')
    platform=prep.host_platform()
    need(command(['/usr/bin/dpkg','--print-architecture']).strip()=='amd64' and not command(['/usr/bin/dpkg','--print-foreign-architectures']).strip(),'ARCH_UNSUPPORTED')
    need(Path('/run/systemd/system').is_dir() and Path('/proc/1/comm').read_text().strip()=='systemd','SYSTEMD_REQUIRED')
    need(not command(['/usr/bin/dpkg','--audit']).strip(),'DPKG_DIRTY')
    need(not any(os.path.lexists(p) for p in (*prep.CONFLICTS,prep.STAGE)),'EXISTING_KIT_OR_STAGE')
    for u in prep.UNITS:
        p=prep.unit_props(u);need(p.get('ActiveState') in ('inactive','failed') and p.get('UnitFileState','') in ('','disabled','masked','not-found'),'SERVICE_CONFLICT')
        if u in prep.UNITS:need(p.get('LoadState')=='not-found','KIT_UNIT_CONFLICT')
    before=installed();need((BOOTSTRAP|{platform.keyring_package})<=set(before),'BOOTSTRAP_PACKAGES_REQUIRED')
    from firewall_coexist import observe
    observe()
    needed=set(prep.PACKAGES)-({'qrencode'} if role=='EGRESS' else set())
    return before,sorted(needed-set(before))


def parse_plan(raw,before):
    """Strictly additions, pinned names/versions/architectures, no upgrades/removals."""
    adds={};confs={}
    for line in raw.splitlines():
        if line.startswith(('Remv ','Purg ')):raise Stop('APT_REMOVE_FORBIDDEN')
        if line.startswith(('Inst ','Conf ')):
            match=re.fullmatch(r'(Inst|Conf) ([a-z0-9][a-z0-9+.-]*)(?::amd64)? \(([^ ]+) .+ \[(amd64|all)\]\)',line)
            need(match is not None,'APT_PLAN_FORMAT_OR_UPGRADE')
            op,n,v,a=match.groups();need(VERSION.fullmatch(v) and n not in before,'APT_UPGRADE_FORBIDDEN')
            target=adds if op=='Inst' else confs
            need(n not in target,'APT_DUPLICATE_OPERATION');target[n]=[v,a]
    need(adds==confs,'APT_PLAN_INCOMPLETE')
    # apt's count line is a separate guard against overlooked action forms.
    counts=re.findall(r'(?m)^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and \d+ not upgraded\.$',raw)
    need(counts==[('0',str(len(adds)),'0')],'APT_SUMMARY_MISMATCH')
    return adds


def repository_sources(platform):
    # Only known, canonical identities from the fixed platform table.
    need((platform.os_id,platform.version) in prep.PLATFORM_TARGETS and
         prep.PLATFORM_TARGETS[(platform.os_id,platform.version)]==(platform.codename,platform.tier),'UNSUPPORTED_PLATFORM')
    c=platform.codename
    opts='[arch=amd64 signed-by='+str(platform.keyring)+']'
    if platform.os_id=='ubuntu':
        entries=(('https://archive.ubuntu.com/ubuntu',c),
                 ('https://archive.ubuntu.com/ubuntu',c+'-updates'),
                 ('https://security.ubuntu.com/ubuntu',c+'-security'))
        components='main universe'
    else:
        entries=(('https://deb.debian.org/debian',c),
                 ('https://deb.debian.org/debian',c+'-updates'),
                 ('https://deb.debian.org/debian-security',c+'-security'))
        components='main'
    return ''.join(f'deb {opts} {url} {suite} {components}\n' for url,suite in entries)


def apt_config(root,online,platform=None):
    # Private apt state; no system sources, preferences or host apt.conf hooks.
    # Temp path is generated by tempfile and contains no untrusted syntax.
    root=Path(root);need(re.fullmatch(r'/[A-Za-z0-9_./-]+',str(root)),'APT_WORK_PATH')
    (root/'lists').mkdir();(root/'archives').mkdir();(root/'empty').mkdir()
    sources=root/'sources.list'
    if online:
        platform=prep.host_platform() if platform is None else platform
        data=repository_sources(platform)
        kp=platform.keyring.resolve();s=kp.stat();need(kp.is_file() and s.st_uid==0 and not s.st_mode&0o022,'UNTRUSTED_ARCHIVE_KEYRING')
    else:data=''
    sources.write_text(data)
    cfg=root/'apt.conf'
    cfg.write_text(f'''Dir::Etc::parts "{root}/empty";
Dir::Etc::main "{root}/empty/none";
Dir::Etc::sourcelist "{sources}";
Dir::Etc::sourceparts "{root}/empty";
Dir::Etc::preferences "{root}/empty/none";
Dir::Etc::preferencesparts "{root}/empty";
Dir::State::lists "{root}/lists";
Dir::Cache::archives "{root}/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Get::AutomaticRemove "false";
DPkg::Lock::Timeout "0";
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::AllowWeakRepositories "false";
Acquire::Check-Valid-Until "true";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
APT::Update::Error-Mode "any";
Acquire::Languages "none";
Acquire::Retries "0";
''')
    return cfg


def apt_install(cfg,params,mode):
    opts=['--no-install-recommends','--no-upgrade','--no-remove']
    if mode=='simulate-local':opts+=['-s']
    elif mode=='simulate-online':opts+=['-s']
    elif mode=='fetch':opts+=['--download-only','-y']
    elif mode=='apply':opts+=['-y']
    else:raise Stop('APT_MODE')
    if mode in ('simulate-local','apply'):
        # Empty private repositories/lists; only explicit, verified absolute local archives.
        root=Path(cfg).parent
        need(cfg==root/'apt.conf' and (root/'sources.list').read_bytes()==b'' and
             not any((root/'empty').iterdir()) and not any(p.name not in ('lock','partial','auxfiles') for p in (root/'lists').iterdir()),'LOCAL_APT_SOURCES_NOT_EMPTY')
        need(bool(params) and all(Path(p).is_absolute() and (mode!='apply' or Path(p).parent==root) and Path(p).is_file() and not Path(p).is_symlink() and FILE.fullmatch(Path(p).name) for p in params),'LOCAL_APT_ARCHIVES_REQUIRED')
    return command([APT,*opts,'install',*map(str,params)],cfg=cfg,timeout=900 if mode in ('fetch','apply') else 90)


def deb_fields(path):
    raw=command(['/usr/bin/dpkg-deb','--show','--showformat=${Package}\\t${Version}\\t${Architecture}\\n',str(path)])
    n,v,a=raw.strip().split('\t');need(NAME.fullmatch(n) and VERSION.fullmatch(v) and a in ('amd64','all'),'DEB_METADATA')
    return n,[v,a]


def package_files(root,plan):
    result={};actual={};total=0
    for p in sorted(Path(root).glob('*.deb')):
        need(FILE.fullmatch(p.name) and not p.is_symlink(),'DEB_FILENAME')
        raw=safe_read(p,MAX_DEB);total+=len(raw);need(total<=MAX_TOTAL,'BUNDLE_TOO_LARGE')
        n,value=deb_fields(p);need(n not in actual,'DEB_DUPLICATE');actual[n]=value
        result[p.name]={'sha256':sha(raw),'package':n,'version':value[0],'architecture':value[1]}
    need(actual==plan,'DEB_CLOSURE_MISMATCH')
    return result


def trusted_bundle(root):
    root=Path(root).absolute();prep.trusted_dir(root)
    return root


def verify_bundle(root,manifest_pin,before,missing,role):
    need(isinstance(manifest_pin,str) and HEX.fullmatch(manifest_pin),'MANIFEST_PIN_FORMAT')
    raw=safe_read(root/'manifest.json',1024*1024)
    need(sha(raw)==manifest_pin,'BUNDLE_MANIFEST_PIN')
    m=json.loads(raw);need(set(m)=={'schema','platform','role','baseline','requested','plan','files'} and m['schema']==1,'BUNDLE_SCHEMA'
    )
    need(m['platform']==prep.host_platform().tag,'BUNDLE_PLATFORM_MISMATCH')
    need(m['role']==role and m['baseline']==fingerprint(before) and m['requested']==missing,'BUNDLE_BASELINE_DRIFT')
    need(isinstance(m['plan'],dict) and set(missing)<=set(m['plan']) and not set(m['plan'])&set(before),'BUNDLE_PLAN')
    need(not set(m['plan'])&{'nftables','iptables','openssh-server','ufw','firewalld','netfilter-persistent','iptables-persistent','systemd','docker.io','podman','fail2ban','tailscale'},'SERVICE_PACKAGE_REVIEW_REQUIRED')
    need(set(p.name for p in root.iterdir())=={'manifest.json',*m['files']},'BUNDLE_FILE_SET')
    need(package_files(root,m['plan'])==m['files'],'BUNDLE_FILE_PIN')
    return m


def build(role,dest,*,previous=None):
    if previous is None:need(not os.path.lexists(WORK),'DEPENDENCY_RECONCILE_REQUIRED')
    platform=prep.host_platform()
    before,missing=baseline(role);need(bool(missing),'DEPENDENCIES_ALREADY_INSTALLED')
    dest=Path(dest).absolute();prep.trusted_dir(dest.parent);need(not os.path.lexists(dest),'BUNDLE_EXISTS')
    if previous is not None:
        need(legacy_marker(role,before,missing)==previous,'DEPENDENCY_RECOVERY_MARKER_DRIFT')
    package_locks_idle()
    with tempfile.TemporaryDirectory(prefix='kit07d-apt-') as name:
        root=Path(name);root.chmod(0o755);cfg=apt_config(root,True,platform)
        command([APT,'update'],cfg=cfg,timeout=300)
        plan=parse_plan(apt_install(cfg,missing,'simulate-online'),before)
        need(set(missing)<=set(plan),'MISSING_PACKAGE_NOT_PLANNED')
        need(not set(plan)&{'nftables','iptables','openssh-server','ufw','firewalld','netfilter-persistent','iptables-persistent','systemd','docker.io','podman','fail2ban','tailscale'},'SERVICE_PACKAGE_REVIEW_REQUIRED')
        pinned=[n+'='+v[0] for n,v in sorted(plan.items())]
        need(parse_plan(apt_install(cfg,pinned,'simulate-online'),before)==plan,'APT_PLAN_DRIFT')
        apt_install(cfg,pinned,'fetch')
        files=package_files(root/'archives',plan)
        need(prep.host_platform()==platform and baseline(role)==(before,missing),'PACKAGE_BASELINE_DRIFT')
        m={'schema':1,'platform':platform.tag,'role':role,'baseline':fingerprint(before),'requested':missing,'plan':plan,'files':files}
        raw_manifest=canonical_json(m);pin=sha(raw_manifest)
        if previous is not None:
            need(legacy_marker(role,before,missing)==previous,'DEPENDENCY_RECOVERY_MARKER_DRIFT')
        package_locks_idle()
        # Publish only a complete verified bundle; do not overwrite existing paths.
        with tempfile.TemporaryDirectory(prefix='.kit-deps-build-',dir=dest.parent) as tmp:
            staged=Path(tmp)/'bundle';staged.mkdir(mode=0o700)
            for n,r in files.items():
                raw=safe_read(root/'archives'/n,MAX_DEB);need(sha(raw)==r['sha256'],'DEB_CHANGED');write_new(staged/n,raw)
            write_new(staged/'manifest.json',raw_manifest)
            verify_bundle(staged,pin,before,missing,role)
            need(baseline(role)==(before,missing),'PACKAGE_BASELINE_DRIFT')
            if previous is not None:need(legacy_marker(role,before,missing)==previous,'DEPENDENCY_RECOVERY_MARKER_DRIFT')
            else:need(not os.path.lexists(WORK),'DEPENDENCY_RECONCILE_REQUIRED')
            need(not os.path.lexists(dest),'BUNDLE_EXISTS')
            os.rename(staged,dest);sync_dir(dest.parent)
        return pin,len(files)


def package_locks_idle():
    # Advisory POSIX locks, no file creation or modification; APT re-acquires on apply.
    paths=('/var/lib/dpkg/lock-frontend','/var/lib/dpkg/lock')
    with contextlib.ExitStack() as stack:
        for path in paths:
            try:fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            except FileNotFoundError:
                # APT can create an absent lock file itself; never create/delete it here.
                need(not os.path.lexists(path),'PACKAGE_LOCK_UNTRUSTED')
                continue
            except OSError:raise Stop('PACKAGE_LOCK_UNTRUSTED') from None
            stack.callback(os.close,fd)
            st=os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0,'PACKAGE_LOCK_UNTRUSTED')
            try:fcntl.lockf(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise Stop('PACKAGE_MANAGER_BUSY') from None


def legacy_marker(role,before,missing):
    """Recognize the original RC1 marker; retain baseline and one-attempt policy."""
    prep.trusted_dir(WORK.parent);private_dir(WORK)
    need(set(p.name for p in WORK.iterdir())=={'status.json'},'DEPENDENCY_RECONCILE_REQUIRED')
    d=read_json(WORK/'status.json')
    need(isinstance(d,dict) and set(d)=={'schema','role','status','manifest_sha256','baseline','plan'} and d['schema']==1 and d['role']==role and d['status']=='APPLY_IN_PROGRESS','DEPENDENCY_RECONCILE_REQUIRED')
    need(bool(missing) and d['baseline']==fingerprint(before),'DEPENDENCY_BASELINE_CHANGED_REVIEW')
    need(isinstance(d['manifest_sha256'],str) and HEX.fullmatch(d['manifest_sha256']),'DEPENDENCY_RECOVERY_PIN_FORMAT')
    plan=d['plan']
    need(isinstance(plan,dict) and not set(plan)&set(before) and all(NAME.fullmatch(n) and isinstance(v,list) and len(v)==2 and isinstance(v[0],str) and VERSION.fullmatch(v[0]) and v[1] in ('amd64','all') for n,v in plan.items()),'DEPENDENCY_RECOVERY_PLAN_DRIFT')
    need(set(missing)<=set(plan),'DEPENDENCY_RECOVERY_PLAN_DRIFT')
    return d


def install_online(role,parent=Path('/root')):
    """Use a fresh verified closure; a missing or stale historical bundle is irrelevant.

    Recovery is limited to the known legacy marker and unchanged installed inventory.
    Before apply, the original marker is atomically retained inside the new journal.
    The new journal is not automatically replayable after an uncertain apply.
    """
    before,missing=baseline(role)
    need(bool(missing),'DEPENDENCIES_ALREADY_INSTALLED')
    previous=legacy_marker(role,before,missing) if os.path.lexists(WORK) else None
    package_locks_idle()
    parent=Path(parent).absolute();prep.trusted_dir(parent)
    if previous is not None:
        print('DEPENDENCY_RECOVERY: BASELINE_MATCH; FRESH_SIGNED_REPOSITORY_PLAN',flush=True)
        print('[OK] Состояние пакетов не изменилось. Формируем актуальный план зависимостей.',flush=True)
    else:
        print('[*] Подбираем недостающие зависимости из репозиториев ОС.',flush=True)
    # This directory belongs solely to this invocation; never delete older bundles.
    with tempfile.TemporaryDirectory(prefix='.kit-deps-online-',dir=parent) as tmp:
        root=Path(tmp)/'bundle'
        pin,_=build(role,root,previous=previous)
        if previous is not None:
            print('DEPENDENCY_RECOVERY: NEW_PLAN_VERIFIED; ONE_ATTEMPT',flush=True)
        return apply_bundle(role,root,pin,previous=previous)


def completed_state(role):
    if not os.path.lexists(WORK):return
    prep.trusted_dir(WORK.parent);private_dir(WORK)
    d=read_json(WORK/'status.json')
    need(isinstance(d,dict) and d.get('schema')==1 and d.get('role')==role and d.get('status')=='DEPENDENCIES_INSTALLED','DEPENDENCY_RECONCILE_REQUIRED')
    before,missing=baseline(role)
    need(not missing and d.get('installed')==fingerprint(before),'DEPENDENCY_BASELINE_CHANGED_REVIEW')

def apply_bundle(role,root,pin,*,previous=None):
    platform=prep.host_platform()
    before,missing=baseline(role);need(bool(missing),'DEPENDENCIES_ALREADY_INSTALLED')
    root=trusted_bundle(root);m=verify_bundle(root,pin,before,missing,role)
    # Only the verified legacy marker is recoverable; new uncertain attempts stop.
    prep.trusted_dir(WORK.parent)
    if previous is not None:need(legacy_marker(role,before,missing)==previous,'DEPENDENCY_RECOVERY_MARKER_DRIFT')
    else:need(not os.path.lexists(WORK),'DEPENDENCY_RECONCILE_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='kit07d-local-') as name:
        work=Path(name);work.chmod(0o755);cfg=apt_config(work,False)
        paths=[]
        for n,r in sorted(m['files'].items()):
            raw=safe_read(root/n,MAX_DEB);need(sha(raw)==r['sha256'],'DEB_CHANGED');p=work/n;write_new(p,raw,0o644);paths.append(p)
        need(parse_plan(apt_install(cfg,paths,'simulate-local'),before)==m['plan'],'OFFLINE_CLOSURE_DRIFT')
        need(prep.host_platform()==platform and baseline(role)==(before,missing),'PACKAGE_BASELINE_DRIFT')
        if previous is not None:need(legacy_marker(role,before,missing)==previous,'DEPENDENCY_RECOVERY_MARKER_DRIFT')
        else:need(not os.path.lexists(WORK),'DEPENDENCY_RECONCILE_REQUIRED')
        package_locks_idle()
        if previous is None:WORK.mkdir(mode=0o700);sync_dir(WORK.parent)
        status=WORK/'status.json'
        journal={'schema':1,'role':role,'status':'REPLAN_APPLY_IN_PROGRESS' if previous is not None else 'APPLY_IN_PROGRESS_V2','manifest_sha256':pin,'baseline':fingerprint(before),'plan':m['plan']}
        if previous is not None:journal['previous_attempt']=previous
        atomic_json(status,journal)
        try:
            apt_install(cfg,paths,'apply')
            after=installed();expected=dict(before)
            for n,(v,a) in m['plan'].items():expected[n]=[v,a,'ii ']
            need(after==expected,'PACKAGE_POSTCHECK_DRIFT')
            need(not command(['/usr/bin/dpkg','--audit']).strip(),'DPKG_DIRTY_AFTER_APPLY')
            need(prep.host_platform()==platform and baseline(role)==(after,[]),'POST_APT_PREFLIGHT')
            atomic_json(status,dict(journal,status='DEPENDENCIES_INSTALLED',installed=fingerprint(after)))
        except BaseException as e:
            code=str(e) if isinstance(e,Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
            print('DEPENDENCY_DETAIL:',code,flush=True)
            raise Stop('DEPENDENCY_APPLY_INCOMPLETE_REVIEW') from None
    return len(m['plan'])


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('deps-build','deps-apply','deps-online'));p.add_argument('--role',required=True,choices=('EDGE','EGRESS'));p.add_argument('--bundle',required=True,type=Path);p.add_argument('--manifest-sha256');a=p.parse_args()
    try:
        if a.mode=='deps-apply':
            n=apply_bundle(a.role,a.bundle,a.manifest_sha256);print('DEPENDENCIES_INSTALLED:',n)
        else:
            need(a.manifest_sha256 is None,'UNEXPECTED_MANIFEST_PIN');pin,n=build(a.role,a.bundle);print('DEPENDENCY_BUNDLE_VERIFIED:',n,'MANIFEST_SHA256:',pin,flush=True)
            if a.mode=='deps-online':print('DEPENDENCIES_INSTALLED:',apply_bundle(a.role,a.bundle,pin))
        return 0
    except BaseException as e:
        msg=str(e) if isinstance(e,Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('STOP: '+msg,file=sys.stderr);return 1
