"""07F-R1 sequential private candidate. One independent invocation per dedicated VPS.
No automatic firewall-manager migration, reboot, SSH changes or uncertain replay.
"""
import argparse
import dataclasses
import json
import ipaddress
import os
import re
import sys
import tempfile
from pathlib import Path

import installer_prepare as prep
import installer_dependencies as deps
import installer_request as request
import installer_apply as apply
import installer_acceptance as acceptance

ROOT = Path(__file__).absolute().parent.parent
PEER = Path('/root/peer-for-edge.json')
TARGET = 'deb.debian.org'


def host_check(role):
    prep.need(os.geteuid() == 0, 'ROOT_REQUIRED')
    platform = prep.host_platform()
    inventory = deps.installed()
    missing = sorted((deps.BOOTSTRAP | {platform.keyring_package}) - set(inventory))
    print('PLATFORM:', platform.tag, 'TIER:', platform.tier, flush=True)
    if missing:
        print('MISSING_BOOTSTRAP:', ' '.join(missing), flush=True)
        raise prep.Stop('BOOTSTRAP_REVIEW_REQUIRED')
    _, needed = deps.baseline(role)
    print('HOST_BASELINE: COMPATIBILITY_CHECKED; MISSING_APPLICATION_PACKAGES:', ' '.join(needed) or 'NONE', flush=True)
    return needed


def public_ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
        prep.need(ip.is_global and not ip.is_multicast and str(ip) == value, 'PUBLIC_IPV4_REQUIRED')
    except ValueError:
        raise prep.Stop('PUBLIC_IPV4_REQUIRED') from None
    return value


def make_request(args):
    local, peer = public_ipv4(args.address), public_ipv4(args.peer_address)
    req, decision = request.make_request(args.role, local, peer, args.peer_port, args.listen_port, TARGET, args.traffic_interface)
    if decision['decision'] != 'LOCAL_CANDIDATE':
        print('PORT_REVIEW_REQUIRED:', decision['port'], flush=True)
        raise prep.Stop('COORDINATE_BOTH_PORTS_BEFORE_INSTALL')
    return req


def check_input(args):
    prep.need(args.mode in ('online', 'offline'), 'ACQUISITION_MODE')
    prep.need(args.mode != 'online' or (args.bundle is None and args.manifest_sha256 is None), 'UNEXPECTED_OFFLINE_BUNDLE')
    prep.need((args.bundle is None) == (args.manifest_sha256 is None), 'OFFLINE_BUNDLE_AND_PIN_REQUIRED')
    if args.manifest_sha256 is not None:
        prep.need(bool(deps.HEX.fullmatch(args.manifest_sha256)), 'MANIFEST_PIN_FORMAT')



def dependencies(args, needed):
    if not needed:
        prep.need(args.bundle is None, 'UNNEEDED_OFFLINE_BUNDLE')
        deps.completed_state(args.role)
        return
    if args.mode == 'offline':
        prep.need(args.bundle is not None, 'OFFLINE_BUNDLE_REQUIRED')
        deps.apply_bundle(args.role, args.bundle, args.manifest_sha256)
    else:
        deps.install_online(args.role)
    prep.need(not host_check(args.role), 'DEPENDENCIES_STILL_MISSING')


def configure_args(args):
    if args.role == 'EGRESS':
        prep.need(args.address is not None and args.peer_address is not None,'EGRESS_ADDRESSES_REQUIRED')
        if os.path.lexists(PEER):
            prep.need(getattr(args,'smart',False),'PEER_EXPORT_ALREADY_EXISTS')
            from installer_recovery import peer_bytes
            peer_bytes(PEER)
        args.listen_port=443 if args.listen_port is None else args.listen_port
        args.peer_port=443 if args.peer_port is None else args.peer_port
    else:
        d,peer=prep.read_peer_transfer(PEER)
        prep.need(peer.server_name==TARGET,'PEER_TARGET_MISMATCH')
        expected={'address':d['edge_address'],'peer_address':peer.address,'listen_port':d['edge_port'],'peer_port':peer.port}
        for k,v in expected.items():
            prep.need(getattr(args,k) in (None,v),'PEER_ARGUMENT_MISMATCH')
            setattr(args,k,v)
    return args


def export_peer(req, *, smart=False):
    manifest=prep.verify_stage(prep.STAGE)
    raw=prep.safe_read(prep.STAGE/'private/peer-for-edge.json',65536,private=True)
    prep.need(prep.sha(raw)==manifest['files']['private/peer-for-edge.json'],'PEER_EXPORT_PIN')
    peer=prep.Peer(**json.loads(raw))
    prep.need((peer.address,peer.port,peer.server_name)==(req.address,req.listen_port,req.target_host),'PEER_EXPORT_DRIFT')
    prep.trusted_dir(PEER.parent)
    envelope={'schema':1,'edge_address':req.peer_address,'edge_port':req.peer_port,'peer':dataclasses.asdict(peer)}
    if smart:
        from installer_recovery import publish_peer
        print('PEER_EXPORT:',publish_peer(PEER,envelope),flush=True)
    else:
        prep.write_new(PEER,prep.canonical_json(envelope))
    print('EGRESS установлен. Файл подключения:',PEER,flush=True)
    print('SFTP: скачайте файл и передайте на EDGE по тому же пути (0600, root).',flush=True)
    print('SCP: на своём компьютере, если root SSH уже разрешён вашим администратором:',flush=True)
    print(f'scp -p root@{req.address}:{PEER} ./peer-for-edge.json',flush=True)
    print(f'scp -p ./peer-for-edge.json root@{req.peer_address}:{PEER}',flush=True)
    print('Для другого SSH-пользователя используйте существующий доверенный доступ и sudo; не меняйте SSH. Не отправляйте JSON в чат или по публичной ссылке.',flush=True)


def automatic_accept(role):
    try:
        (acceptance.egress if role=='EGRESS' else acceptance.edge)()
    except BaseException as e:
        code=str(e) if isinstance(e,prep.Stop) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('ACCEPTANCE_DETAIL:',code,flush=True)
        if code.startswith('EGRESS_PRIVATE_DNS') or code.startswith('EGRESS_DNS_'):
            print('Проверка отдельного DNS EGRESS не пройдена. Системный DNS и firewall не меняйте. Сохраните код ошибки.',flush=True)
        # Installed by this invocation only. Keep guard and evidence; no blind rollback.
        try:
            status=apply.read_json(apply.STATUS)
            prep.need(status.get('status')=='LOCAL_ACTIVE_DATA_PLANE_UNTESTED','ACCEPTANCE_STATE')
            apply.sysctl('stop',apply.UNIT)
            apply.sysctl('disable',apply.UNIT)
            prep.need(apply.listen_free(apply.NodeSpec(**apply.prep.verify_stage(prep.STAGE)['spec'])),'ACCEPTANCE_PORT_NOT_FREE')
            apply.atomic_json(apply.STATUS,dict(status,status='LOCAL_ACCEPTANCE_FAILED_STOPPED_REVIEW'))
        except BaseException:
            raise prep.Stop('LOCAL_ACCEPTANCE_FAILED_STOP_UNCERTAIN_REVIEW') from None
        raise prep.Stop('LOCAL_ACCEPTANCE_FAILED_STOPPED_REVIEW') from None
    status=apply.read_json(apply.STATUS)
    prep.need(status.get('status')=='LOCAL_ACTIVE_DATA_PLANE_UNTESTED','ACCEPTANCE_STATE')
    apply.atomic_json(apply.STATUS,dict(status,status='LOCAL_ACCEPTANCE_PASS_EXTERNAL_UNTESTED'))


def smart_choice(prompt, allowed):
    # Interactive questions are limited to safe, pre-stage decisions.
    with open('/dev/tty','r',encoding='utf-8') as tty:
        print(prompt,flush=True)
        for _ in range(2):
            answer=tty.readline()
            if not answer:raise prep.Stop('INPUT_CANCELLED')
            answer=answer.strip()
            if answer in allowed:return answer
            print('Выберите один из указанных вариантов.',flush=True)
    raise prep.Stop('INPUT_CANCELLED')


def smart_request(args):
    local,peer=public_ipv4(args.address),public_ipv4(args.peer_address)
    for attempt in range(2):
        req,decision=request.make_request(args.role,local,peer,args.peer_port,args.listen_port,TARGET,args.traffic_interface)
        if decision['decision']=='LOCAL_CANDIDATE':
            print(f'[OK] TCP {req.listen_port} свободен локально; внешняя доступность ещё не подтверждена.',flush=True)
            return req
        print(f'[!] TCP {args.listen_port} занят или недоступен локально. Чужие службы не изменяются.',flush=True)
        if attempt:break
        suggested=decision['port']
        options={'1','0'}
        message='1. Повторить проверку после устранения причины\n0. Выход'
        if suggested is not None:
            options.add('2');message+=f'\n2. Использовать предложенный TCP {suggested} (проверьте правила в панели провайдера)'
        choice=smart_choice(message,options)
        if choice=='0':raise prep.Stop('INPUT_CANCELLED')
        if choice=='2':args.listen_port=suggested
    raise prep.Stop('PORT_REVIEW_REQUIRED')


def smart_peer_file(args,req):
    # EGRESS's edge_port is metadata, not its ingress ACL. Only the local EDGE
    # listener can be overridden. Never rewrite the original private envelope.
    d,peer=prep.read_peer_transfer(PEER)
    prep.need(d['edge_address']==req.address and (peer.address,peer.port,peer.server_name)==(req.peer_address,req.peer_port,req.target_host),'PEER_REQUEST_MISMATCH')
    if d['edge_port']==req.listen_port:return PEER
    p=ROOT/'peer-local-port.json'
    prep.write_new(p,prep.canonical_json(dict(d,edge_port=req.listen_port)))
    return p


def smart_network_gate(req,archive,peer_path):
    # Before permanent stage creation. Keep existing pre-apply network gate too.
    for attempt in range(2):
        try:
            if req.role=='EGRESS':
                apply.target_control(req.bind_uid(prep.candidate_uid()))
            else:
                peer=prep.load_peer(peer_path,req)
                assets=prep.asset_bytes(prep.safe_read(archive,prep.MAX_ARCHIVE_BYTES))
                with tempfile.TemporaryDirectory(prefix='.kit-network-',dir=ROOT) as temp:
                    root=Path(temp)
                    prep.materialize(root,req,prep.candidate_uid(),assets,peer)
                    acceptance.peer_before_apply(root)
            print('[OK] Сетевая проверка до создания постоянной конфигурации пройдена.',flush=True)
            return
        except (prep.Stop, OSError) as exc:
            code=str(exc) if isinstance(exc,prep.Stop) else type(exc).__name__
            # Retry only defined network failures, never unknown state or client ownership.
            if code not in {'AUTHENTICATED_PEER_HTTPS_FAILED','TARGET_H2_NOT_PROVEN','COMMAND_FAILED_CURL','CURL_OUTPUT','gaierror','TimeoutError'}:raise
            print('NETWORK_DETAIL:',code,flush=True)
            print('Проверьте соединение и правила сетевого firewall в панели провайдера. Тайм-аут не доказывает блокировку.',flush=True)
            if attempt or smart_choice('1. Повторить сетевую проверку\n0. Выход',{'1','0'})=='0':
                raise prep.Stop('NETWORK_REVIEW_REQUIRED') from None


def smart_explain(code):
    if code.startswith(('FOREIGN_','TAILSCALE_','FIREWALL_','NFT_','LEGACY_','FORWARDING_','PEER_UID_ROUTE','EGRESS_UID_ROUTE')):
        return 'Сетевая конфигурация не подтверждена как безопасная. Не отключайте firewall, Tailscale или SSH. Передайте код и FIREWALL_DETAIL разработчику либо используйте отдельный совместимый VPS.'
    if code.startswith(('PEER_ROUTE','TRAFFIC_INTERFACE','EGRESS_UID_ROUTE')):
        return 'Маршрут между узлами или интерфейс учёта не определён безопасно. Проверьте конфигурацию сети в панели провайдера; не меняйте маршруты наугад.'
    if code.startswith(('PEER_','UNSAFE_PRIVATE_INPUT')):
        return 'Проверьте передачу приватного JSON с EGRESS, его принадлежность root и права 0600. Не публикуйте содержимое.'
    if code=='PACKAGE_MANAGER_BUSY':return 'Другая операция APT или dpkg ещё выполняется. Дождитесь её штатного завершения; не удаляйте файлы блокировки и не прерывайте процессы.'
    if code in ('DEPENDENCY_BASELINE_CHANGED_REVIEW','PACKAGE_BASELINE_DRIFT','DPKG_DIRTY'):return 'Состояние пакетов изменилось или не завершена другая операция. Автоматическое продолжение небезопасно. Нужна проверка состояния APT/dpkg; не запускайте принудительное исправление.'
    if code in ('DEPENDENCY_RECONCILE_REQUIRED','DEPENDENCY_APPLY_INCOMPLETE_REVIEW'):return 'Обнаружена неопределённая или уже повторявшаяся установка пакетов. Сохраните вывод APT_DETAIL и DEPENDENCY_DETAIL. Не удаляйте маркер и не повторяйте применение вслепую.'
    if code.startswith(('DEPENDENCY_','PACKAGE_LOCK_','LOCAL_APT_','OFFLINE_CLOSURE_','APT_','DEB_','BUNDLE_')) or code=='SERVICE_PACKAGE_REVIEW_REQUIRED':
        return 'Не удалось безопасно подготовить или установить зависимости. Сохраните код ошибки и APT_DETAIL, если он выведен. При сетевой ошибке проверьте доступ к репозиториям ОС; при конфликте пакетов нужна диагностика. Не обновляйте и не удаляйте пакеты наугад.'
    if code.startswith(('PORT_','PREFLIGHT_NOT_READY')):
        return 'Проверьте занятость порта. Не останавливайте чужие службы автоматически.'
    if code=='NETWORK_REVIEW_REQUIRED':return 'Связь не подтверждена. Проверьте сетевые правила провайдера и адреса. Постоянная конфигурация не создана; возможны установленные зависимости. Нужна оценка состояния перед новым запуском.'
    if code=='INPUT_CANCELLED':return 'Операция отменена. Если зависимости уже были установлены, они сохранены; не удаляйте их без проверки.'
    return 'Нужна проверка фактического состояния. Не повторяйте установку вслепую. Передайте код ошибки разработчику.'

def guided(args):
    check_input(args)
    prep.need(os.geteuid()==0,'ROOT_REQUIRED')
    configure_args(args)
    needed = host_check(args.role)
    smart=getattr(args,'smart',False)
    if smart:print('[2/4] Выбор порта и проверка совместимости...',flush=True)
    req = smart_request(args) if smart else make_request(args)
    archive = ROOT / 'payload' / 'Xray-linux-64.zip'
    prep.asset_bytes(prep.safe_read(archive, prep.MAX_ARCHIVE_BYTES))
    print('XRAY_ARCHIVE_PIN: MATCH', flush=True)
    peer_path=None
    if args.role == 'EDGE':
        peer_path=smart_peer_file(args,req) if smart else PEER
        prep.load_peer(peer_path, req)
    verify_request(req)
    dependencies(args, needed)
    report = prep.preflight(req)
    prep.need(report.get('prepare_ready') is True, 'PREFLIGHT_NOT_READY')
    if smart:
        print('[3/4] Проверка сетевого соединения...',flush=True)
        smart_network_gate(req,archive,peer_path)
        print('[4/4] Установка и автоматическая приёмка...',flush=True)
    result = prep.prepare(req, archive, peer_path)
    prep.need(result.get('status') == 'PREPARED_NOT_ACTIVATED', 'PREPARE_NOT_READY')
    print('PREPARED_NOT_ACTIVATED', flush=True)
    apply.apply(sequential=True)
    automatic_accept(args.role)
    if args.role == 'EGRESS':
        if smart:export_peer(req,smart=True)
        else:export_peer(req)
        print('RESULT: EGRESS_LOCAL_READY; EDGE_NOT_YET_INSTALLED',flush=True)
    else:
        print('EDGE установлен. Для управления профилями: cascade',flush=True)
        print('RESULT: EDGE_LOCAL_CASCADE_ACCEPTANCE_PASS',flush=True)

def verify_request(req):
    from firewall_coexist import observe,check_route,syntax_check
    mode,_,_=observe();s=req.bind_uid(prep.candidate_uid())
    check_route(s);syntax_check(s)
    print('HOST_MODE:',mode,flush=True)
    print('NFT_CHECK: PASS; NO_RULES_APPLIED',flush=True)


def check_guided(args):
    check_input(args);prep.need(os.geteuid()==0,'ROOT_REQUIRED')
    configure_args(args)
    needed=host_check(args.role)
    req=make_request(args)
    verify_request(req)
    print('DEPENDENCIES_MISSING:', ' '.join(needed) or 'NONE',flush=True)
    print('RESULT: READ_ONLY_COMPATIBILITY_CHECK_COMPLETE; INSTALLATION_NOT_PERFORMED',flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check-host', help='read-only dedicated host baseline')
    check.add_argument('--role', required=True, choices=('EDGE', 'EGRESS'))
    sub.add_parser('check-firewall', help='read-only firewall inspection')
    def add_guide(name):
        return sub.add_parser(name)
    guide = add_guide('guided')
    checkguide = add_guide('check-guided')
    for guide in (guide,checkguide):
        guide.add_argument('--smart',action='store_true',help=argparse.SUPPRESS)
        guide.add_argument('--role', required=True, choices=('EDGE', 'EGRESS'))
        guide.add_argument('--address')
        guide.add_argument('--peer-address')
        guide.add_argument('--listen-port', type=int)
        guide.add_argument('--peer-port', type=int)
        guide.add_argument('--traffic-interface')
        guide.add_argument('--mode', choices=('online', 'offline'), default='online')
        guide.add_argument('--bundle', type=Path)
        guide.add_argument('--manifest-sha256')
    args = parser.parse_args()
    try:
        if args.command == 'check-firewall':
            from firewall_coexist import observe
            mode,_,_=observe();print('FIREWALL_MODE:',mode,flush=True)
        elif args.command == 'check-guided':
            check_guided(args)
        elif args.command == 'check-host':
            host_check(args.role)
            print('RESULT: READ_ONLY_HOST_CHECK_COMPLETE; PORT_AND_REACHABILITY_NOT_TESTED')
        else:
            guided(args)
        return 0
    except BaseException as e:
        code = str(e) if isinstance(e, (prep.Stop, ValueError)) and re.fullmatch(r'[A-Z0-9_]{1,100}', str(e)) else type(e).__name__
        if getattr(args,'smart',False):print(smart_explain(code),file=sys.stderr,flush=True)
        print('STOP: ' + code + '; RETAIN_ACTUAL_STATE; DO_NOT_REPLAY', file=sys.stderr, flush=True)
        return 1
