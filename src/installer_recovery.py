"""08C-RC3: inspect a known installed KIT and safely re-export its peer.
No reinstall, daemon changes, package changes, firewall writes or key rotation.
Only the accepted sequential 08C state is recognized; unknown/partial apply stops.
"""
import dataclasses
import json
import os
import re
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path

import installer_apply as apply
import installer_prepare as prep
import installer_acceptance as acceptance
import live_runtime as live
from cascade_model import Local, Peer
from deployment import NodeSpec
from local_state import private_dir, read_json, sync_dir, atomic_json
from profile_journal import Journal, decode

PEER = Path('/root/peer-for-edge.json')
ACCEPTED = 'LOCAL_ACCEPTANCE_PASS_EXTERNAL_UNTESTED'
ACTIVE = 'LOCAL_ACTIVE_DATA_PLANE_UNTESTED'


def trusted_private_dir(path):
    prep.trusted_dir(path)
    private_dir(path)


def peer_bytes(path):
    """Validate exactly the bytes to be archived; no secret output."""
    raw = prep.safe_read(path, 65536, private=True)
    d, _ = prep.read_peer_transfer(path)
    prep.need(json.loads(raw) == d and prep.safe_read(path, 65536, private=True) == raw,
              'PEER_EXPORT_INPUT_CHANGED')
    return raw


def durable_new(path, raw):
    """Atomic publication without overwriting an existing file."""
    fd, tmp = tempfile.mkstemp(prefix='.kit-peer-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.link(tmp, path, follow_symlinks=False)
        os.unlink(tmp)
        sync_dir(path.parent)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)


def publish_peer(path, envelope):
    """Trusted root operator, serialized by installer lock. Preserve old valid JSON.
    Invalid/untrusted inputs are never overwritten. Backup retained at mode 0600.
    """
    trusted_private_dir(path.parent)
    raw = prep.canonical_json(envelope)
    if not os.path.lexists(path):
        durable_new(path, raw)
        return 'CREATED'
    old = peer_bytes(path)
    if json.loads(old) == envelope:
        return 'UNCHANGED'
    backups = path.parent / '.kit-peer-export-backups'
    if not os.path.lexists(backups):
        backups.mkdir(mode=0o700)
        sync_dir(backups.parent)
    trusted_private_dir(backups)
    backup = backups / (prep.sha(old) + '.json')
    if not os.path.lexists(backup): durable_new(backup, old)
    prep.need(prep.safe_read(backup, 65536, private=True) == old, 'PEER_BACKUP_DRIFT')
    # Do not replace until the private backup is durable and current input unchanged.
    prep.need(peer_bytes(path) == old, 'PEER_EXPORT_INPUT_CHANGED')
    atomic_json(path, envelope)
    return 'REPLACED_BACKUP_RETAINED'


def installed_pins(s, manifest, *, private_dns=True):
    """Known installed paths only; do not trust arbitrary paths in runtime.json."""
    pins = {str(apply.ROOT/n): manifest['files']['components/'+n] for n in prep.ASSETS}
    for n in apply.SOURCES:
        p = n + '.py'
        pins[str(apply.ROOT/'lib'/p)] = prep.sha(prep.safe_read(apply.SRC/p, 1024*1024))
    pins.update({str(apply.CONF/'guard.py'): prep.sha(apply.wrapper('live_guard','main')),
                 str(apply.ENTRY): prep.sha(apply.wrapper('live_runtime','main')),
                 str(apply.TOOL): prep.sha(apply.wrapper('live_runtime','traffic_main')),
                 str(apply.SYS/apply.GUARD): prep.sha(apply.GUARD_UNIT),
                 str(apply.SYS/apply.TRAFFIC): prep.sha(apply.TRAFFIC_UNIT),
                 str(apply.SYS/apply.CHECKPOINT): prep.sha(apply.CHECKPOINT_UNIT),
                 str(apply.SYS/apply.TIMER): prep.sha(apply.TIMER_UNIT),
                 str(apply.SYS/apply.UNIT): prep.sha(apply.unit(s,private_dns=private_dns))})
    if s.role=='EGRESS' and private_dns:
        from service_dns import NAME, RESOLVER
        pins[str(apply.ROOT/NAME)]=prep.sha(RESOLVER)
    return pins


def inspect(*, allow_legacy=False, upgrade_in_progress=False, source_pins=None, boot_only=False):
    """Local verification only, without invoking installed Python or applying firewall."""
    for p in (apply.ROOT, apply.SYS, apply.ENTRY.parent): prep.trusted_dir(p)
    for p in (apply.ROOT/'lib', apply.CONF, apply.STATE, prep.STAGE, prep.STAGE/'private'):
        trusted_private_dir(p)
    prep.need(upgrade_in_progress or not os.path.lexists(apply.STATE/'dns-upgrade-incomplete.json'), 'DNS_UPGRADE_INCOMPLETE_REVIEW')
    m = prep.verify_stage(prep.STAGE)
    original = NodeSpec(**m['spec'])
    s = NodeSpec(**read_json(apply.STATE/'node.json'))
    # The stage is a historical immutable install receipt. Only the narrowly
    # allowed peer endpoint (EDGE) or address/bind mode (EGRESS) can change.
    if s.role == 'EDGE':
        expected_spec=dataclasses.replace(original,peer_address=s.peer_address,peer_port=s.peer_port,peer_iface=s.peer_iface)
    else:
        expected_spec=dataclasses.replace(original,address=s.address,bind_ipv4=s.bind_ipv4,managed_ipv4=s.managed_ipv4)
    prep.need(s==expected_spec,'EXISTING_NODE_DRIFT')
    st = read_json(apply.STATUS)
    gate = 'TARGET_ONLY_EDGE_PENDING' if s.role == 'EGRESS' else 'AUTHENTICATED_PEER_HTTPS_PASS'
    prep.need(st.get('schema') == 1 and st.get('activation_mode') == 'SEQUENTIAL_V1' and st.get('peer_gate') == gate
              and st.get('status') in (ACCEPTED, ACTIVE), 'EXISTING_INSTALL_STATUS_REVIEW')
    prep.need(s.role == 'EGRESS' or st['status'] == ACCEPTED, 'EDGE_ACCEPTANCE_INCOMPLETE_REVIEW')
    rec = read_json(apply.REC)
    expected_pins = installed_pins(s,m)
    if source_pins is not None:
        expected_pins.update({str(apply.ROOT/'lib'/name):pin for name,pin in source_pins.items()})
    prep.need(rec.get('schema') == 1 and rec.get('role') == s.role and rec.get('status') == 'READY'
              and (rec.get('artifacts') == expected_pins or (allow_legacy and s.role=='EGRESS' and rec.get('artifacts') == installed_pins(s,m,private_dns=False))), 'EXISTING_RELEASE_PINS_MISMATCH')
    prep.need({p.name for p in (apply.ROOT/'lib').iterdir()} == {n+'.py' for n in apply.SOURCES}, 'EXISTING_LIB_SET_REVIEW')
    prep.need(not os.path.lexists(apply.STATE/'peer-change.json'),'PEER_CHANGE_INCOMPLETE')
    prep.need((live.boot_check() if boot_only else live.verify()) == s, 'EXISTING_NODE_DRIFT')
    if s.role == 'EGRESS':
        stage = read_json(prep.STAGE/'private/egress-state.json')
        d = read_json(apply.STATE/'egress-state.json')
        prep.need(d.get('schema')==1 and set(d)==set(stage),'EGRESS_STATE_DRIFT')
        local=Local(**d['local']); initial=Local(**stage['local'])
        prep.need(d==dict(stage,local=dataclasses.asdict(dataclasses.replace(initial,address=s.address))),'EGRESS_STATE_DRIFT')
        peer=Peer(local.address,local.port,local.server_name,local.password,local.short_id,d['credential'])
        original_peer=Peer(initial.address,initial.port,initial.server_name,initial.password,initial.short_id,stage['credential'])
        raw=prep.safe_read(prep.STAGE/'private/peer-for-edge.json',65536,private=True)
        prep.need(json.loads(raw)==dataclasses.asdict(original_peer) and prep.sha(raw)==m['files']['private/peer-for-edge.json'],'PEER_EXPORT_DRIFT')
        prep.need((peer.address,peer.port,peer.server_name)==(s.address,s.listen_port,s.target_host),'PEER_EXPORT_DRIFT')
        envelope={'schema':1,'edge_address':s.peer_address,'edge_port':s.peer_port,'peer':dataclasses.asdict(peer)}
    else:
        saved=decode(Journal(prep.STAGE/'private').load()['current'])
        doc=Journal(apply.STATE).load();prep.need(doc['pending'] is None,'PROFILE_PENDING')
        current=decode(doc['current'])
        prep.need(saved.local==current.local,'EDGE_MODEL_DRIFT')
        prep.need((current.peer.address,current.peer.port,current.peer.server_name)==(s.peer_address,s.peer_port,s.target_host),'EDGE_MODEL_DRIFT')
        envelope=None
    # Independently derive active config from active state, not a stage pin that
    # is intentionally historical after maintenance.
    from peer_change import model_config
    state=read_json(apply.STATE/('egress-state.json' if s.role=='EGRESS' else 'profile-state.json'))
    expected=prep.canonical_json(model_config(s,state))
    prep.need(prep.sha(expected)==rec['config_sha256'] and prep.safe_read(apply.CONF/'config.json',4*1024*1024,private=True)==expected,'EXISTING_CONFIG_PIN_DRIFT')
    return s, st, envelope


def prove_egress(s, status, envelope):
    # Unlike initial automatic_accept, never stop/disable a previously active node.
    acceptance.egress()
    new_s, new_status, new_envelope = inspect()
    prep.need((s,status,envelope) == (new_s,new_status,new_envelope), 'EXISTING_STATE_CHANGED')
    if status['status'] == ACTIVE:
        atomic_json(apply.STATUS, dict(status, status=ACCEPTED))


def ask(prompt):
    with open('/dev/tty','r',encoding='utf-8') as tty:
        print(prompt,end='',flush=True)
        value=tty.readline()
        prep.need(bool(value),'INPUT_CANCELLED')
        return value.strip()


def choice(role, *, legacy_dns=False):
    if legacy_dns:
        print('Обнаружена прежняя версия DNS EGRESS.\n4. Обновить DNS EGRESS (кратковременный перезапуск Xray)\n0. Выход',flush=True)
        options={'0','4'}
    elif role=='EGRESS':
        print('KIT Cascade | EGRESS\n1. Проверить работоспособность\n2. Изменить IPv4\n3. Экспортировать параметры подключения\n4. Резервное копирование\n5. Восстановление\n0. Выход',flush=True)
        options={'0','1','2','3','4','5'}
    else:
        print('KIT Cascade | EDGE\n1. Проверить работоспособность\n2. Заменить EGRESS\n3. Резервное копирование\n4. Восстановление\n0. Выход',flush=True)
        options={'0','1','2','3','4'}
    for _ in range(2):
        value=ask('Выберите действие: ')
        if value in options:return value
        print('Выберите указанный вариант.',flush=True)
    raise prep.Stop('INPUT_CANCELLED')


class ConflictReview(prep.Stop):
    """Only a pre-action local inspection failed; no replay of a failed mutation."""


def menu():
    from peer_change import marker,rollback,replace_peer,change_ipv4
    prep.need(os.geteuid()==0,'ROOT_REQUIRED')
    prep.need(not os.path.lexists('/var/lib/our-cascade-kit-bootstrap-incomplete'),'BOOTSTRAP_INCOMPLETE_REVIEW')
    if not any(os.path.lexists(q) for q in (apply.ROOT,apply.CONF,apply.STATE,prep.STAGE,apply.ENTRY,apply.TOOL,*[apply.SYS/u for u in prep.UNITS])):
        from portable_backup import restore_menu
        print('KIT не установлен.\n1. Восстановить KIT из /root/KIT-Cascade-backup.json\n0. Выход',flush=True)
        if ask('Выберите действие: ')=='1':restore_menu()
        return
    if not (prep.STAGE.is_dir() and (apply.STATE/'node.json').is_file()):
        raise ConflictReview('EXISTING_PARTIAL_INSTALL_REVIEW')
    trusted_private_dir(prep.STAGE);trusted_private_dir(apply.STATE)
    with apply.stage_lock():
        try:spec=NodeSpec(**read_json(apply.STATE/'node.json'))
        except (RuntimeError, ValueError, TypeError, KeyError, OSError):
            raise ConflictReview('EXISTING_NODE_REVIEW') from None
        with (Journal(apply.STATE).lock() if spec.role=='EDGE' else nullcontext()):
            if os.path.lexists(marker()):
                print('Обнаружена незавершённая замена. Не запускайте её повторно.\n1. Восстановить предыдущую конфигурацию\n0. Выход',flush=True)
                if ask('Выберите действие: ')=='1':rollback()
                return
            from version_upgrade import identify, marker as update_marker, upgrade as version_upgrade, rollback as version_rollback, OLD
            if os.path.lexists(update_marker()):
                print('Обнаружено незавершённое обновление KIT.\n1. Восстановить прежнюю версию (при необходимости запустить KIT Xray)\n0. Выход',flush=True)
                if ask('Выберите действие: ')=='1':version_rollback(spec, recover_start=True)
                return
            try:
                version=identify(spec)
                if version=='09-RC1':inspect(source_pins=OLD)
                else:s,status,envelope=inspect(allow_legacy=True)
            except (RuntimeError,ValueError,TypeError,KeyError,OSError) as exc:
                raise ConflictReview(str(exc) if isinstance(exc,prep.Stop) else 'EXISTING_INSPECTION_REVIEW') from None
            if version=='09-RC1':
                print('Обнаружен KIT 09-RC1.\n1. Обновить до KIT Cascade V1.0 с сохранением данных\n0. Выход',flush=True)
                if ask('Выберите действие: ')=='1':version_upgrade(spec)
                return
            from service_dns import NAME
            legacy_dns=s.role=='EGRESS' and str(apply.ROOT/NAME) not in read_json(apply.REC)['artifacts']
            if legacy_dns:
                if choice(s.role,legacy_dns=True)=='4':
                    from dns_upgrade import upgrade
                    upgrade(s,status,envelope)
                return
            print(f'Обнаружен установленный {s.role}. Служба Xray и локальная защита проверены.',flush=True)
            action=choice(s.role)
            if action=='0':return
            prep.need(inspect()==(s,status,envelope),'EXISTING_STATE_CHANGED')
            if action==('3' if s.role=='EDGE' else '4'):
                from portable_backup import create
                create(s);return
            if action==('4' if s.role=='EDGE' else '5'):
                from portable_backup import INPUT
                print('Прямое восстановление поверх действующего KIT запрещено. Сначала требуется отдельная согласованная очистка; новые профили могут исчезнуть, отозванные — снова активироваться.',flush=True)
                if not os.path.lexists(INPUT):
                    print('Для восстановления загрузите актуальную копию в /root/KIT-Cascade-backup.json и повторите выбор.',flush=True);return
                return 'RESTORE_CLEANUP'
            if action=='2':
                prep.need(status['status']==ACCEPTED,'LOCAL_ACCEPTANCE_REQUIRED')
                if s.role=='EDGE':
                    print('Передайте новый /root/peer-for-edge.json. Старый EGRESS может быть недоступен. Клиентские ссылки сохраняются.',flush=True)
                    if ask('Подтвердите переключение KIT (YES): ')=='YES':replace_peer(s,PEER)
                else:
                    address=ask('Новый выделенный публичный IPv4: ')
                    if not address:return
                    from installer_guided import public_ipv4
                    from extra_ipv4 import location
                    public_ipv4(address)
                    if address==s.address:
                        print('RESULT: IPV4_ALREADY_CURRENT; NO_CHANGES',flush=True);return
                    ns=dataclasses.replace(s,address=address,bind_ipv4=True,managed_ipv4=False)
                    managed=location(ns) is None
                    if managed:
                        print('IPv4 ещё не настроен в ОС. Поддерживается только дополнительный маршрутизируемый провайдером /32 на существующем интерфейсе, без изменения шлюза. Проверьте это в панели/инструкции провайдера.',flush=True)
                        if ask('Подтверждаете выделение и маршрутизацию /32 (YES): ')!='YES':return
                    if ask('Кратковременно остановить только KIT Xray и сменить адрес (YES): ')=='YES':change_ipv4(s,address,managed,PEER)
                return
            if s.role=='EGRESS' and (action=='1' or status['status']==ACTIVE):
                prove_egress(s,status,envelope)
            if action=='1':
                print('RESULT: EXISTING_KIT_LOCAL_CHECK_PASS; EXTERNAL_CONNECTIVITY_NOT_TESTED',flush=True);return
            prep.need(action=='3' and s.role=='EGRESS','EXISTING_ACTION')
            s2,status2,envelope2=inspect()
            prep.need(s2==s and envelope2==envelope and status2['status']==ACCEPTED,'EGRESS_ACCEPTANCE_REQUIRED')
            result=publish_peer(PEER,envelope)
            print('PEER_EXPORT:',result,flush=True)
            if result=='REPLACED_BACKUP_RETAINED':print('Прежний отличающийся JSON сохранён в /root/.kit-peer-export-backups/ (0600).',flush=True)
            print('Передайте /root/peer-for-edge.json на EDGE по SFTP от root. Не публикуйте содержимое.',flush=True)
            print('RESULT: EGRESS_PEER_EXPORT_READY; EXTERNAL_CONNECTIVITY_NOT_TESTED',flush=True)


def main():
    try:
        from conflict_recovery import menu as conflict_menu, quarantine, INTENT
        prep.need(not os.path.lexists(INTENT),'CLEANUP_INCOMPLETE_REVIEW')
        try:result=menu()
        except ConflictReview as exc:
            print('Причина: '+(str(exc) if re.fullmatch(r'[A-Z0-9_]{1,100}',str(exc)) else 'EXISTING_INSPECTION_REVIEW'),flush=True);conflict_menu();return 0
        if result=='RESTORE_CLEANUP':quarantine(require_backup=True)
        return 0
    except BaseException as e:
        code = str(e) if isinstance(e,(prep.Stop,ValueError,RuntimeError)) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else type(e).__name__
        print('Состояние не подтверждено. Не удаляйте файлы, не меняйте firewall и не переустанавливайте KIT вслепую. Передайте код разработчику.',file=sys.stderr,flush=True)
        print('STOP: '+code+'; RETAIN_ACTUAL_STATE; DO_NOT_REPLAY',file=sys.stderr,flush=True)
        return 1


def check_stale_peer():
    try:
        peer_bytes(PEER)
        print('PEER_EXPORT_EXISTING_VALID; REPLACE_ONLY_AFTER_ACCEPTANCE',flush=True)
        return 0
    except Exception:
        print('STOP: UNTRUSTED_EXISTING_PEER; DO_NOT_OVERWRITE',file=sys.stderr,flush=True)
        return 1
