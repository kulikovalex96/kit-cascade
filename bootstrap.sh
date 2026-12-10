#!/bin/bash
# KIT Cascade V1.0: reviewed, signed APT bootstrap; no Python prerequisite.
# Builder replaces PAYLOAD_LINE and PAYLOAD_SHA. Do not execute a download without outer verification.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root
unset APT_CONFIG BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME || true
umask 077
PAYLOAD_LINE=__PAYLOAD_LINE__
PAYLOAD_SHA=__PAYLOAD_SHA__
work='' release='' lock='' policy_owned=0 policy_sig=''
policy=/usr/sbin/policy-rc.d
intent=/var/lib/our-cascade-kit-bootstrap-incomplete
stop() {
    case "$1" in
        UNSUPPORTED_PLATFORM|UNSUPPORTED_ARCH|ARCH_UNSUPPORTED) printf 'Причина: неподдерживаемая ОС или архитектура. Используйте Ubuntu 24.04/26.04 amd64.\n' >&2;;
        SERVICE_CONFLICT|FIREWALL_COMPATIBILITY_REVIEW|EXISTING_FIREWALL_RULES|NATIVE_NFT_RULES_PRESENT|FIREWALL_BACKEND_UNSUPPORTED|FORWARDING_ENABLED|COEXISTENCE_REQUIRES_INSPECTION_TOOLS) printf 'Причина: сетевое окружение не удалось безопасно проверить. Не отключайте firewall, Tailscale или SSH. Используйте совместимый отдельный VPS либо передайте код ошибки разработчику.\n' >&2;;
        PRIVATE_PEER_FILE_REQUIRED|PEER_FILE_SIZE) printf 'Причина: отсутствует или небезопасен файл /root/peer-for-edge.json. Передайте его с установленного EGRESS по SFTP от root. Не публикуйте содержимое.\n' >&2;;
        EXISTING_KIT_OR_BOOTSTRAP_REVIEW|INSTALLATION_LOCKED_REVIEW|PEER_EXPORT_ALREADY_EXISTS) printf 'Причина: найдены следы установки или блокировка. Нужна проверка состояния; не удаляйте файлы и не повторяйте установку вслепую.\n' >&2;;
        DPKG_DIRTY|EXISTING_POLICY_RC_D_REVIEW_REQUIRED|BOOTSTRAP_APT_SIMULATION_FAILED|BOOTSTRAP_APPLY_INCOMPLETE_REVIEW) printf 'Причина: безопасное управление пакетами не подтверждено. Не запускайте принудительное исправление; нужна диагностика.\n' >&2;;
        RESOURCE_DISK_LOW|RESOURCE_MEMORY_LOW) printf 'Причина: недостаточно ресурсов для безопасной подготовки. Увеличьте ресурсы VPS или выберите другой VPS.\n' >&2;;
        *) :;;
    esac
    printf 'STOP: %s; RETAIN_ACTUAL_STATE; DO_NOT_REPLAY\n' "$1" >&2; exit 1
}
need() { local code=$1; shift; "$@" || stop "$code"; }
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ $policy_owned == 1 ]]; then
        if [[ -f $policy && ! -L $policy ]] && [[ $(stat -c '%d:%i:%u:%a:%h' "$policy") == "$policy_sig" ]] && cmp -s "$policy" "$work/policy-rc.d"; then
            rm -- "$policy" || rc=1
        else
            printf 'STOP: BOOTSTRAP_POLICY_RECONCILE_REQUIRED\n' >&2; rc=1
        fi
    fi
    if [[ -n $work && $work == /tmp/kit-bootstrap.* ]]; then rm -rf -- "$work" || rc=1; fi
    if [[ -n $release && $release == /root/kit-release.* ]]; then rm -rf -- "$release" || rc=1; fi
    if [[ -n $lock && $lock == /run/our-cascade-kit-bootstrap.lock ]]; then rmdir -- "$lock" || rc=1; fi
    exit "$rc"
}
# Only root-owned, non-symlink directories under trusted parents.
trusted_dir() { [[ -d $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
trusted_file() { [[ -f $1 && ! -L $1 && $(stat -c %u "$1") == 0 && $(stat -c %h "$1") == 1 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
platform() {
    local fields
    fields=$(awk -F= '
        $1=="ID" || $1=="VERSION_ID" || $1=="VERSION_CODENAME" {
            if (++seen[$1]!=1) exit 1
            v=substr($0,index($0,"=")+1); gsub(/^"|"$|^\047|\047$/, "",v); x[$1]=v
        }
        END {if (seen["ID"]!=1 || seen["VERSION_ID"]!=1) exit 1; print x["ID"] " " x["VERSION_ID"] " " x["VERSION_CODENAME"]}
    ' /etc/os-release) || stop OS_RELEASE_FORMAT
    read -r os_id version codename <<< "$fields"
    case "$os_id:$version" in
        ubuntu:24.04) suite=noble;; ubuntu:26.04) suite=resolute;;
        debian:12) suite=bookworm;; debian:13) suite=trixie;;
        *) stop UNSUPPORTED_PLATFORM;;
    esac
    [[ -z $codename || $codename == "$suite" ]] || stop OS_CODENAME_MISMATCH
    [[ $(uname -m) == x86_64 ]] || stop UNSUPPORTED_ARCH
    keyring=/usr/share/keyrings/$os_id-archive-keyring.gpg
    if [[ $os_id == ubuntu ]]; then keypkg=ubuntu-keyring; else keypkg=debian-archive-keyring; fi
}
package_installed() { local s; s=$(/usr/bin/dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) || return 1; [[ $s == 'ii ' || $s == 'hi ' ]]; }
inventory() {
    /usr/bin/dpkg-query -W -f='${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n' | awk -F '\t' '
        $4=="ii " || $4=="hi " {
            if ($1 !~ /^[a-z0-9][a-z0-9+.-]*$/ || $2 !~ /^(amd64|all)$/ || $3 !~ /^[0-9][a-zA-Z0-9.+:~\-]*$/ || seen[$1]++) exit 1
            print $1 "\t" $2 "\t" $3 "\t" $4
        }' | sort
}
# The simulation is a strict additions-only transaction. Unknown output forms STOP.
parse_plan() {
    awk -F ' ' '
        NR==FNR {installed[$1]=1; next}
        /^Remv |^Purg / {bad=1; next}
        /^Inst |^Conf / {
            name=$2; sub(/:amd64$/, "", name)
            if (name !~ /^[a-z0-9][a-z0-9+.-]*$/ || installed[name] || $3 !~ /^\([0-9][a-zA-Z0-9.+:~\-]*$/ || $NF !~ /^\[(amd64|all)\]\)$/) {bad=1; next}
            version=substr($3,2); arch=$NF; sub(/^\[/,"",arch); sub(/\]\)$/,"",arch)
            val=name "\t" arch "\t" version
            if ($1=="Inst") {if (name in a) bad=1; a[name]=val; count++}
            else {if (name in b) bad=1; b[name]=val}
        }
        /^[0-9]+ upgraded, [0-9]+ newly installed, [0-9]+ to remove and [0-9]+ not upgraded\.$/ {
            summaries++; if ($1!=0 || $6!=0) bad=1; reported=$3
        }
        END {
            if (bad || summaries!=1 || reported!=count || count<1) exit 1
            for(n in a) if (!(n in b) || a[n]!=b[n]) exit 1
            for(n in b) if (!(n in a)) exit 1
            for(n in a) print a[n]
        }' "$1" "$2" | sort
}
check_units() {
    local u output load active enabled unit
    for u in our-cascade-kit-xray our-cascade-kit-guard our-cascade-kit-traffic our-cascade-kit-checkpoint our-cascade-kit-checkpoint.timer ufw firewalld nftables netfilter-persistent iptables ip6tables docker podman kubelet fail2ban; do
        unit="$u.service"; [[ $u != *.timer ]] || unit="$u"
        output=$(/usr/bin/systemctl show "$unit" -p LoadState -p ActiveState -p UnitFileState) || stop UNIT_INSPECTION_FAILED
        load=$(awk -F= '$1=="LoadState"{print $2}' <<< "$output")
        active=$(awk -F= '$1=="ActiveState"{print $2}' <<< "$output")
        enabled=$(awk -F= '$1=="UnitFileState"{print $2}' <<< "$output")
        [[ $active == inactive || $active == failed ]] || { printf 'SERVICE_DETAIL: %s.service\n' "$u" >&2; stop SERVICE_CONFLICT; }
        case "$enabled" in ''|disabled|masked|not-found) ;; *) printf 'SERVICE_DETAIL: %s.service\n' "$u" >&2; stop SERVICE_CONFLICT;; esac
        if [[ $u == our-cascade-kit-* && $load != not-found ]]; then stop KIT_UNIT_CONFLICT; fi
    done
}
check_firewall_available() {
    local exe output
    # Coexistence is accepted only via the same complete Python verifier used
    # by dependency, prepare and live guard. No relaxation in a tool-poor host.
    if [[ -n $release && -x /usr/bin/python3 && -x /usr/sbin/nft && -x /usr/sbin/iptables && -x /usr/sbin/ip6tables && -x /usr/sbin/iptables-legacy-save && -x /usr/sbin/ip6tables-legacy-save ]]; then
        /usr/bin/python3 -I -B "$release/kit.pyz" check-firewall || stop FIREWALL_COMPATIBILITY_REVIEW
        return
    fi
    local ts
    ts=$(/usr/bin/systemctl show tailscaled.service -p ActiveState --value) || stop UNIT_INSPECTION_FAILED
    [[ $ts == inactive || $ts == failed ]] || stop COEXISTENCE_REQUIRES_INSPECTION_TOOLS
    for exe in iptables-save ip6tables-save iptables-legacy-save ip6tables-legacy-save; do
        if [[ -x /usr/sbin/$exe ]]; then
            output=$(/usr/sbin/"$exe") || stop FIREWALL_INSPECTION_FAILED
            # Only built-in ACCEPT chains and recognized empty tables.
            awk '
            /^#/ || /^$/ {next}
            /^\*(filter|nat|mangle|raw|security)$/ {if(t)exit 1;t=substr($0,2);next}
            /^COMMIT$/ {if(!t)exit 1;t="";next}
            /^:(INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING) ACCEPT \[[0-9]+:[0-9]+\]$/ {if(!t)exit 1;next}
            {exit 1}
            END {if(t)exit 1}' <<< "$output" || stop EXISTING_FIREWALL_RULES
        fi
    done
    if [[ -x /usr/sbin/nft ]]; then
        output=$(/usr/sbin/nft list ruleset) || stop FIREWALL_INSPECTION_FAILED
        [[ -z $output ]] || stop NATIVE_NFT_RULES_PRESENT
    fi
    for exe in iptables ip6tables; do
        if [[ -x /usr/sbin/$exe ]]; then
            output=$(/usr/sbin/"$exe" --version) || stop FIREWALL_INSPECTION_FAILED
            [[ $output == *'(nf_tables)'* ]] || stop FIREWALL_BACKEND_UNSUPPORTED
        fi
    done
    [[ $(cat /proc/sys/net/ipv4/ip_forward) == 0 && $(cat /proc/sys/net/ipv6/conf/all/forwarding) == 0 ]] || stop FORWARDING_ENABLED
}
clean_host() {
    local path audit arch foreign
    [[ -d /run/systemd/system && $(cat /proc/1/comm) == systemd ]] || stop SYSTEMD_REQUIRED
    arch=$(/usr/bin/dpkg --print-architecture) || stop DPKG_INSPECTION_FAILED
    foreign=$(/usr/bin/dpkg --print-foreign-architectures) || stop DPKG_INSPECTION_FAILED
    [[ $arch == amd64 && -z $foreign ]] || stop ARCH_UNSUPPORTED
    audit=$(/usr/bin/dpkg --audit) || stop DPKG_INSPECTION_FAILED
    [[ -z $audit ]] || stop DPKG_DIRTY
    for path in /opt/our-cascade-kit /etc/our-cascade-kit /var/lib/our-cascade-kit /var/lib/our-cascade-kit-stage /usr/local/sbin/cascade /usr/local/sbin/kit-traffic "$intent"; do
        [[ ! -e $path && ! -L $path ]] || stop EXISTING_KIT_OR_BOOTSTRAP_REVIEW
    done
    check_units
    check_firewall_available
}
make_apt_config() {
    local target=$1 sources=$2
    cat > "$target" <<EOF
Dir::Etc::parts "$work/empty";
Dir::Etc::main "$work/empty/none";
Dir::Etc::sourcelist "$sources";
Dir::Etc::sourceparts "$work/empty";
Dir::Etc::preferences "$work/empty/none";
Dir::Etc::preferencesparts "$work/empty";
Dir::Etc::trusted "$work/empty/none";
Dir::Etc::trustedparts "$work/empty";
Dir::State::lists "$work/lists";
Dir::Cache::archives "$work/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Get::AllowUnauthenticated "false";
APT::Get::AutomaticRemove "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::AllowWeakRepositories "false";
Acquire::Check-Valid-Until "true";
Acquire::Check-Date "true";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
APT::Update::Error-Mode "any";
Acquire::Languages "none";
Acquire::Retries "0";
Acquire::http::Pipeline-Depth "0";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
DPkg::Lock::Timeout "0";
EOF
}
apt_cmd() {
    local cfg=$1; shift
    env -i PATH="$PATH" HOME=/root LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l APT_CONFIG="$cfg" /usr/bin/apt-get "$@"
}
# No arbitrary new service packages. Inspect actual downloaded archive file lists as well.
plan_allowed() {
    local n a v
    while IFS=$'\t' read -r n a v; do
        case "$n" in
            apt|systemd|systemd-*|openssh-*|ufw|firewalld|netfilter-persistent|iptables-persistent|docker*|podman*|kubelet|fail2ban|tailscale|needrestart|ubuntu-keyring|debian-archive-keyring) return 1;;
        esac
    done < "$1"
}
collect_debs() {
    local p meta n a v entries
    shopt -s nullglob
    debs=("$work"/archives/*.deb)
    [[ ${#debs[@]} -gt 0 ]] || return 1
    : > "$work/debs.unsorted"
    for p in "${debs[@]}"; do
        trusted_file "$p" || return 1
        meta=$(/usr/bin/dpkg-deb -W --showformat='${Package}\t${Architecture}\t${Version}\n' "$p") || return 1
        IFS=$'\t' read -r n a v <<< "$meta"
        [[ $n =~ ^[a-z0-9][a-z0-9+.-]*$ && $a =~ ^(amd64|all)$ && $v =~ ^[0-9][a-zA-Z0-9.+:~\-]*$ ]] || return 1
        printf '%s\t%s\t%s\n' "$n" "$a" "$v" >> "$work/debs.unsorted"
        entries=$(/usr/bin/dpkg-deb --fsys-tarfile "$p" | tar -tf -) || return 1
        # nftables ships an optional disabled unit; no other package may introduce init services.
        if [[ $n != nftables ]] && grep -Eq '(^|/)(systemd/(system|user)/.*\.(service|socket|timer|path|target)|init\.d/[^/]+)$' <<< "$entries"; then return 1; fi
    done
    sort "$work/debs.unsorted" > "$work/debs.plan"
    cmp -s "$work/debs.plan" "$work/plan"
}
base_tools() {
    local exe
    for exe in /usr/bin/python3 /usr/sbin/ip /usr/bin/ss /usr/sbin/nft /usr/sbin/iptables /usr/sbin/ip6tables /usr/sbin/iptables-save /usr/sbin/ip6tables-save /usr/sbin/iptables-legacy-save /usr/sbin/ip6tables-legacy-save /usr/sbin/useradd /usr/sbin/runuser; do
        [[ -x $exe ]] || stop BOOTSTRAP_INSTALLED_TOOL_MISSING
    done
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || stop CA_CERTIFICATE_STORE_MISSING
    /usr/bin/python3 -I -B -c 'import ssl, json, zipfile, subprocess, hashlib, ctypes, fcntl; assert ssl.create_default_context().cert_store_stats()["x509_ca"] > 0' >/dev/null 2>&1 || stop PYTHON_OR_CA_RUNTIME_UNAVAILABLE
}
bootstrap() {
    local n a v scheme url security components cfg localcfg audit
    local -a missing=() pins=()
    clean_host
    for n in /var/lib /usr/sbin /run; do need UNTRUSTED_SYSTEM_DIRECTORY trusted_dir "$n"; done
    for n in python3 iproute2 iptables nftables ca-certificates passwd util-linux; do
        if ! package_installed "$n"; then missing+=("$n"); fi
    done
    for n in apt systemd "$keypkg"; do package_installed "$n" || stop TRUSTED_OS_BASE_REQUIRED; done
    need UNTRUSTED_ARCHIVE_KEYRING trusted_file "$keyring"
    if [[ ${#missing[@]} == 0 ]]; then
        base_tools
        printf 'BOOTSTRAP: ALL_BASE_PACKAGES_PRESENT\n'; return
    fi
    [[ ! -e /var/lib/our-cascade-kit-dependencies && ! -L /var/lib/our-cascade-kit-dependencies ]] || stop EXISTING_KIT_OR_BOOTSTRAP_REVIEW
    printf 'BOOTSTRAP_MISSING: %s\n' "${missing[*]}"
    # Never overwrite administrator policy. Safe refusal rather than bypass.
    [[ ! -e $policy && ! -L $policy ]] || stop EXISTING_POLICY_RC_D_REVIEW_REQUIRED
    work=$(mktemp -d /tmp/kit-bootstrap.XXXXXXXX)
    chmod 0755 "$work"
    mkdir -m 0755 "$work/lists" "$work/archives" "$work/empty"
    scheme=https
    if ! package_installed ca-certificates || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        scheme=http
        printf 'BOOTSTRAP_TRANSPORT: SIGNED_APT_HTTP_NO_CA; SIGNATURE_CHECKS_REQUIRED\n'
    fi
    if [[ $os_id == ubuntu ]]; then url="$scheme://archive.ubuntu.com/ubuntu"; security="$scheme://security.ubuntu.com/ubuntu"; components='main universe'; else url="$scheme://deb.debian.org/debian"; security="$scheme://deb.debian.org/debian-security"; components=main; fi
    printf 'deb [arch=amd64 signed-by=%s] %s %s %s\ndeb [arch=amd64 signed-by=%s] %s %s-updates %s\ndeb [arch=amd64 signed-by=%s] %s %s-security %s\n' "$keyring" "$url" "$suite" "$components" "$keyring" "$url" "$suite" "$components" "$keyring" "$security" "$suite" "$components" > "$work/sources.list"
    : > "$work/local.list"
    cfg=$work/apt.conf; localcfg=$work/local.conf
    make_apt_config "$cfg" "$work/sources.list"; make_apt_config "$localcfg" "$work/local.list"
    # Local APT uses entirely separate empty lists/cache; explicit local .deb files only.
    mkdir -m 0755 "$work/local-lists" "$work/local-archives"
    sed -i -e "s|$work/lists|$work/local-lists|g" -e "s|$work/archives|$work/local-archives|g" "$localcfg"
    chmod 0644 "$cfg" "$localcfg" "$work/sources.list" "$work/local.list"
    inventory > "$work/before" || stop PACKAGE_INVENTORY_FORMAT
    [[ -s $work/before ]] || stop EMPTY_PACKAGE_INVENTORY
    apt_cmd "$cfg" update > "$work/update.log" 2>&1 || stop BOOTSTRAP_APT_UPDATE_FAILED
    local -a opts=(--no-install-recommends --no-upgrade --no-remove)
    apt_cmd "$cfg" "${opts[@]}" -s install "${missing[@]}" > "$work/sim.log" 2>&1 || stop BOOTSTRAP_APT_SIMULATION_FAILED
    parse_plan "$work/before" "$work/sim.log" > "$work/plan" || stop BOOTSTRAP_APT_PLAN_UNSAFE
    need BOOTSTRAP_SERVICE_PACKAGE_REVIEW plan_allowed "$work/plan"
    for n in "${missing[@]}"; do awk -F '\t' -v n="$n" '$1==n{found=1} END{exit !found}' "$work/plan" || stop BOOTSTRAP_MISSING_NOT_PLANNED; done
    while IFS=$'\t' read -r n a v; do pins+=("$n=$v"); done < "$work/plan"
    apt_cmd "$cfg" "${opts[@]}" -s install "${pins[@]}" > "$work/pinned.log" 2>&1 || stop BOOTSTRAP_PINNED_PLAN_FAILED
    parse_plan "$work/before" "$work/pinned.log" > "$work/pinned.plan" || stop BOOTSTRAP_PINNED_PLAN_UNSAFE
    need BOOTSTRAP_PLAN_DRIFT cmp -s "$work/plan" "$work/pinned.plan"
    apt_cmd "$cfg" "${opts[@]}" --download-only -y install "${pins[@]}" > "$work/download.log" 2>&1 || stop BOOTSTRAP_APT_DOWNLOAD_FAILED
    need BOOTSTRAP_DEB_CLOSURE_OR_SERVICE_REVIEW collect_debs
    sha256sum "${debs[@]}" > "$work/deb.sha256"
    apt_cmd "$localcfg" "${opts[@]}" -s install "${debs[@]}" > "$work/local.log" 2>&1 || stop BOOTSTRAP_LOCAL_SIMULATION_FAILED
    parse_plan "$work/before" "$work/local.log" > "$work/local.plan" || stop BOOTSTRAP_LOCAL_PLAN_UNSAFE
    need BOOTSTRAP_LOCAL_PLAN_DRIFT cmp -s "$work/plan" "$work/local.plan"
    clean_host
    inventory > "$work/current" || stop PACKAGE_INVENTORY_FORMAT
    need BOOTSTRAP_BASELINE_DRIFT cmp -s "$work/before" "$work/current"
    need BOOTSTRAP_DEB_DRIFT sha256sum --status -c "$work/deb.sha256"
    # Durable intent survives an interrupted package operation; never blindly repeat.
    mkdir -m 0700 -- "$intent" || stop BOOTSTRAP_INTENT_EXISTS
    printf 'APPLY_IN_PROGRESS\n' > "$intent/status"
    cp -- "$work/plan" "$intent/plan"
    sync -f "$intent"
    printf '#!/bin/sh\nexit 101\n' > "$work/policy-rc.d"
    chmod 0755 "$work/policy-rc.d"
    # Atomic link from same-filesystem temporary path, no overwrite of existing policy.
    local guard_tmp
    guard_tmp=$(mktemp "${policy%/*}/.kit-policy.XXXXXXXX")
    printf '%s\n' "$guard_tmp" > "$intent/policy-temp"
    cat "$work/policy-rc.d" > "$guard_tmp"; chmod 0755 "$guard_tmp"
    if ! ln -- "$guard_tmp" "$policy"; then rm -- "$guard_tmp"; stop EXISTING_POLICY_RC_D_REVIEW_REQUIRED; fi
    rm -- "$guard_tmp"
    rm -- "$intent/policy-temp"
    policy_sig=$(stat -c '%d:%i:%u:%a:%h' "$policy"); policy_owned=1
    printf '%s\n' "$policy_sig" > "$intent/policy-identity"
    sync -f "$intent"
    printf 'BOOTSTRAP_APPLY: %s package additions; no upgrades/removals\n' "${#pins[@]}"
    if ! apt_cmd "$localcfg" "${opts[@]}" -y install "${debs[@]}" > "$work/apply.log" 2>&1; then
        cp -- "$work/apply.log" "$intent/apply.log"; stop BOOTSTRAP_APPLY_INCOMPLETE_REVIEW
    fi
    inventory > "$work/after" || stop PACKAGE_INVENTORY_FORMAT
    { cat "$work/before"; awk -F '\t' '{print $0 "\tii "}' "$work/plan"; } | sort > "$work/expected"
    need BOOTSTRAP_PACKAGE_POSTCHECK_DRIFT cmp -s "$work/after" "$work/expected"
    audit=$(/usr/bin/dpkg --audit) || stop DPKG_INSPECTION_FAILED
    [[ -z $audit ]] || stop DPKG_DIRTY_AFTER_APPLY
    check_units; check_firewall_available
    for n in "${missing[@]}"; do package_installed "$n" || stop BOOTSTRAP_PACKAGE_STILL_MISSING; done
    base_tools
    [[ -f $policy && ! -L $policy && $(stat -c '%d:%i:%u:%a:%h' "$policy") == "$policy_sig" ]] && cmp -s "$policy" "$work/policy-rc.d" || stop BOOTSTRAP_POLICY_RECONCILE_REQUIRED
    rm -- "$policy"; policy_owned=0
    rm -- "$intent/status" "$intent/plan" "$intent/policy-identity"
    rmdir -- "$intent"
    sync -f /var/lib
    printf 'BOOTSTRAP: BASE_PACKAGES_INSTALLED_AND_VERIFIED\n'
}
ipv4_syntax() {
    local a b c d n
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$1"
    for n in "$a" "$b" "$c" "$d"; do
        [[ $n == 0 || $n != 0* ]] && (( 10#$n <= 255 )) || return 1
    done
}
public_ipv4_syntax() {
    local a b c d
    ipv4_syntax "$1" || return 1
    IFS=. read -r a b c d <<< "$1"
    # Conservative public-address check before any package work. Python checks
    # the complete ipaddress classification again before forming a request.
    (( a > 0 && a < 224 && a != 10 && a != 127 )) || return 1
    if (( (a == 100 && b >= 64 && b <= 127) || (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 192 && b == 0 && (c == 0 || c == 2)) || (a == 192 && b == 88 && c == 99) || (a == 198 && (b == 18 || b == 19)) || (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) )); then return 1; fi
    return 0
}
prompt_addresses() {
    local label value
    local -a vals=()
    for label in EGRESS EDGE; do
        while :; do
            printf 'Публичный IPv4 %s: ' "$label" >&2
            IFS= read -r value || stop INPUT_CANCELLED
            if public_ipv4_syntax "$value"; then
                if [[ $label == EDGE && $value == "${vals[0]}" ]]; then
                    printf 'Адреса двух VPS должны различаться.\n' >&2
                    continue
                fi
                vals+=("$value");break
            fi
            printf 'Введите публичный IPv4 в формате 1.2.3.4.\n' >&2
        done
    done
    interactive_ips=("${vals[@]}")
}
parse_user_args() {
    local mode=${1:-} action n
    local smart=0
    if [[ $# == 0 ]]; then
        smart=1
        while :; do
            printf 'KIT Cascade V1.0\n1. Установить EGRESS\n2. Установить EDGE\n0. Выход\nВыберите действие: ' >/dev/tty || stop INTERACTIVE_TTY_REQUIRED
            IFS= read -r action </dev/tty || stop INPUT_CANCELLED
            case "$action" in
                1) set -- egress; break;; 2) set -- edge; break;;
                0) exit 0;; *) printf 'Выберите 1, 2 или 0.\n' >/dev/tty;;
            esac
        done
        mode=$1
    fi
    case "$mode" in
        package-check) [[ $# == 1 ]] || stop ARGUMENTS; args=(package-check);;
        port-listen-egress|port-connect-egress)
            if [[ $# == 1 ]]; then
                local -a interactive_ips=()
                prompt_addresses </dev/tty 2>/dev/tty || stop INTERACTIVE_TTY_REQUIRED
                set -- "$mode" "${interactive_ips[@]}"
            fi
            [[ $# == 3 && $2 != "$3" ]] || stop EGRESS_IPV4_ARGUMENTS
            need EGRESS_IPV4_ARGUMENTS public_ipv4_syntax "$2"
            need EDGE_IPV4_ARGUMENTS public_ipv4_syntax "$3"
            args=("$@");;
        port-listen-edge)
            if [[ $# == 1 ]]; then
                local value
                while :; do
                    printf 'Публичный IPv4 EDGE: ' >/dev/tty || stop INTERACTIVE_TTY_REQUIRED
                    IFS= read -r value </dev/tty || stop INPUT_CANCELLED
                    if public_ipv4_syntax "$value"; then break; fi
                    printf 'Введите публичный IPv4 в формате 1.2.3.4.\n' >/dev/tty
                done
                set -- "$mode" "$value"
            fi
            [[ $# == 2 ]] || stop ARGUMENTS
            need EDGE_IPV4_ARGUMENTS public_ipv4_syntax "$2"
            args=("$@");;
        check-egress|egress)
            if [[ $# == 1 ]]; then
                local -a interactive_ips=()
                prompt_addresses </dev/tty 2>/dev/tty || stop INTERACTIVE_TTY_REQUIRED
                set -- "$mode" "${interactive_ips[@]}"
            fi
            [[ ( $# == 3 || $# == 5 ) && $2 != "$3" ]] || stop EGRESS_IPV4_ARGUMENTS
            need EGRESS_IPV4_ARGUMENTS public_ipv4_syntax "$2"
            need EDGE_IPV4_ARGUMENTS public_ipv4_syntax "$3"
            action=guided; [[ $mode == check-egress ]] && action=check-guided
            args=("$action" --role EGRESS --address "$2" --peer-address "$3")
            if [[ $# == 5 ]]; then
                for n in "$4" "$5"; do [[ $n =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$n <= 65535 )) || stop PORT_ARGUMENTS; done
                args+=(--listen-port "$4" --peer-port "$5")
            fi;;
        check-edge|edge)
            [[ $# == 1 ]] || stop ARGUMENTS
            action=guided; [[ $mode == check-edge ]] && action=check-guided
            args=("$action" --role EDGE);;
        *) printf 'Usage: bash FILE [egress [EGRESS_IPV4 EDGE_IPV4 [EGRESS_PORT EDGE_PORT]] | edge | check-egress [EGRESS_IPV4 EDGE_IPV4 [EGRESS_PORT EDGE_PORT]] | check-edge | port-listen-egress | port-connect-egress | port-listen-edge | package-check]\n'; return 2;;
    esac
    if [[ $smart == 1 ]]; then args+=(--smart); fi
}
check_resources() {
    local avail total dir
    total=$(awk '/^MemTotal:|^SwapTotal:/{n+=$2} END{print n+0}' /proc/meminfo)
    [[ $total =~ ^[0-9]+$ ]] && (( total >= 524288 )) || stop RESOURCE_MEMORY_LOW
    for dir in /root /tmp /var/lib /opt; do
        avail=$(df -Pk "$dir" | awk 'NR==2{print $4}')
        [[ $avail =~ ^[0-9]+$ ]] && (( avail >= 524288 )) || stop RESOURCE_DISK_LOW
    done
    printf '[OK] Ресурсы: RAM + swap и свободное место соответствуют минимальному порогу подготовки.\n'
}
existing_hint() {
    local p
    for p in /opt/our-cascade-kit /etc/our-cascade-kit /var/lib/our-cascade-kit /var/lib/our-cascade-kit-stage /usr/local/sbin/cascade /usr/local/sbin/kit-traffic /etc/systemd/system/our-cascade-kit-{guard,traffic,xray,checkpoint}.service /etc/systemd/system/our-cascade-kit-checkpoint.timer; do
        if [[ -e $p || -L $p ]]; then return 0; fi
    done
    return 1
}
choose_entry_args() {
    if [[ $# == 0 ]] && { existing_hint || [[ -e /root/KIT-Cascade-backup.json || -L /root/KIT-Cascade-backup.json ]]; }; then
        args=(existing)
    else
        parse_user_args "$@"
    fi
}
main() {
    local self=$1; shift
    if [[ $# == 0 ]]; then exec >/dev/tty 2>&1 || stop INTERACTIVE_TTY_REQUIRED; fi
    [[ $EUID == 0 ]] || stop ROOT_REQUIRED
    need UNTRUSTED_ROOT_HOME trusted_dir /root
    (( (8#$(stat -c %a /root) & 077) == 0 )) || stop ROOT_HOME_NOT_PRIVATE
    need UNTRUSTED_RELEASE_FILE trusted_file "$self"
    local -a args=()
    choose_entry_args "$@"
    release=$(mktemp -d /root/kit-release.XXXXXXXX)
    trap cleanup EXIT
    trap 'stop INTERRUPTED_REVIEW_REQUIRED' HUP INT TERM
    tail -n +"$PAYLOAD_LINE" -- "$self" > "$release/kit.pyz"
    need EMBEDDED_PAYLOAD_PIN bash -c 'printf "%s  %s\n" "$1" "$2" | sha256sum --status -c -' _ "$PAYLOAD_SHA" "$release/kit.pyz"
    if [[ ${args[0]} == package-check ]]; then
        printf 'EMBEDDED_PAYLOAD_SHA256: MATCH\n'
        if [[ -x /usr/bin/python3 ]]; then /usr/bin/python3 -I -B "$release/kit.pyz" package-check; else printf 'PYTHON_ABSENT: EMBEDDED_HASH_ONLY; NO_INSTALLATION\n'; fi
        return
    fi
    [[ $self == /root/* && ${self%/*} == /root && $(realpath -- "$self") == "$self" ]] || stop RELEASE_MUST_BE_IN_ROOT
    platform
    for n in /usr/bin/apt-get /usr/bin/dpkg /usr/bin/dpkg-query /usr/bin/dpkg-deb /usr/bin/systemctl; do [[ -x $n ]] || stop TRUSTED_OS_BASE_REQUIRED; done
    if [[ ${args[0]} == check-guided || ${args[0]} == port-* ]]; then
        [[ -x /usr/bin/python3 ]] || stop CHECK_REQUIRES_EXISTING_PYTHON
        /usr/bin/python3 -I -B "$release/kit.pyz" "${args[@]}"
        return
    fi
    # Guard the entire installation against concurrent invocations, including Python path.
    mkdir -m 0700 /run/our-cascade-kit-bootstrap.lock || stop INSTALLATION_LOCKED_REVIEW
    lock=/run/our-cascade-kit-bootstrap.lock
    [[ ! -e /var/lib/our-cascade-kit-cleanup-incomplete && ! -L /var/lib/our-cascade-kit-cleanup-incomplete ]] || stop CLEANUP_INCOMPLETE_REVIEW
    if [[ ${args[0]} == existing ]]; then
        [[ -x /usr/bin/python3 ]] || stop CHECK_REQUIRES_EXISTING_PYTHON
        /usr/bin/python3 -I -B "$release/kit.pyz" existing
        return
    fi
    if [[ ${args[2]} == EDGE ]]; then
        need PRIVATE_PEER_FILE_REQUIRED trusted_file /root/peer-for-edge.json
        [[ $(stat -c %s /root/peer-for-edge.json) -gt 0 && $(stat -c %s /root/peer-for-edge.json) -le 65536 ]] || stop PEER_FILE_SIZE
        # Root-only transfer artifact, normalize mode after ownership/type check.
        chmod 0600 /root/peer-for-edge.json
    else
        if [[ -e /root/peer-for-edge.json || -L /root/peer-for-edge.json ]]; then
            [[ ${args[-1]} == --smart ]] || stop PEER_EXPORT_ALREADY_EXISTS
            need PEER_EXPORT_ALREADY_EXISTS trusted_file /root/peer-for-edge.json
            [[ -x /usr/bin/python3 ]] || stop PEER_EXPORT_ALREADY_EXISTS
            # Existing file is validated in Python before changes in guided install.
            # Bootstrap may not modify packages before the stale peer is validated.
            /usr/bin/python3 -I -B "$release/kit.pyz" check-stale-peer || stop PEER_EXPORT_ALREADY_EXISTS
        fi
    fi
    if [[ ${args[-1]} == --smart ]]; then
        printf '[1/4] Проверка ОС, ресурсов, окружения и базовых зависимостей...\n'
        check_resources
    fi
    bootstrap
    [[ -x /usr/bin/python3 ]] || stop PYTHON_BOOTSTRAP_FAILED
    /usr/bin/python3 -I -B "$release/kit.pyz" "${args[@]}"
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$0" "$@"; exit $?; fi
