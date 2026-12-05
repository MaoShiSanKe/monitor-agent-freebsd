#!/bin/sh
# Installs and supervises the FreeBSD agent with installer-owned state.
set +x
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
LC_ALL=C
export PATH LC_ALL

program=monitor-agent-freebsd
service=monitor_agent_freebsd
boot_var=${service}_enable
boot_restore=no
account=monagent
releases=https://github.com/MaoShiSanKe/monitor-agent-freebsd/releases
owner_stamp='monitor-agent-freebsd managed v1'
rc_stamp='# Managed by monitor-agent-freebsd install.sh'
case $- in *s*) streamed=yes ;; *) streamed=no ;; esac

usage() {
    cat <<'EOF'
Usage:
  sh install.sh [install] [--user|--system] [--server URL]
    [--token TOKEN | --token-file FILE | --register KEY | --register-key-file FILE]
    [--name NAME]
    [--iface LIST] [--interval SECONDS] [--insecure|--secure] [--no-start]
    [--binary FILE [--sha256 HEX] | --version vX.Y.Z]
  sh install.sh upgrade [--user|--system] [--iface LIST] [--interval SECONDS]
    [--binary FILE [--sha256 HEX] | --version vX.Y.Z]
  sh install.sh start|stop|status|uninstall [--user|--system]

Requires FreeBSD with file-descriptor locking in lockf(1) (14.2+ on branch 14).
Mode defaults to user for non-root and system for root. A normal install or
upgrade starts the agent and enables boot startup in system mode. System
uninstall disables boot startup. User mode uses an optional manual boot entry.
When piping the script to sh -s --, use --token or --register. The first
install downloads the local service controller from the same release.
Use --upgrade or --uninstall as aliases for the corresponding actions.
With a local script, FILE=- reads one credential from stdin.
Install reruns and upgrades keep settings you omit. Use --iface '' to clear
the interface list.
Without --binary, fetch the GitHub release and verify its SHA-256 manifest.
Use --no-start on a first install to stage a handover without enabling boot startup.
EOF
}

warn() { printf '%s: %s\n' "$program" "$*" >&2; }
die() { warn "$@"; exit 1; }

parse_options() {
    case "$1" in
        install|upgrade|start|stop|status|uninstall) action=$1; shift ;;
        --upgrade|--uninstall) action=${1#--}; shift ;;
        --*) action=install ;;
        *) die 'Choose an action; see --help.' ;;
    esac
    mode= source_binary= version= expected_hash= server_arg=
    token_arg= token_file= key_arg= key_file=
    iface_arg= iface_given=no interval_arg= insecure_arg= node_name= start_now=yes
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --user|--system)
                [ -z "$mode" ] || die 'Choose one mode.'
                mode=${1#--}
                shift
                continue
                ;;
        esac
        case "$action:$1" in
            install:--insecure) insecure_arg=1; shift; continue ;;
            install:--secure) insecure_arg=0; shift; continue ;;
            install:--no-start) start_now=no; shift; continue ;;
            install:--server|install:--token|install:--token-file|install:--register|install:--register-key-file|\
                install:--name|install:--iface|install:--interval|\
                install:--binary|install:--version|install:--sha256|upgrade:--binary|upgrade:--version|upgrade:--sha256|\
                upgrade:--iface|upgrade:--interval)
                [ "$#" -ge 2 ] || die "$1 requires a value."
                [ -n "$2" ] || [ "$1" = --iface ] || die "$1 requires a nonempty value."
                ;;
            *) die 'Unsupported option for this action; see --help.' ;;
        esac
        case "$1" in
            --token|--token-file|--register|--register-key-file)
                [ -z "$token_arg$token_file$key_arg$key_file" ] || die 'Choose one credential source.'
                ;;
        esac
        case "$1" in
            --server) server_arg=$2 ;;
            --token) token_arg=$2 ;;
            --token-file) token_file=$2 ;;
            --register) key_arg=$2 ;;
            --register-key-file) key_file=$2 ;;
            --name) node_name=$2 ;;
            --iface) iface_arg=$2; iface_given=yes ;;
            --interval) interval_arg=$2 ;;
            --binary) source_binary=$2 ;;
            --version) version=$2 ;;
            --sha256) expected_hash=$2 ;;
        esac
        shift 2
    done
    if [ -n "$token_arg$key_arg" ]; then
        valid_credential "${token_arg:-$key_arg}" || die 'The credential is not a valid bearer token.'
    fi
    if [ "$streamed" = yes ] && [ "$token_file$key_file" = - ]; then
        die 'The shell stdin is already reading the installer. Use --token, --register, or a credential file.'
    fi
    [ -z "$node_name" ] || [ -n "$key_arg$key_file" ] || die '--name requires --register or --register-key-file.'
    case "$node_name" in *[[:cntrl:]]*) die 'The node name contains a control character.' ;; esac
    [ "${#node_name}" -le 256 ] || die 'The node name exceeds 256 bytes.'
    [ -z "$expected_hash" ] || [ -n "$source_binary" ] || die '--sha256 requires --binary.'
    release_url=$releases/latest/download
    if [ -n "$version" ]; then
        [ -z "$source_binary" ] || die 'Choose a local binary or a release version.'
        case "$version" in *[!v0-9.]*) die 'Use a release tag such as v1.3.0.' ;; esac
        printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die 'Use a release tag such as v1.3.0.'
        release_url=$releases/download/$version
    fi
    if [ -n "$expected_hash" ]; then
        valid_hash "$expected_hash" || die 'Expected a 64-character SHA-256 digest.'
        expected_hash=$(printf '%s' "$expected_hash" | tr '[:upper:]' '[:lower:]')
    fi
}

valid_hash() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9A-Fa-f]*) return 1 ;; esac
}

valid_credential() {
    [ "${#1}" -le 512 ] || return 1
    case "$1" in ''|*[!A-Za-z0-9._~+/=-]*) return 1 ;; esac
}

read_credential_line() {
    credential=
    IFS= read -r credential || [ -n "$credential" ] || die 'The credential input is empty.'
    if IFS= read -r extra || [ -n "$extra" ]; then
        die 'Provide exactly one credential line.'
    fi
    valid_credential "$credential" || die 'The credential is not a valid bearer token.'
}

read_credential() {
    if [ "$1" = - ]; then
        read_credential_line
    else
        [ -f "$1" ] && [ -r "$1" ] || die 'The credential file is not readable.'
        read_credential_line < "$1"
    fi
}

loopback_host() {
    case "$1" in
        localhost|'[::1]') return 0 ;;
        127.*)
            printf '%s\n' "$1" | awk -F. '
                NF != 4 { exit 1 }
                { for (i = 2; i <= 4; i++)
                    if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1 }
            '
            ;;
        *) return 1 ;;
    esac
}

normalize_server() {
    [ "${#1}" -le 2048 ] || return 1
    case "$1" in ''|*[![:graph:]]*|*@*|*\?*|*\#*|*\\*) return 1 ;; esac
    case "$1" in
        *://*) scheme=$(printf '%s' "${1%%://*}" | tr '[:upper:]' '[:lower:]'); address=${1#*://} ;;
        *) scheme=https; [ "$2" != 1 ] || scheme=http; address=$1 ;;
    esac
    case "$scheme" in
        https|wss) scheme=https; default_port=443 ;;
        http|ws) scheme=http; default_port=80 ;;
        *) return 1 ;;
    esac
    authority=$(printf '%s' "${address%%/*}" | tr '[:upper:]' '[:lower:]')
    case "$authority" in
        \[*\]*)
            literal=${authority#\[}
            literal=${literal%%\]*}
            case "$literal" in *[!0-9a-f.:]*) return 1 ;; *:*) ;; *) return 1 ;; esac
            host="[$literal]"
            ;;
        *)
            host=${authority%%:*}
            case "$host" in ''|*[!a-z0-9._-]*) return 1 ;; esac
            ;;
    esac
    case "${authority#"$host"}" in
        '') port= ;;
        :*)
            port=${authority#"$host:"}
            case "$port" in ''|*[!0-9]*) return 1 ;; esac
            [ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
            while [ "${port#0}" != "$port" ]; do port=${port#0}; done
            if [ "$port" = "$default_port" ]; then port=; else port=:$port; fi
            ;;
        *) return 1 ;;
    esac
    if [ "$scheme" = http ] && [ "$2" != 1 ]; then loopback_host "$host" || return 1; fi
    url_path=${address#"${address%%/*}"}
    printf '%s\n' "$url_path" | grep -Eq '^(/[A-Za-z0-9._~%+/-]*)?$' || return 1
    while [ "${url_path%/}" != "$url_path" ]; do url_path=${url_path%/}; done
    printf '%s://%s%s%s\n' "$scheme" "$host" "$port" "$url_path"
}

validate_settings() {
    case "$insecure" in 0|1) ;; *) die 'Invalid insecure setting.' ;; esac
    server=$(normalize_server "$server" "$insecure") ||
        die 'Invalid hub URL. Use an HTTPS URL or add --insecure for a plaintext remote hub.'
    case ",$iface," in *[!A-Za-z0-9._,-]*|*,-,*|*,--*) die 'Invalid interface list.' ;; esac
    case "$interval" in ''|*[!0-9]*) die 'The interval must be an integer from 1 to 3600.' ;; esac
    [ "${#interval}" -le 4 ] && [ "$interval" -ge 1 ] && [ "$interval" -le 3600 ] ||
        die 'The interval must be an integer from 1 to 3600.'
}

exists() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }

owned_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -f %u "$1")" = "$uid" ]
}

private_file() {
    regular "$1" && [ "$(stat -f %u "$1")" = "$uid" ] && [ "$(stat -f %Lp "$1")" = 600 ]
}

open_managed_dir() {
    if ! exists "$1"; then
        mkdir -p "${1%/*}"
        if mkdir -m "$2" "$1"; then printf '%s\n' "$owner_stamp" > "$1/.managed"; fi
    fi
    owned_dir "$1" && [ "$(stat -f %Lp "$1")" = "$2" ] && regular "$1/.managed" &&
        [ "$(cat "$1/.managed")" = "$owner_stamp" ] || die "Cannot use unmanaged directory: $1"
}

read_setting() {
    IFS= read -r line || die 'Incomplete managed settings.'
    case "$line" in "$1="*) value=${line#*=} ;; *) die 'Unrecognized managed settings format.' ;; esac
}

end_of_settings() {
    if IFS= read -r extra || [ -n "$extra" ]; then die 'Unexpected data in managed settings.'; fi
}

load_settings() {
    owned_dir "$config/$1" && private_file "$config/$1/settings" || die 'Managed settings are missing or unsafe.'
    {
        read_setting server; server=$value
        read_setting token; token=$value
        read_setting iface; iface=$value
        read_setting interval; interval=$value
        read_setting insecure; insecure=$value
        end_of_settings
    } < "$config/$1/settings"
    validate_settings
    valid_credential "$token" || die 'Invalid token in managed settings.'
}

load_current() {
    current=
    if exists "$current_file"; then
        private_file "$current_file" || die 'Unsafe current release pointer.'
        current=$(cat "$current_file")
        case "$current" in
            generation.*) case "${current#generation.}" in ''|*[!A-Za-z0-9]*) die 'Invalid current release pointer.' ;; esac ;;
            *) die 'Invalid current release pointer.' ;;
        esac
        owned_dir "$base/$current" && owned_dir "$config/$current" || die 'The current release directory is missing or unsafe.'
    fi
}

select_paths() {
    [ "$(uname -s)" = FreeBSD ] || die 'This installer requires FreeBSD.'
    uid=$(id -u)
    if [ -z "$mode" ]; then
        if [ "$uid" = 0 ]; then mode=system; else mode=user; fi
    fi
    case "$mode" in
        system)
            [ "$uid" = 0 ] || die 'System mode requires root.'
            base=/usr/local/libexec/monitor-agent-freebsd
            config=/usr/local/etc/monitor-agent-freebsd
            rc=/usr/local/etc/rc.d/monitor_agent_freebsd
            base_mode=755
            ;;
        user)
            [ "$uid" != 0 ] || die 'Run user mode as the unprivileged agent user.'
            case "${HOME:-}" in /*) ;; *) die 'User mode requires an absolute HOME.' ;; esac
            case "$HOME" in *[[:cntrl:]]*) die 'HOME contains a control character.' ;; esac
            base=${HOME%/}/.local/share/monitor-agent-freebsd
            config=$base
            base_mode=700
            ;;
    esac
    current_file=$config/current
    pending=$config/registration.pending
    parent_pidfile=$config/supervisor.pid
    child_pidfile=$config/child.pid
    log=$config/agent.log
    lock=$config/installer.lock
    controller=$base/install.sh
    title_pattern="daemon: $service\[[0-9]+\]"
}

archive() {
    if exists "$1"; then
        shelf=${2:-$config}/_trash
        if ! exists "$shelf"; then mkdir "$shelf" || return 1; fi
        owned_dir "$shelf" && [ "$(stat -f %Lp "$shelf")" = 700 ] || return 1
        archived=$(mktemp -d "$shelf/item.XXXXXXXX") || return 1
        mv "$1" "$archived/" || return 1
    fi
}

archive_generation() {
    if [ "$base" != "$config" ]; then archive "$base/$1" "$base" || return 1; fi
    archive "$config/$1"
}

prepare_binary() {
    target=$base/$candidate/$program
    case "$(uname -m)" in
        amd64|x86_64) machine=x86-64; asset=$program-x86_64-unknown-freebsd ;;
        arm64|aarch64) machine=aarch64; asset=$program-aarch64-unknown-freebsd ;;
        *) die 'FreeBSD release targets are amd64 and arm64.' ;;
    esac
    if [ -n "$source_binary" ]; then
        [ -f "$source_binary" ] && [ -r "$source_binary" ] || die 'The local binary is not readable.'
        case "$source_binary" in /*) ;; *) source_binary=./$source_binary ;; esac
        cp "$source_binary" "$target"
    else
        fetch -q -T 60 -o "$scratch/sha256sums.txt" "$release_url/sha256sums.txt" ||
            die 'Cannot download the release checksum manifest. Use --binary for a local copy.'
        expected_hash=$(awk -v asset="$asset" '
            NF == 2 && ($2 == asset || $2 == "*" asset) { digest=tolower($1); found++ }
            END { if (found != 1) exit 1; print digest }
        ' "$scratch/sha256sums.txt") || die 'Expected one checksum for this release asset.'
        valid_hash "$expected_hash" || die 'Invalid SHA-256 in the release manifest.'
        fetch -q -T 60 -o "$target" "$release_url/$asset" || die 'Cannot download the release binary.'
    fi
    if [ -n "$expected_hash" ]; then
        actual_hash=$(sha256 -q "$target") || die 'Cannot compute the binary SHA-256.'
        [ "$actual_hash" = "$expected_hash" ] || die 'The binary SHA-256 does not match.'
    fi
    description=$(file -b "$target") || die 'Cannot inspect the staged executable.'
    case "$description" in
        "ELF 64-bit LSB "*"executable, "*"$machine"*FreeBSD*) ;;
        *) die 'The staged binary is not a FreeBSD executable for this machine.' ;;
    esac
    chmod 755 "$target"
}

register_node() {
    command -v curl >/dev/null || die 'Registration needs curl 7.55.0 or later. A node token works without curl.'
    if [ -n "$key_file" ]; then read_credential "$key_file"; else credential=$key_arg; fi
    held=
    [ "$old_server" != "$server" ] || held=$old_token
    if exists "$pending"; then
        private_file "$pending" || die 'The pending registration file is unsafe.'
        {
            read_setting server; pending_server=$value
            read_setting token; pending_token=$value
            end_of_settings
        } < "$pending"
        valid_credential "$pending_token" || die 'Invalid pending node token.'
        [ "$pending_server" != "$server" ] || held=$pending_token
    fi
    newline='
'
    printf '%s' "$node_name" > "$scratch/name"
    reply=$(
        {
            printf 'Authorization: Bearer %s\n' "$credential"
            if [ -n "$held" ]; then printf 'X-Node-Token: %s\n' "$held"; fi
        } | curl -q --silent --show-error --globoff --proto '=https,http' --max-time 30 --max-filesize 8192 \
            --header @- --data-binary "@$scratch/name" --write-out '\n%{http_code}' "$server/api/agent/register"
    ) || die 'Registration request failed.'
    status=${reply##*"$newline"}
    case "$status" in [0-9][0-9][0-9]) ;; *) die 'Unexpected registration response.' ;; esac
    [ "$status" = 200 ] || die "Registration returned HTTP $status. Check the key and registration window."
    token=${reply%"$newline"*}
    token=${token%"$newline"}
    valid_credential "$token" || die 'The hub did not return a valid node token.'
    # Keep the returned token if activation fails so a retry cannot create a duplicate.
    printf 'server=%s\ntoken=%s\n' "$server" "$token" > "$scratch/registration"
    mv -f "$scratch/registration" "$pending"
    if [ "$token" = "$held" ]; then printf '%s\n' 'Reusing the hub node token.'; fi
}

service_uid() {
    if [ "$mode" = user ]; then agent_uid=$uid; return; fi
    private_file "$config/account" || die 'The managed system account record is missing or unsafe.'
    agent_uid=$(id -u "$account") || die 'The managed system account is missing.'
    [ "$agent_uid" != 0 ] && [ "$agent_uid" = "$(cat "$config/account")" ] ||
        die 'The system account does not match the installer record.'
}

prepare_account() {
    if [ "$mode" = system ] && ! exists "$config/account"; then
        if id -u "$account" >/dev/null 2>&1 || pw groupshow "$account" >/dev/null 2>&1; then
            die "Account or group $account is already in use."
        fi
        pw useradd -n "$account" -C /dev/null -d /nonexistent -s /usr/sbin/nologin -w no -c 'Monitor Agent FreeBSD'
        id -u "$account" > "$config/account"
    fi
    service_uid
}

check_rc() {
    if [ "$mode" = system ] && exists "$rc"; then
        regular "$rc" && [ "$(stat -f %u "$rc")" = 0 ] && grep -Fxq "$rc_stamp" "$rc" ||
            die 'An unmanaged rc.d script already occupies the service path.'
    fi
}

set_boot_flag() {
    # A successful query can return an empty configured value.
    if old_boot=$(sysrc -n -s "$service" "$boot_var" 2>&1); then
        old_boot_set=yes
        if [ "$old_boot" = "$1" ]; then return 0; fi
    elif [ "$?" -eq 1 ] && [ "$old_boot" = "sysrc: unknown variable '$boot_var'" ]; then
        old_boot_set=no
    else
        warn "Could not read $boot_var${old_boot:+. $old_boot}"
        return 1
    fi
    boot_restore=yes
    sysrc -s "$service" "$boot_var=$1" >/dev/null && sysrc -c -s "$service" "$boot_var=$1"
}

restore_boot_flag() {
    [ "$boot_restore" = yes ] || return 0
    if [ "$old_boot_set" = yes ]; then
        if ! sysrc -s "$service" "$boot_var=$old_boot" >/dev/null || ! sysrc -c -s "$service" "$boot_var=$old_boot"; then
            warn "Could not restore $boot_var."
        fi
    else
        sysrc -x -s "$service" "$boot_var" >/dev/null || warn "Could not restore the unset $boot_var."
    fi
}

install_controller() {
    if ! exists "$controller"; then
        controller_stage=$(mktemp "$base/.controller.XXXXXXXX")
        if [ "$streamed" = yes ]; then
            # sh -s receives the script on stdin, so $0 names the shell.
            fetch -q -T 60 -o "$controller_stage" "$release_url/install.sh" ||
                die 'Cannot download the service controller. Download install.sh and run it as a file.'
            grep -Fxq '# Installs and supervises the FreeBSD agent with installer-owned state.' "$controller_stage" &&
                /bin/sh -n "$controller_stage" || die 'The downloaded service controller is invalid.'
        else
            cp "$0" "$controller_stage"
        fi
        chmod 755 "$controller_stage"
        mv -f "$controller_stage" "$controller"
        controller_stage=
    fi
    if [ "$mode" = system ] && ! exists "$rc"; then
        mkdir -p "${rc%/*}"
        rc_stage=$(mktemp "${rc%/*}/.monitor-agent-freebsd.XXXXXXXX")
        cat > "$rc_stage" <<'EOF'
#!/bin/sh
# Managed by monitor-agent-freebsd install.sh
# PROVIDE: monitor_agent_freebsd
# REQUIRE: LOGIN
# KEYWORD: shutdown

. /etc/rc.subr

name=monitor_agent_freebsd
rcvar=monitor_agent_freebsd_enable
start_cmd=monitor_agent_freebsd_start
stop_cmd=monitor_agent_freebsd_stop
status_cmd=monitor_agent_freebsd_status

monitor_agent_freebsd_start() {
    /bin/sh /usr/local/libexec/monitor-agent-freebsd/install.sh start --system
}
monitor_agent_freebsd_stop() {
    /bin/sh /usr/local/libexec/monitor-agent-freebsd/install.sh stop --system
}
monitor_agent_freebsd_status() {
    /bin/sh /usr/local/libexec/monitor-agent-freebsd/install.sh status --system
}

load_rc_config "$name"
: "${monitor_agent_freebsd_enable:=NO}"
run_rc_command "$1"
EOF
        chmod 755 "$rc_stage"
        mv -f "$rc_stage" "$rc"
        rc_stage=
    fi
}

pidfile_locked() {
    exists "$1" || return 1
    if ! private_file "$1" 2>/dev/null; then
        # daemon(8) removes its own PID file while it exits.
        exists "$1" || return 1
        die 'An unsafe file occupies a managed PID path.'
    fi
    lock_error=0
    lockf -k -n -s -t 0 "$1" /usr/bin/true 2>/dev/null || lock_error=$?
    case "$lock_error" in
        75) return 0 ;; # EX_TEMPFAIL means daemon(8) still holds the lock.
        0) return 1 ;;
        *) exists "$1" || return 1; die 'Cannot check the managed PID file lock.' ;;
    esac
}

supervisor_pid() {
    pgrep -L -F "$parent_pidfile" -u "$uid" -fx "$title_pattern" 2>/dev/null
}

select_process() {
    load_settings "$1"
    target=$base/$1/$program
    regular "$target" && [ -x "$target" ] || die 'The installed agent executable is missing or unsafe.'
    args="$target --interval $interval"
    if [ "$insecure" = 1 ]; then args="$args --insecure"; fi
    child_pattern=$(printf '%s' "$args" | sed 's/[][\.^$*+?{}()|]/\\&/g')
}

child_pid() {
    parent=$(supervisor_pid) || return 1
    pgrep -L -F "$child_pidfile" -u "$agent_uid" -P "$parent" -fx "$child_pattern" 2>/dev/null
}

stop_agent() {
    if ! pidfile_locked "$parent_pidfile"; then
        if pidfile_locked "$child_pidfile"; then warn 'The child PID file has a lock without its supervisor.'; return 1; fi
        return 0
    fi
    tries=0
    while ! supervisor_pid >/dev/null; do
        pidfile_locked "$parent_pidfile" || return 0
        [ "$tries" -lt 3 ] || { warn 'The locked PID file does not identify our supervisor.'; return 1; }
        tries=$((tries + 1))
        sleep 1
    done
    if ! pkill -TERM -L -F "$parent_pidfile" -u "$uid" -fx "$title_pattern"; then
        if pidfile_locked "$parent_pidfile"; then warn 'Cannot signal the managed supervisor.'; return 1; fi
    fi
    tries=0
    while pidfile_locked "$parent_pidfile" || pidfile_locked "$child_pidfile"; do
        [ "$tries" -lt 15 ] || { warn 'Timed out waiting for the supervisor and child to stop.'; return 1; }
        tries=$((tries + 1))
        sleep 1
    done
}

launch_agent() {
    select_process "$1"
    if pidfile_locked "$parent_pidfile" || pidfile_locked "$child_pidfile"; then
        warn 'A managed PID file is still locked.'
        return 1
    fi
    archive "$parent_pidfile" && archive "$child_pidfile" && archive "$log" || return 1
    # Keep this delay longer than the startup check so a previous child's
    # connection message cannot count as readiness for its replacement.
    set -- -f -R 60 -P "$parent_pidfile" -p "$child_pidfile" -t "$service" -o "$log"
    if [ "$mode" = system ]; then set -- "$@" -u "$account"; fi
    set -- "$@" "$target" --interval "$interval"
    if [ "$insecure" = 1 ]; then set -- "$@" --insecure; fi
    MONITOR_SERVER=$server MONITOR_TOKEN=$token MONITOR_IFACE=$iface daemon "$@" 9>&-
}

wait_for_agent() {
    tries=0 previous= stable=0
    while [ "$tries" -lt "$1" ]; do
        if child=$(child_pid) && { [ "$2" = local ] || awk '
            /^connected to [^[:space:]]+$/ { ready = 1 }
            /^session ended:/ { ready = 0 }
            END { exit !ready }
        ' "$log"; }; then
            if [ "$child" = "$previous" ]; then stable=$((stable + 1)); else stable=1; fi
            [ "$stable" -lt 3 ] || return 0
            previous=$child
        else
            stable=0 previous=
        fi
        tries=$((tries + 1))
        sleep 1
    done
    warn "Agent startup check timed out. See $log."
    return 1
}

restore_previous_agent() {
    if [ "$restore_running" = yes ] && ! pidfile_locked "$parent_pidfile"; then
        if (service_uid && launch_agent "$current" && wait_for_agent 35 hub); then
            warn 'The previous binary and settings were restored and the agent reconnected to the hub.'
        else
            warn 'The previous binary and settings were restored. Check the agent log for its connection status.'
        fi
    fi
}

finish_install() {
    result=$?
    trap - EXIT
    trap '' HUP INT TERM
    set +e
    if [ -n "$candidate" ] && [ "$(cat "$current_file" 2>/dev/null)" != "$candidate" ]; then
        restore_boot_flag
        if [ "$launched" = yes ] && ! stop_agent; then
            warn "Could not stop the new supervisor. Leaving $candidate for recovery."
        else
            restore_previous_agent
            archive_generation "$candidate" || warn 'Could not archive the unused release.'
        fi
    fi
    if [ -n "$scratch" ]; then archive "$scratch" || warn 'Could not archive temporary files.'; fi
    if [ -n "$controller_stage" ]; then archive "$controller_stage" "$base" || warn 'Could not archive the staged controller.'; fi
    if [ -n "$rc_stage" ]; then archive "$rc_stage" || warn 'Could not archive the staged rc.d file.'; fi
    exit "$result"
}

install_release() {
    if [ "$start_now" = no ]; then
        [ -z "$current" ] || die '--no-start applies only to a first install.'
        if pidfile_locked "$parent_pidfile" || pidfile_locked "$child_pidfile"; then
            die '--no-start cannot stage while a managed supervisor or child holds a PID file.'
        fi
    fi
    server= token= iface= interval=1 insecure=0
    if [ -n "$current" ]; then load_settings "$current"; fi
    old_server=$server old_token=$token
    server=${server_arg:-$server}
    if [ "$iface_given" = yes ]; then iface=$iface_arg; fi
    interval=${interval_arg:-$interval}
    insecure=${insecure_arg:-$insecure}
    validate_settings
    if [ -n "$token_arg" ]; then
        token=$token_arg
    elif [ -n "$token_file" ]; then
        read_credential "$token_file"
        token=$credential
    elif [ -z "$key_arg$key_file" ]; then
        [ "$server" = "$old_server" ] && [ -n "$old_token" ] || die 'Supply a credential for this hub.'
    fi
    running=no
    if pidfile_locked "$parent_pidfile"; then
        supervisor_pid >/dev/null || die 'The locked PID file does not identify our supervisor.'
        running=yes
    fi
    candidate= scratch= controller_stage= rc_stage= launched=no restore_running=no
    trap finish_install EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    scratch=$(mktemp -d "$config/stage.XXXXXXXX")
    candidate_dir=$(mktemp -d "$config/generation.XXXXXXXX")
    candidate=${candidate_dir##*/}
    if [ "$base" != "$config" ]; then mkdir -m 755 "$base/$candidate"; fi
    prepare_binary
    prepare_account
    install_controller
    if [ -n "$key_arg$key_file" ]; then register_node; fi
    printf 'server=%s\ntoken=%s\niface=%s\ninterval=%s\ninsecure=%s\n' "$server" "$token" "$iface" "$interval" "$insecure" > "$candidate_dir/settings"
    printf '%s\n' "$candidate" > "$scratch/current"

    if [ "$start_now" = yes ]; then
        restore_running=$running
        stop_agent || die 'The existing supervisor did not stop.'
        launched=yes
        if ! launch_agent "$candidate" || ! wait_for_agent 35 hub; then die 'New agent did not become ready.'; fi
        if [ "$mode" = system ]; then set_boot_flag YES || die 'Could not enable system boot startup.'; fi
    fi
    mv -f "$scratch/current" "$current_file" || die 'Could not switch to the staged release.'
    if [ -n "$current" ]; then archive_generation "$current" || warn 'Could not archive the previous release.'; fi
    archive "$pending" || warn 'Could not archive the pending registration.'
    if [ "$start_now" = yes ]; then
        printf '%s\n' 'Agent started and connected to the hub.'
    else
        printf 'Agent staged. Run the start action with the installed controller at %s.\n' "$controller"
    fi
}

finish_uninstall() {
    result=$?
    trap - EXIT
    trap '' HUP INT TERM
    set +e
    if [ -z "$current" ] || exists "$current_file"; then
        restore_boot_flag
        restore_previous_agent
    fi
    exit "$result"
}

uninstall_release() {
    if [ "$mode" = system ] && { [ -n "$current" ] || exists "$rc"; }; then
        restore_running=no
        if [ -n "$current" ] && supervisor_pid >/dev/null; then
            restore_running=yes
        fi
        trap finish_uninstall EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        set_boot_flag NO || die 'Could not disable system boot startup. The installation is intact.'
    fi
    stop_agent || die 'Could not stop the managed agent; installation kept.'
    # Removing the active pointer commits the uninstall. The rest is archival cleanup.
    archive "$current_file" || die 'Could not archive the current release pointer. The installation is intact.'
    trap - EXIT HUP INT TERM
    if [ "$mode" = system ]; then archive "$rc"; fi
    if [ -n "$current" ]; then archive_generation "$current"; fi
    archive "$controller" "$base"
    archive "$pending"
    archive "$log"
    archive "$parent_pidfile"
    archive "$child_pidfile"
    printf '%s\n' 'Managed installation removed. Private archives are in the managed _trash directories.'
}

main() {
    case "${1:-}" in ''|-h|--help) usage; return ;; esac
    parse_options "$@"
    select_paths
    if [ "$action" != install ] && ! exists "$config"; then
        case "$action" in stop|uninstall) printf '%s\n' 'No managed installation.'; return ;; esac
        die 'No managed installation. Run install first.'
    fi
    open_managed_dir "$config" 700
    if exists "$lock"; then private_file "$lock" || die 'Unsafe installer lock file.'; fi
    exec 9>>"$lock"
    lock_result=0
    lockf -s -t 0 9 || lock_result=$?
    case "$lock_result" in
        0) ;;
        75) die 'Another installer or service operation is in progress.' ;;
        *) die 'Cannot lock managed state; this installer needs FreeBSD lockf file-descriptor support.' ;;
    esac
    if [ "$action" = stop ]; then stop_agent || die 'Could not stop the managed agent.'; return; fi
    if [ "$action" = install ] || [ "$action" = upgrade ] || [ "$action" = uninstall ]; then check_rc; fi
    if [ "$base" != "$config" ]; then open_managed_dir "$base" "$base_mode"; fi

    load_current
    case "$action" in
        install|upgrade)
            [ "$action" = install ] || [ -n "$current" ] || die 'No managed installation to upgrade.'
            install_release
            ;;
        start|status)
            [ -n "$current" ] || die 'No managed installation.'
            service_uid
            select_process "$current"
            if pidfile_locked "$parent_pidfile"; then
                pid=$(supervisor_pid) || die 'The locked PID file does not identify our supervisor.'
                child=$(child_pid) || die 'The supervisor is running but has no active child for this release.'
                printf 'Agent running (supervisor PID %s, agent PID %s).\n' "$pid" "$child"
            elif [ "$action" = status ]; then
                die 'Agent is stopped.'
            elif launch_agent "$current" && wait_for_agent 8 local; then
                printf '%s\n' 'Agent started. Check the hub for live reports.'
            else
                stop_agent || warn 'Could not stop the failed supervisor.'
                die 'Agent could not start.'
            fi
            ;;
        uninstall) uninstall_release ;;
    esac
}

main "$@"
