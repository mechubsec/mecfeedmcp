#!/usr/bin/env bash
# Install a validated mecfeedmcp package. It deliberately never enables the
# service: an operator must first install real configuration and credentials.
set -euo pipefail

die() {
    printf '%s\n' "installer validation failed: $*" >&2
    exit 1
}

cleanup_tmp_files() {
    rm -f "${tokens_tmp:-}" "${hmac_tmp:-}" "${signing_pub_tmp:-}" "${clients_tmp:-}"
}
trap cleanup_tmp_files EXIT

has_single_exact_key() {
    local key=$1 expected=$2 file=$3
    awk -F= -v key="$key" -v expected="$expected" '
        $1 == key { count += 1; matches += ($0 == expected) }
        END { exit !(count == 1 && matches == 1) }
    ' "$file"
}

[[ ! -L "$0" ]] || die 'installer must not be invoked through a symlink'
install_root=${MECFEEDMCP_INSTALL_ROOT:-}
skip_user=${MECFEEDMCP_INSTALL_SKIP_USER:-0}
skip_reload=${MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD:-0}
skip_runtime_deps=${MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS:-0}
force_unit=${MECFEEDMCP_FORCE_UNIT:-0}
test_live=${MECFEEDMCP_INSTALL_TEST_LIVE:-0}
test_egress=${MECFEEDMCP_INSTALL_TEST_EGRESS:-0}

for flag in "$skip_user" "$skip_reload" "$skip_runtime_deps" "$force_unit" "$test_live" "$test_egress"; do
    [[ "$flag" == 0 || "$flag" == 1 ]] || die 'installer flags must be 0 or 1'
done
if [[ -n "$install_root" ]]; then
    [[ "$install_root" == /* ]] || die 'MECFEEDMCP_INSTALL_ROOT must be absolute'
    command -v realpath >/dev/null || die 'realpath is required to validate MECFEEDMCP_INSTALL_ROOT'
    install_root=$(realpath -m -- "$install_root")
    [[ "$install_root" != / ]] || die 'MECFEEDMCP_INSTALL_ROOT must not resolve to /'
fi
if [[ "$test_live" == 1 ]]; then
    [[ -n "$install_root" ]] || die 'MECFEEDMCP_INSTALL_TEST_LIVE requires a stage root'
    [[ "$skip_user" == 1 ]] || die 'MECFEEDMCP_INSTALL_TEST_LIVE requires MECFEEDMCP_INSTALL_SKIP_USER=1'
    [[ "$skip_runtime_deps" == 1 ]] || die 'MECFEEDMCP_INSTALL_TEST_LIVE requires MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1'
    [[ "$skip_reload" == 1 ]] || die 'MECFEEDMCP_INSTALL_TEST_LIVE requires MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1'
fi

if [[ "$test_egress" == 1 ]]; then
    [[ -n "$install_root" ]] || die 'MECFEEDMCP_INSTALL_TEST_EGRESS requires a stage root'
fi

package_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
target_path() {
    if [[ -n "$install_root" ]]; then
        printf '%s%s\n' "$install_root" "$1"
    else
        printf '%s\n' "$1"
    fi
}

required_files=(
    bin/mecfeedmcp bin/mecfeed-serve config/feed.json.example packaging/lxc/install.sh
    packaging/systemd/mecfeedmcp.service packaging/systemd/mecfeed-serve.service
    packaging/systemd/mecfeedmcp.sysusers
    packaging/systemd/mecfeedmcp.tmpfiles
    packaging/systemd/mecfeedmcp-tunnel.service.example
    packaging/logrotate/mecfeedmcp-audit packaging/logrotate/mecfeed-serve-audit
    BUILD-INFO SBOM.cdx.json README.md LICENSE SECURITY.md docs/operations.md
)
required_dirs=(bin config packaging packaging/logrotate packaging/lxc packaging/systemd docs)

validate_layout() {
    local entry type file_count=0 dir_count=0
    declare -A files=() dirs=()
    for entry in "${required_files[@]}"; do files["$entry"]=1; done
    for entry in "${required_dirs[@]}"; do dirs["$entry"]=1; done
    [[ -d "$package_dir" && ! -L "$package_dir" ]] || die 'package root is not a real directory'
    while IFS=$'\t' read -r entry type; do
        [[ -n "$entry" ]] || die 'package contains an empty member name'
        case "$type" in
            f)
                [[ ${files[$entry]+yes} ]] || die "unexpected package file: $entry"
                ((file_count += 1))
                ;;
            d)
                [[ ${dirs[$entry]+yes} ]] || die "unexpected package directory: $entry"
                ((dir_count += 1))
                ;;
            *) die "package contains non-regular member: $entry" ;;
        esac
    done < <(find -P "$package_dir" -mindepth 1 -printf '%P\t%y\n')
    [[ $file_count -eq ${#required_files[@]} ]] || die 'package payload files are incomplete'
    [[ $dir_count -eq ${#required_dirs[@]} ]] || die 'package payload directories are incomplete'
    for entry in "${required_files[@]}"; do
        [[ -f "$package_dir/$entry" && ! -L "$package_dir/$entry" ]] || die "missing regular payload file: $entry"
    done
    [[ -x "$package_dir/bin/mecfeedmcp" ]] || die 'package binary is not executable'
}

validate_build_info() {
    local build_info="$package_dir/BUILD-INFO"
    grep -Fqx 'release_status=release' "$build_info" || die 'BUILD-INFO release status is invalid'
    grep -Fqx 'version=0.1.0' "$build_info" || die 'BUILD-INFO version is invalid'
    grep -Eq '^git_commit=[0-9a-f]{40}$' "$build_info" || die 'BUILD-INFO commit is invalid'
    grep -Eq '^source_date_epoch=[0-9]+$' "$build_info" || die 'BUILD-INFO epoch is invalid'
    grep -Fqx 'target=x86_64-unknown-linux-gnu' "$build_info" || die 'BUILD-INFO target is invalid'
    has_single_exact_key mecmcp_ref 'mecmcp_ref=v0.42.0' "$build_info" || die 'BUILD-INFO mecmcp ref is invalid'
    grep -Eq '^glibc_floor=[0-9]+(\.[0-9]+)+$' "$build_info" || die 'BUILD-INFO GLIBC floor is invalid'
    # A normal build's rustc field names the compiling toolchain; a
    # skip-build package's names none, and must say so honestly rather than
    # claim a workstation toolchain that never touched the binary.
    grep -Eq '^rustc=(rustc |unknown \()' "$build_info" || die 'BUILD-INFO rustc metadata is invalid'
    local recorded_sha
    recorded_sha=$(sed -n 's/^binary_sha256=//p' "$build_info")
    [[ "$recorded_sha" =~ ^[0-9a-f]{64}$ ]] || die 'BUILD-INFO binary_sha256 is invalid'
    [[ "$recorded_sha" == "$(sha256sum "$package_dir/bin/mecfeedmcp" | cut -d' ' -f1)" ]] \
        || die 'BUILD-INFO binary_sha256 does not match the shipped binary'
}

validate_package_json() {
    # Validation moved to the mecfeedmcp binary itself via --validate-package.
    # The binary validates both config/feed.json.example and SBOM.cdx.json.
    "$package_dir/bin/mecfeedmcp" --validate-package "$package_dir" \
        || die 'package JSON validation failed'
}


extract_exec_start() {
    awk '
        /^[[:space:]]*\[Service\][[:space:]]*$/ { in_service = 1; next }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { in_service = 0 }
        in_service && $0 ~ /^[[:space:]]*ExecStart[[:space:]]*=/ {
            if (found++) exit 2
            line = $0
            sub(/^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*/, "", line)
            while (line ~ /\\$/) {
                sub(/\\$/, "", line)
                if (getline continuation <= 0) exit 2
                sub(/^[[:space:]]+/, "", continuation)
                line = line " " continuation
            }
            print line
        }
        END { if (found != 1) exit 2 }
    ' "$package_dir/packaging/systemd/mecfeedmcp.service"
}

service_directive_values() {
    local key=$1
    awk -v key="$key" '
        /^[[:space:]]*\[Service\][[:space:]]*$/ { in_service = 1; next }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { in_service = 0 }
        in_service {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line ~ ("^" key "[[:space:]]*=")) {
                sub("^" key "[[:space:]]*=[[:space:]]*", "", line)
                sub(/[[:space:]]+$/, "", line)
                print line
            }
        }
    ' "$package_dir/packaging/systemd/mecfeedmcp.service"
}

require_service_directive() {
    local key=$1 expected=$2
    local -a values=()
    mapfile -t values < <(service_directive_values "$key")
    [[ ${#values[@]} -eq 1 && ${values[0]} == "$expected" ]] \
        || die "unit $key directives are invalid"
}

validate_service() {
    local expected exec_start
    # shellcheck disable=SC2016  # $STATE_DIRECTORY is a systemd variable, not a shell expansion
    expected='/usr/local/bin/mecfeedmcp --device-mapping /etc/mecfeedmcp/feed.json --transport streamable-http --host 127.0.0.1 --port 30040 --tokens-file /var/lib/mecfeedmcp/tokens.json --audit-format json --audit-journald --audit-log-file ${STATE_DIRECTORY}/audit.jsonl --audit-redact devices=hmac --audit-hmac-key-file /etc/mecfeedmcp/audit-hmac.key --snapshot-signing-key-file /var/lib/mecfeedmcp/snapshot-signing.key'
    exec_start=$(extract_exec_start | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//') || die 'unit has invalid ExecStart'
    [[ "$exec_start" == "$expected" ]] || die 'unit ExecStart does not match the package policy'
    require_service_directive EnvironmentFile /etc/mecfeedmcp/credentials.env
    require_service_directive ReadOnlyPaths /etc/mecfeedmcp
    require_service_directive ReadWritePaths '/var/lib/mecfeedmcp /var/lib/mecfeed-snapshots'
}

validate_package() {
    validate_layout
    bash -n "$package_dir/packaging/lxc/install.sh"
    validate_build_info
    validate_package_json
    validate_service
    grep -Fqx 'u mecfeedmcp - "mecfeedmcp service" /var/lib/mecfeedmcp /usr/sbin/nologin' "$package_dir/packaging/systemd/mecfeedmcp.sysusers" || die 'sysusers declaration is invalid'
    grep -Fqx 'd /etc/mecfeedmcp 0750 root mecfeedmcp -' "$package_dir/packaging/systemd/mecfeedmcp.tmpfiles" || die 'config tmpfiles declaration is invalid'
    grep -Fqx 'd /var/lib/mecfeedmcp 0700 mecfeedmcp mecfeedmcp -' "$package_dir/packaging/systemd/mecfeedmcp.tmpfiles" || die 'state tmpfiles declaration is invalid'
    grep -Fqx 'd /var/lib/mecfeed-snapshots 2750 mecfeedmcp mecfeed-serve -' "$package_dir/packaging/systemd/mecfeedmcp.tmpfiles" || die 'snapshot tmpfiles declaration is invalid'
}

# Structural and provenance checks deliberately run before apt, sysusers,
# tmpfiles, or any target mutation. SBOM validation follows jq installation.
validate_package

live_install=0
[[ -z "$install_root" || "$test_live" == 1 ]] && live_install=1

config_dir=$(target_path /etc/mecfeedmcp)
state_dir=$(target_path /var/lib/mecfeedmcp)
snapshot_dir=$(target_path /var/lib/mecfeed-snapshots)
bin_path=$(target_path /usr/local/bin/mecfeedmcp)
sysusers_path=$(target_path /usr/lib/sysusers.d/mecfeedmcp.conf)
tmpfiles_path=$(target_path /usr/lib/tmpfiles.d/mecfeedmcp.conf)
stale_journal_path=$(target_path /etc/systemd/journald.conf.d/mecmcp.conf)
unit_path=$(target_path /etc/systemd/system/mecfeedmcp.service)
tokens_path=$(target_path /var/lib/mecfeedmcp/tokens.json)
legacy_tokens_path=$(target_path /etc/mecfeedmcp/tokens.json)
hmac_path=$(target_path /etc/mecfeedmcp/audit-hmac.key)
signing_key_path=$(target_path /var/lib/mecfeedmcp/snapshot-signing.key)
serve_config_dir=$(target_path /etc/mecfeed-serve)
signing_pub_path="$serve_config_dir/snapshot-signing.pub"
clients_path="$serve_config_dir/clients.json"
logrotate_fragments=(mecfeedmcp-audit mecfeed-serve-audit)
logrotate_dir=$(target_path /etc/logrotate.d)

reject_unsafe_directory() {
    local path=$1
    if [[ -e "$path" || -L "$path" ]]; then
        [[ -d "$path" && ! -L "$path" ]] || die "unsafe destination directory: $path"
    fi
}

reject_unsafe_file() {
    local path=$1
    if [[ -e "$path" || -L "$path" ]]; then
        [[ -f "$path" && ! -L "$path" ]] || die "unsafe destination file: $path"
        [[ $(stat -c %h -- "$path") == 1 ]] || die "unsafe hard-linked destination file: $path"
    fi
}

# Nobody else may swap files in a directory between a check and root's use of them.
require_root_only_dir() {
    local dir=$1
    (( 8#$(stat -c %a -- "$dir") & 8#022 )) && die "$dir is writable by group or other"
    if (( live_install )); then
        [[ $(stat -c %u -- "$dir") == 0 ]] || die "$dir is not owned by root"
    fi
}

reject_unsafe_parent_dirs() {
    local path=$1 parent
    parent=$(dirname -- "$path")
    while [[ "$parent" != / ]]; do
        reject_unsafe_directory "$parent"
        parent=$(dirname -- "$parent")
    done
    reject_unsafe_directory /
}

# Validate destination objects before apt, sysusers, tmpfiles, or any write.
reject_unsafe_directory "$config_dir"
reject_unsafe_directory "$state_dir"
reject_unsafe_directory "$snapshot_dir"
reject_unsafe_parent_dirs "$config_dir/.parent-validation"
reject_unsafe_parent_dirs "$state_dir/.parent-validation"
reject_unsafe_parent_dirs "$snapshot_dir/.parent-validation"
managed_destinations=(
    "$bin_path" "$config_dir/feed.json.example" "$sysusers_path" "$tmpfiles_path"
    "$unit_path" "$tokens_path" "$hmac_path" "$signing_key_path" "$signing_pub_path"
    "$clients_path" "${logrotate_fragments[@]/#/$logrotate_dir/}"
)
for destination in "${managed_destinations[@]}"; do
    reject_unsafe_file "$destination"
    reject_unsafe_parent_dirs "$destination"
done

# Remove stale mecmcp.conf if present. This repo no longer ships it
# (mecfeedmcp#97), and rustmistmcp is removing it in parallel
# (rustmistmcp#44). The file duplicated fleet-wide audit policy and could
# silently override it. Stopping shipping alone is insufficient — the old file
# persists across upgrades. Validate the path first to prevent escape via
# symlinked parent directories.
reject_unsafe_file "$stale_journal_path"
reject_unsafe_parent_dirs "$stale_journal_path"
if [[ -f "$stale_journal_path" ]]; then
    rm -f "$stale_journal_path"
fi

if (( live_install )); then
    if [[ "$skip_user" == 1 ]]; then
        if ! getent passwd mecfeedmcp >/dev/null || ! getent group mecfeedmcp >/dev/null; then
            die 'MECFEEDMCP_INSTALL_SKIP_USER=1 requires mecfeedmcp user and group'
        fi
    fi
    if [[ "$skip_runtime_deps" != 1 ]]; then
        [[ -f /etc/debian_version ]] || die 'live installation requires Debian'
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl ca-certificates logrotate
        apt-get clean
        rm -rf /var/lib/apt/lists/*
    fi
fi
if (( live_install )) && [[ "$skip_user" != 1 ]]; then
    systemd-sysusers "$package_dir/packaging/systemd/mecfeedmcp.sysusers"
fi

install -d -m 0750 "$config_dir"
install -d -m 0700 "$state_dir"
install -d -m 2750 "$snapshot_dir"
install -d -m 0755 "$(dirname -- "$bin_path")" "$(dirname -- "$sysusers_path")" \
    "$(dirname -- "$tmpfiles_path")" "$(dirname -- "$unit_path")" "$logrotate_dir"
install -m 0755 "$package_dir/bin/mecfeedmcp" "$bin_path"
install -m 0755 "$package_dir/bin/mecfeed-serve" "$(target_path /usr/local/bin/mecfeed-serve)"
install -m 0644 "$package_dir/packaging/systemd/mecfeedmcp.sysusers" "$sysusers_path"
install -m 0644 "$package_dir/packaging/systemd/mecfeedmcp.tmpfiles" "$tmpfiles_path"

if (( live_install )) && [[ "$skip_user" != 1 ]]; then
    systemd-tmpfiles --create "$package_dir/packaging/systemd/mecfeedmcp.tmpfiles"
fi
run_as_service_user() {
    if (( live_install )); then
        runuser -u mecfeedmcp -- "$@"
    else
        "$@"
    fi
}
# tokens.json moved from /etc/mecfeedmcp to /var/lib/mecfeedmcp (#92).
#
# Create an empty store ONLY when no legacy store exists. The runtime prefers an
# existing primary, so writing an empty file here while the live tokens are still
# at the legacy path would shadow them: the service starts and rejects every
# existing bearer token. A silent auth wipe on upgrade is worse than a refusal.
#
# The file is never copied automatically — that would leave a duplicate secret
# behind, which is what the stale-secret scan exists to flag.
#
# Re-validate immediately before use rather than trusting the earlier
# managed_destinations check, which ran before apt/sysusers/tmpfiles.
require_root_only_dir "$config_dir"
# Written only after the dir check: root's install chmods by name, which follows symlinks.
if (( live_install )) && getent group mecfeedmcp >/dev/null; then
    install -o root -g mecfeedmcp -m 0640 "$package_dir/config/feed.json.example" "$config_dir/feed.json.example"
else
    install -m 0640 "$package_dir/config/feed.json.example" "$config_dir/feed.json.example"
fi
reject_unsafe_file "$tokens_path"
reject_unsafe_file "$hmac_path"
if [[ ! -e "$tokens_path" ]]; then
    if [[ -e "$legacy_tokens_path" ]]; then
        printf '%s\n' ">> Not creating $tokens_path: a token store already exists at"
        printf '%s\n' ">> $legacy_tokens_path. The server reads it via the legacy fallback and warns."
        printf '%s\n' ">>"
        printf '%s\n' ">> Migrate it deliberately. The service must be RESTARTED, not reloaded:"
        printf '%s\n' ">> the token store is bound to the path resolved at startup, so a reload"
        printf '%s\n' ">> keeps reading the old file and later rotations and revocations would"
        printf '%s\n' ">> silently stop applying — revoked credentials would stay active."
        printf '%s\n' ">> Restart it through your normal procedure only if it was already"
        printf '%s\n' ">> running — this installer deliberately never enables or starts the"
        printf '%s\n' ">> service, and a unit left stopped must stay stopped."
        printf '%s\n' ">>   install -m 0600 -o mecfeedmcp -g mecfeedmcp $legacy_tokens_path $tokens_path"
        printf '%s\n' ">>   <restart the unit if it was running, then confirm its state>"
        printf '%s\n' ">>   shred -u $legacy_tokens_path   # secure erase, not rm"
    else
        # Created by the service user: it owns the dir, so root must not chmod by name here.
        # The temp is world-readable (an empty store is not secret) and in /tmp, not
        # a possibly private $TMPDIR: the service user cannot reopen a root-owned
        # pipe through /dev/stdin.
        tokens_tmp=$(mktemp -p /tmp)
        printf '%s\n' '{"version":1,"tokens":[]}' >"$tokens_tmp"
        chmod 0644 "$tokens_tmp"
        run_as_service_user install -m 0600 "$tokens_tmp" "$tokens_path"
        rm -f "$tokens_tmp"
    fi
fi
if [[ ! -e "$hmac_path" ]]; then
    hmac_tmp=$(mktemp)
    (umask 077 && head -c 32 /dev/urandom >"$hmac_tmp")
    install -m 0600 "$hmac_tmp" "$hmac_path"
    rm -f "$hmac_tmp"
fi
# Apply ownership/mode only to files that exist. tokens_path may be absent
# when a legacy store exists, in which case the runtime serves the legacy
# file and warns. Re-validate immediately before each chmod/chown.
#
# audit-hmac.key lives under /etc/mecfeedmcp (root:mecfeedmcp, not
# group-writable), so fixing it as root carries no privilege boundary.
# tokens.json lives under the service account's own state directory, so its
# mode fix below runs as that account instead of as root: a mode change run
# by the account that already owns the path cannot grant it anything it
# didn't already have.
reject_unsafe_file "$hmac_path"
chmod 0600 "$hmac_path"
if (( live_install )); then
    reject_unsafe_file "$hmac_path"
    chown mecfeedmcp:mecfeedmcp "$hmac_path"
fi
if [[ -e "$tokens_path" ]]; then
    if (( live_install )); then
        reject_unsafe_file "$tokens_path"
        chown -h mecfeedmcp:mecfeedmcp "$tokens_path"
        reject_unsafe_file "$tokens_path"
        runuser -u mecfeedmcp -- chmod 0600 "$tokens_path"
    else
        reject_unsafe_file "$tokens_path"
        chmod 0600 "$tokens_path"
    fi
fi

# The MCP server signs snapshots with a key only it can read; serve trusts the
# public half. A key is created once and never replaced; a .pub that no longer
# matches the key is an operator decision, so the installer stops.
if [[ -L "$serve_config_dir" ]] || { [[ -e "$serve_config_dir" ]] && [[ ! -d "$serve_config_dir" ]]; }; then
    die "unsafe directory: $serve_config_dir"
fi
[[ -d "$serve_config_dir" ]] || install -d -m 0755 "$serve_config_dir"
require_root_only_dir "$serve_config_dir"
reject_unsafe_file "$signing_key_path"
reject_unsafe_file "$signing_pub_path"
if [[ ! -e "$signing_key_path" ]]; then
    run_as_service_user "$bin_path" --snapshot-signing-key-file "$signing_key_path" \
        --init-snapshot-signing-key >/dev/null \
        || die 'cannot create the snapshot signing key'
fi
signing_public_key=$(run_as_service_user "$bin_path" --snapshot-signing-key-file "$signing_key_path" \
    --print-snapshot-signing-public-key) \
    || die 'cannot read the snapshot signing key'
if [[ -e "$signing_pub_path" ]]; then
    # Trim only the ends, as mecfeed-serve does: inner whitespace must not compare equal.
    existing_public_key=$(<"$signing_pub_path")
    existing_public_key="${existing_public_key#"${existing_public_key%%[![:space:]]*}"}"
    existing_public_key="${existing_public_key%"${existing_public_key##*[![:space:]]}"}"
    [[ "$existing_public_key" == "$signing_public_key" ]] \
        || die "$signing_pub_path does not match the snapshot signing key; fix trust by hand"
fi
# Always replace (never mutate in place); the directory is root-only, so the temp file cannot be swapped.
signing_pub_tmp=$(mktemp "$serve_config_dir/.snapshot-signing.pub.XXXXXX")
printf '%s\n' "$signing_public_key" >"$signing_pub_tmp"
reject_unsafe_file "$signing_pub_tmp"
chmod 0644 "$signing_pub_tmp"
mv -fT -- "$signing_pub_tmp" "$signing_pub_path"

# Starter client list: empty, so every feed answers 401 until an operator adds a client.
reject_unsafe_file "$clients_path"
if [[ ! -e "$clients_path" ]]; then
    clients_tmp=$(mktemp "$serve_config_dir/.clients.json.XXXXXX")
    printf '%s\n' '{"version":1,"clients":[]}' >"$clients_tmp"
    chmod 0640 "$clients_tmp"
    # link(2) fails with EEXIST instead of replacing a list that appeared since the check.
    ln -T -- "$clients_tmp" "$clients_path" || [[ -e "$clients_path" ]] || die "cannot create $clients_path"
    rm -f -- "$clients_tmp"
fi

# systemd runs the last ExecStart= across the unit and its drop-ins (read in
# name order), so a drop-in can add a required flag or take it away.
# shortcut: reads only <unit>.d/*.conf next to the unit, not /run
# (systemctl edit --runtime, gone at reboot), vendor, service.d/ or prefix
# drop-ins; query `systemctl show -P ExecStart` instead if those ever matter.
warn_if_exec_start_lacks() {
    local unit=$1 dropins patterns=() wanted flag
    shift
    for flag in "$@"; do
        patterns+=(-e "$flag")
    done
    printf -v wanted '%s or ' "$@"
    wanted=${wanted% or }
    # systemd sorts drop-ins bytewise, not by the caller's locale.
    local LC_ALL=C
    shopt -s nullglob
    dropins=("$unit.d"/*.conf)
    shopt -u nullglob
    awk '
        FNR == 1 { joined = ""; in_service = 0 }
        /^[[:space:]]*[#;]/ { next }
        joined == "" && /^[[:space:]]*\[/ { in_service = ($0 ~ /^[[:space:]]*\[Service\][[:space:]]*$/); next }
        /\\$/ { joined = joined substr($0, 1, length($0) - 1) " "; next }
        { joined = joined $0; if (in_service && joined ~ /^[[:space:]]*ExecStart[[:space:]]*=/) last = joined; joined = "" }
        END { print last }
    ' "$unit" "${dropins[@]}" | grep -Fq "${patterns[@]}" \
        || printf '%s\n' "warning: the ExecStart from $unit and its drop-ins lacks $wanted, so the service will not start; re-run with MECFEEDMCP_FORCE_UNIT=1 or fix the unit and its drop-ins in $unit.d" >&2
}

if [[ -e "$unit_path" ]] && ! cmp -s "$unit_path" "$package_dir/packaging/systemd/mecfeedmcp.service" && [[ "$force_unit" != 1 ]]; then
    printf '%s\n' "preserving customized unit: $unit_path"
else
    install -m 0644 "$package_dir/packaging/systemd/mecfeedmcp.service" "$unit_path"
fi
warn_if_exec_start_lacks "$unit_path" --snapshot-signing-key-file
serve_unit_path=$(target_path /etc/systemd/system/mecfeed-serve.service)
if [[ -e "$serve_unit_path" ]] && ! cmp -s "$serve_unit_path" "$package_dir/packaging/systemd/mecfeed-serve.service" && [[ "$force_unit" != 1 ]]; then
    printf '%s\n' "preserving customized unit: $serve_unit_path"
else
    install -m 0644 "$package_dir/packaging/systemd/mecfeed-serve.service" "$serve_unit_path"
fi
warn_if_exec_start_lacks "$serve_unit_path" --trusted-snapshot-key
warn_if_exec_start_lacks "$serve_unit_path" --clients-file --allow-anonymous-feeds
for fragment in "${logrotate_fragments[@]}"; do
    fragment_path="$logrotate_dir/$fragment"
    if [[ -e "$fragment_path" ]] && ! cmp -s "$fragment_path" "$package_dir/packaging/logrotate/$fragment" && [[ "$force_unit" != 1 ]]; then
        printf '%s\n' "preserving customized logrotate fragment: $fragment_path"
    else
        install -m 0644 "$package_dir/packaging/logrotate/$fragment" "$fragment_path"
    fi
done
if (( live_install )) && [[ "$skip_reload" != 1 ]]; then
    systemctl daemon-reload
fi

# Prove whether systemd's IPAddress* filters actually attach here, rather than
# assuming the unit's declaration means anything. systemd implements them with
# cgroup eBPF and FAILS OPEN when it cannot load the program -- typical in an
# unprivileged LXC without host delegation -- so the unit can declare a full
# egress policy while enforcing none of it. `systemd-analyze security` reads the
# declaration and cannot tell the difference.
#
# Informational by default: a runtime that withholds BPF is a legitimate
# deployment, and the operator needs to know rather than be blocked. Set
# MECFEEDMCP_REQUIRE_EGRESS_FILTER=1 to make a non-enforcing host fatal.
egress_probe_unknown() {
    local require=$1 reason=$2
    printf '%s\n' "egress filter: UNKNOWN ($reason)" >&2
    # Strict mode must not accept what it could not measure. An unmeasurable
    # host is exactly as unguaranteed as a non-enforcing one.
    [[ "$require" == 1 ]] \
        && die 'MECFEEDMCP_REQUIRE_EGRESS_FILTER=1 and egress enforcement could not be determined'
    return 0
}

# An allow entry wins over any deny entry, so some of them undo the policy:
# everything, a metadata or link-local address, or more than one host unless
# everything is denied (the allow-list setup). Loopback is what the units ship.
# shortcut: no CIDR arithmetic, so a subnet allow is flagged even when it
# overlaps nothing denied.
allow_overrides_deny() {
    local deny=" $1 " entry
    for entry in $2; do
        case $entry in
            127.* | ::1/128) ;;
            */0 | 169.254.* | fe[89ab]?:* | fd00:ec2::254/*) return 0 ;;
            *:*) [[ $entry == */128 || $deny == *' ::/0 '* ]] || return 0 ;;
            *) [[ $entry == */32 || $deny == *' 0.0.0.0/0 '* ]] || return 0 ;;
        esac
    done
    return 1
}

# Reports what is in effect for one service and returns 1 unless it is ENFORCED.
# Asks systemd, not the unit file: a drop-in (<unit>.d, set-property, /run,
# service.d) can add to a list or clear it. systemd combines the unit's lists
# with those of every parent slice, so this does too.
report_unit_egress() {
    local service=$1 unit=$1 deny='' allow=''
    while [[ -n "$unit" ]]; do
        if ! {
            deny+=" $(systemctl show -p IPAddressDeny --value -- "$unit" 2>/dev/null)" \
                && allow+=" $(systemctl show -p IPAddressAllow --value -- "$unit" 2>/dev/null)" \
                && unit=$(systemctl show -p Slice --value -- "$unit" 2>/dev/null)
        }; then
            printf '%s\n' "egress filter: UNKNOWN ($service)" \
                '  systemctl could not read the unit or its slices' >&2
            return 1
        fi
    done
    if [[ -z "${deny// /}" ]]; then
        printf '%s\n' \
            "egress filter: NO POLICY ($service)" \
            '  This host can enforce systemd IP filtering, but no IPAddressDeny is in effect.' \
            "  Check \"systemctl cat $service\": remove a drop-in that clears it, or for a" \
            '  customized unit add the directives or re-install with MECFEEDMCP_FORCE_UNIT=1.' >&2
        return 1
    fi
    if allow_overrides_deny "$deny" "$allow"; then
        printf '%s\n' \
            "egress filter: ALLOW OVERRIDES DENY ($service)" \
            "  IPAddressAllow in effect:$allow" \
            "  Check \"systemctl cat\" for $service and its slices. docs/operations.md," \
            '  "Egress filtering", says which allow entries are reported.' >&2
        return 1
    fi
    printf '%s\n' "egress filter: ENFORCED ($service)"
}

report_egress_enforcement() {
    local require=${MECFEEDMCP_REQUIRE_EGRESS_FILTER:-0}
    local probe_unit="mecfeedmcp-egress-probe-$$"

    if ! command -v systemd-run >/dev/null; then
        egress_probe_unknown "$require" 'systemd-run unavailable; cannot probe'
        return $?
    fi

    # Two independent conditions have to hold, and conflating them is how the
    # previous version overstated its result:
    #   1. the host can attach the cgroup BPF program at all, and
    #   2. systemd has an egress policy in effect for the *installed* unit.
    # A transient probe only establishes (1). If the installer preserved a
    # customized unit with no IPAddressDeny, (1) alone would still have printed
    # ENFORCED and satisfied the strict flag over a service filtering nothing.
    local counters=''
    if systemd-run --quiet --collect --unit="$probe_unit" \
        --property=IPAccounting=yes --property=RemainAfterExit=yes \
        /bin/true >/dev/null 2>&1
    then
        counters=$(systemctl show "$probe_unit.service" -p IPEgressBytes --value 2>/dev/null || printf '')
        systemctl stop "$probe_unit.service" >/dev/null 2>&1 || true
        systemctl reset-failed "$probe_unit.service" >/dev/null 2>&1 || true
    else
        egress_probe_unknown "$require" 'probe unit would not start; run as root to determine'
        return $?
    fi

    if [[ -z "$counters" || "$counters" == '[no data]' ]]; then
        printf '%s\n' \
            'egress filter: NOT ENFORCED' \
            '  systemd cannot attach its cgroup BPF program here, so the IPAddressAllow/' \
            '  IPAddressDeny lines of mecfeedmcp.service and mecfeed-serve.service have no' \
            '  effect. This is normal in an unprivileged LXC. The units still apply their' \
            '  other sandbox directives. Filter in another layer: docs/operations.md,' \
            '  "Enforcing it where systemd cannot", has the mechanisms and a check.' >&2
        [[ "$require" == 1 ]] \
            && die 'MECFEEDMCP_REQUIRE_EGRESS_FILTER=1 and systemd IP filtering is not enforced here'
        return 0
    fi

    # (1) holds. Now (2), for each service.
    local service failed=0
    for service in mecfeedmcp.service mecfeed-serve.service; do
        report_unit_egress "$service" || failed=1
    done
    if (( failed )) && [[ "$require" == 1 ]]; then
        die 'MECFEEDMCP_REQUIRE_EGRESS_FILTER=1 and not every service has its egress policy in effect'
    fi
    return 0
}

# Not in staged live-test mode: that seam exists to exercise the installer
# against a stage root without touching the host, and systemd-run would create
# a transient unit on the real PID 1 regardless of MECFEEDMCP_INSTALL_ROOT.
# MECFEEDMCP_INSTALL_TEST_EGRESS runs the report in a staged install, for tests
# that put their own systemd-run and systemctl first on PATH.
if { (( live_install )) && [[ "$test_live" != 1 ]]; } || [[ "$test_egress" == 1 ]]; then
    report_egress_enforcement
fi

printf '%s\n' \
    'Installation complete. Next steps:' \
    '1. Create config: install -o root -g mecfeedmcp -m 0640 /etc/mecfeedmcp/feed.json.example /etc/mecfeedmcp/feed.json, then edit /etc/mecfeedmcp/feed.json.' \
    '2. Create or fix /etc/mecfeedmcp/credentials.env without truncating it: touch, chown mecfeedmcp:mecfeedmcp, then chmod 0600 it. Do not put credentials in JSON.' \
    '3. Mint a least-privilege token as root, then start mecfeedmcp manually after configuration.' \
    '4. Configure remote journal forwarding before handling production traffic.' \
    "5. Snapshot signing public key (copy $signing_pub_path to any mecfeed-serve on another host): $signing_public_key" \
    '6. Add feed clients: mecfeed-serve --generate-basic-password prints a password (give it to the firewall) and its basic_sha256 (put it in /etc/mecfeed-serve/clients.json with the feeds that client may pull), then restart mecfeed-serve. Until then every feed answers 401.' \
    'MCP endpoint: http://127.0.0.1:30040/mcp'
