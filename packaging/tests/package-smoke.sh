#!/usr/bin/env bash
set -euo pipefail

has_single_exact_key() {
    local key=$1 expected=$2 file=$3
    awk -F= -v key="$key" -v expected="$expected" '
        $1 == key { count += 1; matches += ($0 == expected) }
        END { exit !(count == 1 && matches == 1) }
    ' "$file"
}

[[ $# -eq 1 ]] || {
    printf '%s\n' 'exactly one archive argument is required' >&2
    exit 1
}
archive=$1
if [[ ! -f "$archive" ]]; then
    printf '%s\n' "archive not found: ${archive:-<missing>}" >&2
    exit 1
fi
command -v jq >/dev/null || {
    printf '%s\n' 'jq is required for package smoke SBOM validation' >&2
    exit 1
}

archive=$(CDPATH='' cd -- "$(dirname -- "$archive")" && pwd -P)/$(basename -- "$archive")
checksum="${archive}.sha256"
if [[ ${MECFEEDMCP_SMOKE_SKIP_CHECKSUM:-0} == 1 ]]; then
    :
elif [[ -f "$checksum" ]]; then
    (
        cd "$(dirname -- "$archive")"
        sha256sum -c "$(basename -- "$checksum")"
    )
else
    printf '%s\n' "sibling checksum not found: $checksum" >&2
    exit 1
fi
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
members_file="$work_dir/members"
types_file="$work_dir/types"
tar -tzf "$archive" >"$members_file"
tar -tvz --numeric-owner -f "$archive" >"$types_file"

[[ -s "$members_file" ]] || {
    printf '%s\n' 'archive is empty' >&2
    exit 1
}
if grep -Eq '(^/|(^|/)\.\.?(/|$)|//)' "$members_file"; then
    printf '%s\n' 'archive has unsafe member paths' >&2
    exit 1
fi
if awk 'substr($0, 1, 1) != "-" && substr($0, 1, 1) != "d" { exit 1 }' "$types_file"; then
    :
else
    printf '%s\n' 'archive contains a non-regular member or link' >&2
    exit 1
fi

mapfile -t roots < <(sed 's:/*$::' "$members_file" | awk -F/ 'NF { print $1 }' | LC_ALL=C sort -u)
[[ ${#roots[@]} -eq 1 && -n ${roots[0]} ]] || {
    printf '%s\n' 'archive must contain exactly one root' >&2
    exit 1
}
package_root=${roots[0]}
case "$package_root" in
    *[!A-Za-z0-9._-]*)
        printf '%s\n' 'archive root has unsafe characters' >&2
        exit 1
        ;;
esac

expected=(
    "$package_root"
    "$package_root/bin"
    "$package_root/config"
    "$package_root/packaging"
    "$package_root/packaging/logrotate"
    "$package_root/packaging/lxc"
    "$package_root/packaging/systemd"
    "$package_root/docs"
    "$package_root/bin/mecfeedmcp"
    "$package_root/bin/mecfeed-serve"
    "$package_root/config/feed.json.example"
    "$package_root/packaging/logrotate/mecfeedmcp-audit"
    "$package_root/packaging/logrotate/mecfeed-serve-audit"
    "$package_root/packaging/lxc/install.sh"
    "$package_root/packaging/systemd/mecfeedmcp.service"
    "$package_root/packaging/systemd/mecfeed-serve.service"
    "$package_root/packaging/systemd/mecfeedmcp.sysusers"
    "$package_root/packaging/systemd/mecfeedmcp.tmpfiles"
    "$package_root/packaging/systemd/mecfeedmcp-tunnel.service.example"
    "$package_root/BUILD-INFO"
    "$package_root/SBOM.cdx.json"
    "$package_root/README.md"
    "$package_root/LICENSE"
    "$package_root/SECURITY.md"
    "$package_root/docs/operations.md"
)
declare -A allowed=()
declare -A seen=()
for member in "${expected[@]}"; do
    allowed["$member"]=1
done
while IFS= read -r member; do
    member=${member%/}
    [[ -n "$member" && ${allowed[$member]+yes} ]] || {
        printf '%s\n' "archive has unexpected member: $member" >&2
        exit 1
    }
    [[ ! ${seen[$member]+yes} ]] || {
        printf '%s\n' "archive has duplicate member: $member" >&2
        exit 1
    }
    seen["$member"]=1
done <"$members_file"
[[ ${#seen[@]} -eq ${#expected[@]} ]] || {
    printf '%s\n' 'archive payload is incomplete' >&2
    exit 1
}

build_info="$work_dir/BUILD-INFO"
tar -xOf "$archive" "$package_root/BUILD-INFO" >"$build_info"
has_single_exact_key mecmcp_ref 'mecmcp_ref=v0.42.0' "$build_info" || {
    printf '%s\n' 'archive BUILD-INFO has the wrong mecmcp ref' >&2
    exit 1
}
recorded_sha=$(sed -n 's/^binary_sha256=//p' "$build_info")
[[ "$recorded_sha" =~ ^[0-9a-f]{64}$ ]] || {
    printf '%s\n' 'archive BUILD-INFO binary_sha256 is missing or malformed' >&2
    exit 1
}
binary="$work_dir/mecfeedmcp-bin"
tar -xOf "$archive" "$package_root/bin/mecfeedmcp" >"$binary"
[[ "$recorded_sha" == "$(sha256sum "$binary" | cut -d' ' -f1)" ]] || {
    printf '%s\n' 'archive BUILD-INFO binary_sha256 does not match the shipped binary' >&2
    exit 1
}

sbom="$work_dir/SBOM.cdx.json"
tar -xOf "$archive" "$package_root/SBOM.cdx.json" >"$sbom"
jq -e '
        .bomFormat == "CycloneDX"
        and (.metadata.component.name == "mecfeedmcp")
        and (.components | type == "array" and length > 0)
        and any(.components[]; .name == "serde")
        and (
            ([
                .components[]
                | select(.name? | strings | startswith("mecmcp-"))
                | [.name, .version]
            ] | sort)
            == [
                ["mecmcp-audit", "0.42.0"],
                ["mecmcp-auth", "0.42.0"],
                ["mecmcp-changeset", "0.42.0"],
                ["mecmcp-http", "0.42.0"],
                ["mecmcp-openapi", "0.42.0"],
                ["mecmcp-redact", "0.42.0"],
                ["mecmcp-runtime", "0.42.0"],
                ["mecmcp-secret", "0.42.0"],
                ["mecmcp-server", "0.42.0"],
                ["mecmcp-transport", "0.42.0"]
            ]
        )
        and (tostring | contains("v0.8.0") | not)
        and (tostring | contains("70ac3d8fb5f27db3257d11aef28bd09587f085e1") | not)
    ' "$sbom" >/dev/null || {
        printf '%s\n' 'archive SBOM is not a CycloneDX JSON document' >&2
        exit 1
    }
if grep -Eq '"/(home|workspace|workspaces)/' "$sbom"; then
    printf '%s\n' 'archive SBOM contains an absolute repository or worktree path' >&2
    exit 1
fi

tar -xzf "$archive" -C "$work_dir" --no-same-owner --no-same-permissions
installer="$work_dir/$package_root/packaging/lxc/install.sh"
[[ -x "$installer" && ! -L "$installer" ]] || {
    printf '%s\n' 'packaged installer is not an executable regular file' >&2
    exit 1
}

fresh_root="$work_dir/fresh-root"
fresh_output="$work_dir/fresh-output"
MECFEEDMCP_INSTALL_ROOT="$fresh_root" \
MECFEEDMCP_INSTALL_SKIP_USER=1 \
MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >"$fresh_output"
grep -Fqx '1. Create config: install -o root -g mecfeedmcp -m 0640 /etc/mecfeedmcp/feed.json.example /etc/mecfeedmcp/feed.json, then edit /etc/mecfeedmcp/feed.json.' "$fresh_output"
[[ ! -e "$fresh_root/etc/mecfeedmcp/feed.json" ]] || {
    printf '%s\n' 'fresh install created live feed.json' >&2
    exit 1
}
[[ ! -e "$fresh_root/etc/mecfeedmcp/credentials.env" ]] || {
    printf '%s\n' 'fresh install created credentials.env' >&2
    exit 1
}
jq -e '. == {"version": 1, "tokens": []}' "$fresh_root/var/lib/mecfeedmcp/tokens.json" >/dev/null
[[ $(stat -c %a "$fresh_root/var/lib/mecfeedmcp/tokens.json") == 600 ]] || exit 1
[[ $(stat -c %a "$fresh_root/etc/mecfeedmcp/audit-hmac.key") == 600 ]] || exit 1
[[ $(wc -c <"$fresh_root/etc/mecfeedmcp/audit-hmac.key") == 32 ]] || exit 1
[[ $(stat -c %a "$fresh_root/etc/mecfeedmcp/feed.json.example") == 640 ]] || exit 1
[[ $(stat -c %a "$fresh_root/var/lib/mecfeed-snapshots") == 2750 ]] || exit 1
fresh_key="$fresh_root/var/lib/mecfeedmcp/snapshot-signing.key"
fresh_pub="$fresh_root/etc/mecfeed-serve/snapshot-signing.pub"
[[ $(stat -c %a "$fresh_key") == 600 ]] || exit 1
[[ $(stat -c %a "$fresh_pub") == 644 ]] || exit 1
[[ $("$fresh_root/usr/local/bin/mecfeedmcp" --snapshot-signing-key-file "$fresh_key" \
    --print-snapshot-signing-public-key 2>/dev/null) == "$(cat "$fresh_pub")" ]] || exit 1
grep -Fq "5. Snapshot signing public key" "$fresh_output"
fragments=(mecfeedmcp-audit mecfeed-serve-audit)
packaged_fragments="$work_dir/$package_root/packaging/logrotate"
for fragment in "${fragments[@]}"; do
    cmp -s "$packaged_fragments/$fragment" "$fresh_root/etc/logrotate.d/$fragment" \
        || { printf '%s\n' "fresh install lacks logrotate fragment $fragment" >&2; exit 1; }
    [[ $(stat -c %a "$fresh_root/etc/logrotate.d/$fragment") == 644 ]] || exit 1
done

stage_root="$work_dir/stage-root"
mkdir -p "$stage_root/etc/mecfeedmcp" "$stage_root/var/lib/mecfeedmcp" \
    "$stage_root/etc/systemd/system"
printf '%s\n' 'existing config' >"$stage_root/etc/mecfeedmcp/feed.json"
printf '%s\n' 'existing credentials' >"$stage_root/etc/mecfeedmcp/credentials.env"
printf '%s\n' 'existing tokens' >"$stage_root/var/lib/mecfeedmcp/tokens.json"
printf '%s\n' 'existing audit key' >"$stage_root/etc/mecfeedmcp/audit-hmac.key"
printf '%s\n' 'existing changeset state' >"$stage_root/var/lib/mecfeedmcp/changeset-state.json"
printf '%s\n' 'custom unit' >"$stage_root/etc/systemd/system/mecfeedmcp.service"
preserved=(
    "$stage_root/etc/mecfeedmcp/feed.json"
    "$stage_root/etc/mecfeedmcp/credentials.env"
    "$stage_root/var/lib/mecfeedmcp/tokens.json"
    "$stage_root/etc/mecfeedmcp/audit-hmac.key"
    "$stage_root/var/lib/mecfeedmcp/changeset-state.json"
    "$stage_root/etc/systemd/system/mecfeedmcp.service"
)
sha256sum "${preserved[@]}" >"$work_dir/preserved.sha256"

stage_install() {
    MECFEEDMCP_INSTALL_ROOT="$stage_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
        "$installer"
}
stage_install >/dev/null 2>"$work_dir/stale-unit.err"
grep -Fq -- 'lacks --snapshot-signing-key-file' "$work_dir/stale-unit.err"
stage_key="$stage_root/var/lib/mecfeedmcp/snapshot-signing.key"
stage_pub="$stage_root/etc/mecfeed-serve/snapshot-signing.pub"
[[ -f "$stage_key" && -f "$stage_pub" ]] || exit 1
stage_clients="$stage_root/etc/mecfeed-serve/clients.json"
[[ $(<"$stage_clients") == '{"version":1,"clients":[]}' ]] || { printf '%s\n' 'starter clients.json is wrong' >&2; exit 1; }
[[ $(stat -c %a "$stage_clients") == 640 ]] || { printf '%s\n' 'starter clients.json is not 0640' >&2; exit 1; }
if grep -Fq -- 'lacks --clients-file' "$work_dir/stale-unit.err"; then
    printf '%s\n' 'installer warned about the packaged mecfeed-serve unit (clients)' >&2
    exit 1
fi
# An operator's client list must survive a reinstall byte for byte.
printf '%s\n' '{"version":1,"clients":[{"name":"x","basic_sha256":"'"$(printf '%064d' 0)"'","feeds":["panos-edl/address"]}]}' >"$stage_clients"
sha256sum "$stage_clients" >"$work_dir/clients.sha256"
signing_files=("$stage_key" "$stage_pub")
sha256sum "${signing_files[@]}" >"$work_dir/signing.sha256"
# The key exists now, so only --print runs; its stderr must still reach the operator.
stage_install >/dev/null 2>"$work_dir/reinstall.err"
grep -Fq 'snapshot signing key id:' "$work_dir/reinstall.err"
sha256sum -c "$work_dir/preserved.sha256" >/dev/null
sha256sum -c "$work_dir/signing.sha256" >/dev/null
sha256sum -c "$work_dir/clients.sha256" >/dev/null
if grep -Fq -- 'lacks --trusted-snapshot-key' "$work_dir/stale-unit.err"; then
    printf '%s\n' 'installer warned about the packaged mecfeed-serve unit' >&2
    exit 1
fi

# The last ExecStart across the unit and its drop-ins is what systemd runs.
mcp_dropin_dir="$stage_root/etc/systemd/system/mecfeedmcp.service.d"
serve_dropin_dir="$stage_root/etc/systemd/system/mecfeed-serve.service.d"
mkdir -p "$mcp_dropin_dir" "$serve_dropin_dir"
printf '%s\n' '[Service]' 'ExecStart=' "ExecStart = /usr/local/bin/mecfeedmcp \\" \
    '# a comment inside a continuation is skipped' \
    '    --snapshot-signing-key-file /var/lib/mecfeedmcp/snapshot-signing.key' >"$mcp_dropin_dir/10-signing.conf"
# systemd ignores an ExecStart outside [Service], so the misplaced flag must not count.
printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/usr/local/bin/mecfeed-serve --listen 0.0.0.0:8443' \
    '[Unit]' 'ExecStart=/usr/local/bin/mecfeed-serve --trusted-snapshot-key /etc/mecfeed-serve/x.pub' \
    >"$serve_dropin_dir/10-stale.conf"
stage_install >/dev/null 2>"$work_dir/dropin.err"
if grep -Fq -- 'lacks --snapshot-signing-key-file' "$work_dir/dropin.err"; then
    printf '%s\n' 'installer ignored a drop-in that supplies the signing-key flag' >&2
    exit 1
fi
grep -Fq -- 'lacks --trusted-snapshot-key' "$work_dir/dropin.err"
grep -Fq -- 'lacks --clients-file or --allow-anonymous-feeds' "$work_dir/dropin.err"
# --allow-anonymous-feeds alone satisfies the client-auth requirement.
printf '%s\n' '[Service]' 'ExecStart=' \
    'ExecStart=/usr/local/bin/mecfeed-serve --trusted-snapshot-key x --allow-anonymous-feeds' \
    >"$serve_dropin_dir/20-anon.conf"
stage_install >/dev/null 2>"$work_dir/anon.err"
if grep -Eq -- 'lacks --clients-file|lacks --trusted-snapshot-key' "$work_dir/anon.err"; then
    printf '%s\n' 'installer ignored a drop-in that supplies the serve flags' >&2
    exit 1
fi
rm -r "$mcp_dropin_dir" "$serve_dropin_dir"

# An edited logrotate fragment is kept until the operator forces the packaged one.
for fragment in "${fragments[@]}"; do
    printf '%s\n' 'custom fragment' >"$stage_root/etc/logrotate.d/$fragment"
done
stage_install >"$work_dir/fragment-kept.out" 2>&1
for fragment in "${fragments[@]}"; do
    [[ $(<"$stage_root/etc/logrotate.d/$fragment") == 'custom fragment' ]] \
        || { printf '%s\n' "reinstall overwrote edited $fragment" >&2; exit 1; }
    grep -Fqx "preserving customized logrotate fragment: $stage_root/etc/logrotate.d/$fragment" "$work_dir/fragment-kept.out"
done
MECFEEDMCP_FORCE_UNIT=1 stage_install >/dev/null 2>&1
for fragment in "${fragments[@]}"; do
    cmp -s "$packaged_fragments/$fragment" "$stage_root/etc/logrotate.d/$fragment" \
        || { printf '%s\n' "force did not replace $fragment" >&2; exit 1; }
done

# A retained matching .pub is normalized to 0644 (staged mode cannot chown).
chmod 0600 "$stage_pub"
stage_install >/dev/null
[[ $(stat -c %a "$stage_pub") == 644 ]] || exit 1

# A .pub that does not match the key, or that has inner whitespace serve would
# refuse, must stop the installer for that reason, key untouched.
matching_pub=$(<"$stage_pub")
printf '%s\n' "${matching_pub:0:8} ${matching_pub:8}" >"$stage_pub"
if stage_install >/dev/null 2>"$work_dir/inner-space.err"; then
    printf '%s\n' 'installer accepted a signing .pub with inner whitespace' >&2
    exit 1
fi
grep -Fq 'does not match' "$work_dir/inner-space.err"
grep -F "$stage_key" "$work_dir/signing.sha256" | sha256sum -c - >/dev/null
cp -- "$fresh_pub" "$stage_pub"
if stage_install >/dev/null 2>"$work_dir/mismatch.err"; then
    printf '%s\n' 'installer accepted a signing .pub that does not match the key' >&2
    exit 1
fi
grep -Fq 'does not match' "$work_dir/mismatch.err"
grep -F "$stage_key" "$work_dir/signing.sha256" | sha256sum -c - >/dev/null

# A group/world-writable /etc/mecfeed-serve is refused before any .pub is written.
open_dir_root="$work_dir/open-dir-root"
mkdir -p "$open_dir_root/etc/mecfeed-serve"
chmod 0777 "$open_dir_root/etc/mecfeed-serve"
if MECFEEDMCP_INSTALL_ROOT="$open_dir_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>"$work_dir/open-dir.err"; then
    printf '%s\n' 'installer accepted a writable signing public key directory' >&2
    exit 1
fi
grep -Fq 'is writable by group or other' "$work_dir/open-dir.err"
[[ ! -e "$open_dir_root/etc/mecfeed-serve/snapshot-signing.pub" ]] || exit 1

# A malformed signing key fails the install and the binary's own error is shown.
bad_key_root="$work_dir/bad-key-root"
mkdir -p "$bad_key_root/var/lib/mecfeedmcp"
printf '%s\n' 'not a signing key' >"$bad_key_root/var/lib/mecfeedmcp/snapshot-signing.key"
chmod 0600 "$bad_key_root/var/lib/mecfeedmcp/snapshot-signing.key"
if MECFEEDMCP_INSTALL_ROOT="$bad_key_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>"$work_dir/bad-key.err"; then
    printf '%s\n' 'installer accepted a malformed signing key' >&2
    exit 1
fi
grep -Fq 'cannot read the snapshot signing key' "$work_dir/bad-key.err"
grep -Fq 'invalid key encoding' "$work_dir/bad-key.err"

unsafe_root="$work_dir/unsafe-root"
sentinel_dir="$work_dir/sentinels"
mkdir -p "$unsafe_root/etc/mecfeedmcp" "$unsafe_root/var/lib/mecfeedmcp" "$sentinel_dir"
printf '%s\n' token-sentinel >"$sentinel_dir/tokens"
printf '%s\n' hmac-sentinel >"$sentinel_dir/hmac"
chmod 0644 "$sentinel_dir/tokens" "$sentinel_dir/hmac"
ln -s "$sentinel_dir/tokens" "$unsafe_root/var/lib/mecfeedmcp/tokens.json"
ln -s "$sentinel_dir/hmac" "$unsafe_root/etc/mecfeedmcp/audit-hmac.key"
if MECFEEDMCP_INSTALL_ROOT="$unsafe_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted unsafe token or HMAC destination' >&2
    exit 1
fi
printf '%s\n' token-sentinel | cmp -s - "$sentinel_dir/tokens"
printf '%s\n' hmac-sentinel | cmp -s - "$sentinel_dir/hmac"
[[ $(stat -c %a "$sentinel_dir/tokens") == 644 ]] || exit 1
[[ $(stat -c %a "$sentinel_dir/hmac") == 644 ]] || exit 1

pub_unsafe_root="$work_dir/pub-unsafe-root"
mkdir -p "$pub_unsafe_root/etc/mecfeed-serve"
ln -s "$sentinel_dir/hmac" "$pub_unsafe_root/etc/mecfeed-serve/snapshot-signing.pub"
if MECFEEDMCP_INSTALL_ROOT="$pub_unsafe_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted an unsafe signing public key destination' >&2
    exit 1
fi
printf '%s\n' hmac-sentinel | cmp -s - "$sentinel_dir/hmac"
[[ $(stat -c %a "$sentinel_dir/hmac") == 644 ]] || exit 1

for fragment in "${fragments[@]}"; do
    fragment_unsafe_root="$work_dir/unsafe-$fragment-root"
    mkdir -p "$fragment_unsafe_root/etc/logrotate.d"
    ln -s "$sentinel_dir/hmac" "$fragment_unsafe_root/etc/logrotate.d/$fragment"
    if MECFEEDMCP_INSTALL_ROOT="$fragment_unsafe_root" \
        MECFEEDMCP_INSTALL_SKIP_USER=1 \
        MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
        MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
        "$installer" >/dev/null 2>&1; then
        printf '%s\n' "installer accepted an unsafe $fragment destination" >&2
        exit 1
    fi
    printf '%s\n' hmac-sentinel | cmp -s - "$sentinel_dir/hmac"
    [[ ! -e "$fragment_unsafe_root/usr/local/bin/mecfeedmcp" ]] || exit 1
done

parent_unsafe_root="$work_dir/parent-unsafe-root"
parent_sentinel_dir="$work_dir/parent-sentinels"
mkdir -p "$parent_unsafe_root" "$parent_sentinel_dir"
printf '%s\n' parent-sentinel >"$parent_sentinel_dir/sentinel"
chmod 0644 "$parent_sentinel_dir/sentinel"
ln -s "$parent_sentinel_dir" "$parent_unsafe_root/var"
if MECFEEDMCP_INSTALL_ROOT="$parent_unsafe_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted an unsafe state parent directory' >&2
    exit 1
fi
printf '%s\n' parent-sentinel | cmp -s - "$parent_sentinel_dir/sentinel"
[[ $(stat -c %a "$parent_sentinel_dir/sentinel") == 644 ]] || exit 1
[[ ! -e "$parent_sentinel_dir/lib/mecfeedmcp" ]] || exit 1

skip_user_root="$work_dir/skip-user-root"
fake_bin="$work_dir/fake-bin"
mkdir -p "$skip_user_root" "$fake_bin"
printf '%s\n' '#!/usr/bin/env bash' 'exit 1' >"$fake_bin/getent"
chmod 0755 "$fake_bin/getent"
if PATH="$fake_bin:$PATH" \
    MECFEEDMCP_INSTALL_ROOT="$skip_user_root" \
    MECFEEDMCP_INSTALL_TEST_LIVE=1 \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted missing service identity with SKIP_USER=1' >&2
    exit 1
fi
[[ ! -e "$skip_user_root/etc/mecfeedmcp" ]] || exit 1

# The live-install test seam is stage-only.  Every host-facing operation must
# be disabled before the installer even inspects the package payload.
strict_live_fake_bin="$work_dir/strict-live-fake-bin"
mkdir -p "$strict_live_fake_bin"
for command in apt-get systemctl systemd-sysusers systemd-tmpfiles getent; do
    cat >"$strict_live_fake_bin/$command" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${0##*/}" >>"$MECFEEDMCP_STRICT_LIVE_MARKER"
exit 0
EOF
    chmod 0755 "$strict_live_fake_bin/$command"
done
for missing_flag in MECFEEDMCP_INSTALL_SKIP_USER MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD; do
    strict_live_root="$work_dir/strict-live-${missing_flag##*_}"
    strict_live_marker="$work_dir/strict-live-${missing_flag##*_}.marker"
    if env \
        PATH="$strict_live_fake_bin:$PATH" \
        MECFEEDMCP_STRICT_LIVE_MARKER="$strict_live_marker" \
        MECFEEDMCP_INSTALL_ROOT="$strict_live_root" \
        MECFEEDMCP_INSTALL_TEST_LIVE=1 \
        MECFEEDMCP_INSTALL_SKIP_USER=1 \
        MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
        MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
        "$missing_flag=0" \
        "$installer" >/dev/null 2>&1; then
        printf '%s\n' "installer accepted test-live mode without $missing_flag=1" >&2
        exit 1
    fi
    [[ ! -e "$strict_live_marker" ]] || {
        printf '%s\n' "test-live mode invoked a host-facing command without $missing_flag=1" >&2
        exit 1
    }
    [[ ! -e "$strict_live_root/etc/mecfeedmcp" ]] || {
        printf '%s\n' "test-live mode mutated its stage root without $missing_flag=1" >&2
        exit 1
    }
done

conflict_package="$work_dir/repeated-service-conflict"
cp -a -- "$work_dir/$package_root" "$conflict_package"
printf '%s\n' ' [Service] ' 'ReadOnlyPaths = /tmp' >>"$conflict_package/packaging/systemd/mecfeedmcp.service"
if MECFEEDMCP_INSTALL_ROOT="$work_dir/repeated-service-root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$conflict_package/packaging/lxc/install.sh" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted a repeated whitespace Service section conflict' >&2
    exit 1
fi

stale_journal_unsafe_root="$work_dir/stale-journal-unsafe-root"
stale_journal_sentinel_dir="$work_dir/stale-journal-sentinels"
mkdir -p "$stale_journal_unsafe_root/etc/systemd" "$stale_journal_sentinel_dir"
printf '%s\n' stale-journal-sentinel >"$stale_journal_sentinel_dir/mecmcp.conf"
chmod 0644 "$stale_journal_sentinel_dir/mecmcp.conf"
ln -s "$stale_journal_sentinel_dir" "$stale_journal_unsafe_root/etc/systemd/journald.conf.d"
if MECFEEDMCP_INSTALL_ROOT="$stale_journal_unsafe_root" \
    MECFEEDMCP_INSTALL_SKIP_USER=1 \
    MECFEEDMCP_INSTALL_SKIP_SYSTEMD_RELOAD=1 \
    MECFEEDMCP_INSTALL_SKIP_RUNTIME_DEPS=1 \
    "$installer" >/dev/null 2>&1; then
    printf '%s\n' 'installer accepted unsafe stale journal path with symlinked parent' >&2
    exit 1
fi
printf '%s\n' stale-journal-sentinel | cmp -s - "$stale_journal_sentinel_dir/mecmcp.conf"
[[ $(stat -c %a "$stale_journal_sentinel_dir/mecmcp.conf") == 644 ]] || exit 1
# The egress report states, per service, what systemd has in effect: a drop-in can
# clear the deny list, and an allow entry wins over it. Fake systemd: the probe
# passes, and `show <unit> -p <property>` answers from $egress_state/<unit>.<property>.
# A fresh stage root: earlier cases leave the shared one refusing to install.
stage_root="$work_dir/egress-root"
egress_fake_bin="$work_dir/egress-fake-bin"
egress_state="$work_dir/egress-state"
mkdir -p "$egress_fake_bin" "$egress_state"
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$egress_fake_bin/systemd-run"
cat >"$egress_fake_bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
    *IPEgressBytes*) printf '0\n' ;;
    'show -p '*' --value -- '*) cat -- "$MECFEEDMCP_FAKE_STATE/$6.$3" ;;
esac
EOF
chmod 0755 "$egress_fake_bin/systemd-run" "$egress_fake_bin/systemctl"
egress_set() {
    printf '%s\n' "$3" >"$egress_state/$1.$2"
}
egress_reset() {
    local unit
    for unit in mecfeedmcp.service mecfeed-serve.service; do
        egress_set "$unit" IPAddressDeny '169.254.0.0/16 fe80::/10 fd00:ec2::254/128'
        egress_set "$unit" IPAddressAllow '127.0.0.0/8 ::1/128'
        egress_set "$unit" Slice system.slice
    done
    for unit in system.slice -.slice; do
        egress_set "$unit" IPAddressDeny ''
        egress_set "$unit" IPAddressAllow ''
    done
    egress_set system.slice Slice -.slice
    egress_set -.slice Slice ''
}
egress_install() {
    PATH="$egress_fake_bin:$PATH" \
    MECFEEDMCP_FAKE_STATE="$egress_state" \
    MECFEEDMCP_INSTALL_TEST_EGRESS=1 \
    MECFEEDMCP_REQUIRE_EGRESS_FILTER="$1" \
        stage_install >"$work_dir/egress.out" 2>"$work_dir/egress.err"
}
# expect_egress <mecfeedmcp status> <mecfeed-serve status>: the report in both
# modes; strict mode passes only when both are ENFORCED.
expect_egress() {
    local strict_ok=1 unit status
    egress_install 0
    for unit in mecfeedmcp.service mecfeed-serve.service; do
        status=$1
        shift
        if ! cat "$work_dir/egress.out" "$work_dir/egress.err" | grep -Fqx "egress filter: $status ($unit)"; then
            printf '%s\n' "egress report lacks '$status ($unit)':" >&2
            cat "$work_dir/egress.out" "$work_dir/egress.err" >&2
            exit 1
        fi
        [[ "$status" == ENFORCED ]] || strict_ok=0
    done
    if egress_install 1; then
        (( strict_ok )) || { printf '%s\n' 'strict mode accepted a unit that is not ENFORCED' >&2; exit 1; }
    else
        (( ! strict_ok )) || { printf '%s\n' 'strict mode refused enforced units' >&2; exit 1; }
    fi
}
egress_reset
expect_egress ENFORCED ENFORCED
egress_set mecfeedmcp.service IPAddressDeny ''
expect_egress 'NO POLICY' ENFORCED
egress_reset
egress_set mecfeed-serve.service IPAddressDeny ''
expect_egress ENFORCED 'NO POLICY'
# An allow entry that reopens what is denied: everything, a whole denied range,
# a metadata or link-local host, or on a parent slice.
for egress_allow in '0.0.0.0/0 ::/0' '::/0' '169.254.0.0/16' '169.254.169.254/32' 'fe80::1/128' 'fd00:ec2::254/128' '10.0.0.0/8'; do
    egress_reset
    egress_set mecfeed-serve.service IPAddressAllow "127.0.0.0/8 ::1/128 $egress_allow"
    expect_egress ENFORCED 'ALLOW OVERRIDES DENY'
done
egress_reset
egress_set system.slice IPAddressAllow '0.0.0.0/0'
expect_egress 'ALLOW OVERRIDES DENY' 'ALLOW OVERRIDES DENY'
# A single-host exception, and subnets under deny-everything, are intended use.
egress_reset
egress_set mecfeedmcp.service IPAddressAllow '127.0.0.0/8 ::1/128 192.0.2.53/32 2001:db8::53/128'
egress_set mecfeed-serve.service IPAddressDeny '0.0.0.0/0 ::/0'
egress_set mecfeed-serve.service IPAddressAllow '127.0.0.0/8 ::1/128 192.0.2.0/24 2001:db8::/64'
expect_egress ENFORCED ENFORCED
egress_reset
egress_set system.slice IPAddressDeny '169.254.0.0/16'
egress_set mecfeedmcp.service IPAddressDeny ''
expect_egress ENFORCED ENFORCED
# A list that cannot be read is not a pass.
egress_reset
rm -- "$egress_state/mecfeed-serve.service.IPAddressAllow"
egress_install 0
grep -Fqx 'egress filter: ENFORCED (mecfeedmcp.service)' "$work_dir/egress.out"
grep -Fqx 'egress filter: UNKNOWN (mecfeed-serve.service)' "$work_dir/egress.err"
if egress_install 1; then
    printf '%s\n' 'strict mode accepted an unreadable allow list' >&2
    exit 1
fi
printf '%s\n' 'package smoke passed'
