# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing mecfeedmcp from
https://github.com/mechubsec/mecfeedmcp on a user's behalf. Follow the steps in
order and stop for the user's answer where a step says so. Show every command
before you run it.

> **Status gate.** mecfeedmcp has no release yet and its README says it is not
> usable. This guide is written for the first usable release and reads the
> state of the project at run time, in step 2. If step 2 finds no release, or
> the README of the release tag still says "Under construction", **stop and
> tell the user**. Do not install from `main` and do not build from source.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential, token and key files must be mode `0600` (exception: the public
  snapshot key and `clients.json`, see step 6). If one is wider, stop and tell
  the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Never publish, approve or roll back a feed as part of the install.

## Project facts

Facts below come from the repository at the time of writing; there is no
release to check them against yet. Re-read the release's own `docs/operations.md`
and `packaging/` and report any difference before relying on them.

| | |
|---|---|
| Repository | `mechubsec/mecfeedmcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `mecfeedmcp_<version>_amd64.tar.gz` plus `.sha256` and `.cosign.bundle`. The packaging script embeds a date and commit in the name (`mecfeedmcp_0.1.0.<date>.<sha12>_amd64`), so list the release's assets instead of building the name |
| Binaries | `mecfeedmcp` (the MCP server) and `mecfeed-serve` (the feed web server firewalls pull from) |
| Images | `ghcr.io/mechubsec/mecfeedmcp:<version>` and `ghcr.io/mechubsec/mecfeedmcp/mecfeed-serve:<version>` (also `docker.io/mechub/mecfeedmcp` and `docker.io/mechub/mecfeed-serve`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (images) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` (one run per image) |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| MCP endpoint | `http://127.0.0.1:30040/mcp` (HTTP) or stdio |
| Feed endpoint | `https://<host>:8443/feeds/<format>/<kind>` from `mecfeed-serve` (TLS only) |
| LXC layout | users `mecfeedmcp` and `mecfeed-serve`; config `/etc/mecfeedmcp/` (`feed.json`, `credentials.env`, `audit-hmac.key`) and `/etc/mecfeed-serve/` (`tls.crt`, `tls.key`, `snapshot-signing.pub`, `clients.json`); state `/var/lib/mecfeedmcp/` (`tokens.json`, `snapshot-signing.key`, `changeset-state.json`, `changeset-state.json.published`), snapshots `/var/lib/mecfeed-snapshots/`; units `mecfeedmcp.service`, `mecfeed-serve.service` |
| Platform | Linux; the LXC package targets Debian 13 |
| Source credentials | A MISP API key, named in `feed.json` by `misp.api_key_env` or `misp.api_key_file`; never in JSON |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file. If there is no release, apply the status gate above and stop:

```sh
tag=$(gh release view --repo mechubsec/mecfeedmcp --json tagName --jq .tagName)
# without gh (the latest published release, not just the highest tag):
# tag=$(curl -fsSL https://api.github.com/repos/mechubsec/mecfeedmcp/releases/latest \
#   | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
version=${tag#v}
curl -fsSL "https://raw.githubusercontent.com/mechubsec/mecfeedmcp/$tag/README.md" | grep -iE 'under construction|not usable'
```

If that prints anything, the release is not usable: stop and tell the user.

Download only that tag's tarball assets into a new, empty directory and verify
them. The checksum proves the download is intact; the signature proves it came
from this project's release workflow.

```sh
mkdir mecfeedmcp-install && cd mecfeedmcp-install
gh release download "$tag" --repo mechubsec/mecfeedmcp --pattern '*_amd64.tar.gz*'
tarball=$(ls ./*_amd64.tar.gz | head -1 | sed 's#^\./##')

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/mecfeedmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`). If the release has no `.cosign.bundle`,
stop. A release whose tarball
was signed by the `workflow_dispatch` backfill carries a different trigger and
ref in its certificate, so these flags will reject it: stop and tell the user,
who decides whether to accept it. Do not loosen the flags yourself.

For Docker, pull both images at that version, resolve each digest, verify each
digest and run them by digest. The digest is the bytes you verified; the tag
can move.

```sh
for name in mecfeedmcp mecfeedmcp/mecfeed-serve; do
  repo=ghcr.io/mechubsec/$name
  docker pull "$repo:$version"
  image=$(docker image inspect "$repo:$version" --format '{{index .RepoDigests 0}}')
  cosign verify \
    --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-repository mechubsec/mecfeedmcp \
    --certificate-github-workflow-trigger push \
    --certificate-github-workflow-ref "refs/tags/$tag" \
    "$image"
  echo "$name $image"
done
```

Keep the two `$image` values (MCP and serve). If `cosign` or `docker` reports
`DENIED` for a public image, a stale registry login is the usual cause: run
`docker logout ghcr.io` or point `DOCKER_CONFIG` at an empty directory, then
retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected (verify
  against what you read; report any difference):
  - system users `mecfeedmcp` and `mecfeed-serve` through `systemd-sysusers`,
    and the directories from `packaging/systemd/mecfeedmcp.tmpfiles`
    (`/etc/mecfeedmcp`, `/var/lib/mecfeedmcp`, `/etc/mecfeed-serve`,
    `/var/lib/mecfeed-serve`, and the shared setgid snapshot directory
    `/var/lib/mecfeed-snapshots`);
  - `/usr/local/bin/mecfeedmcp`, `/usr/local/bin/mecfeed-serve` and both unit
    files; it does not enable or start either service;
  - a `feed.json.example`, an empty `tokens.json`, an audit HMAC key, a
    snapshot signing key (created once, never replaced) with its public half
    in `/etc/mecfeed-serve/snapshot-signing.pub`, and an empty `clients.json`
    (so every feed answers 401 until a client is added);
  - `mecfeedmcp-audit` and `mecfeed-serve-audit` in `/etc/logrotate.d/`;
  - `apt-get install` of `curl`, `ca-certificates` and `logrotate`;
  - a probe of whether systemd's egress filter is enforced, reported as
    informational;
  - no listening port of its own. It makes no network calls other than
    `apt-get`.
- Both unit files in `packaging/systemd/`: the hardening flags, the bind
  addresses (`mecfeedmcp` on `127.0.0.1:30040`; `mecfeed-serve` on
  `0.0.0.0:8443`), and that neither passes `--allow-no-auth` or
  `--allow-anonymous-feeds`.
- The release's README, `SECURITY.md` and `docs/operations.md`. Summarize them,
  including whatever they still list as not done.
- The token scope you intend to mint (see step 4).
- The tarball's `BUILD-INFO` and `SBOM.cdx.json` are present.

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user, MCP server only: no token, no listening
     port. Stdio carries no caller context, so token scopes do not apply to
     it. Only the read tools work over stdio: planning and publishing need HTTP and a
     token, and firewalls need `mecfeed-serve`.
   - *HTTP service in Docker* (`--transport streamable-http`), MCP server and
     feed server as two containers sharing one snapshot directory.
   - *HTTP service in a Debian 13 LXC* (the package, both binaries).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
3. **Which feed sources to add.** Today that is MISP only (read-only; OpenCTI
   is not wired). The user writes `feed.json` (start from
   `config/feed.json.example`) with `misp.base_url` (an `https://` origin) and
   names the API key by `misp.api_key_env` or `misp.api_key_file` (absolute
   path, mode `0600`). Put prefix and domain allowlists (`own_prefixes`,
   `allow_cidrs`, `allow_domain_suffixes`) in the same file; ask the user for
   their own prefixes and partner or CDN ranges so the validators can reject
   them.
4. **Which firewalls will pull the feeds**, in which format (`panos-edl`,
   `junos-dynamic-address`, `fortigate-threat-feed`, `opnsense-url-table`; the
   last two are untested on devices, so say so) and
   kind (`address`, `prefix`, `domain`; Junos has no `domain`), and how each
   authenticates (HTTP Basic or mTLS). **Where firewalls will pull from, and
   whether that endpoint is internet-reachable.** Recommend an internal
   address, a client CIDR allowlist (`--allow-cidr`) and a client list; never
   expose `mecfeed-serve` to the internet without the user's explicit say-so.
   The user supplies the TLS certificate and key for `mecfeed-serve`; do not
   generate a self-signed pair without telling the user which clients must
   then trust it.
5. **Access.** Start with a read-only token: `--tools '*'` grants the read
   tools only (`get_feed`, `get_feed_change`, `get_feed_history`,
   `list_indicators`, `search_indicators`). The change tools (`plan_feed_change`,
   `approve_feed_change`, `apply_feed_change`, `rollback_feed`) must be named
   explicitly and only if the user asks.

Safety defaults you must keep and state to the user:

- Feed changes go through plan, approve and apply (publish); the approver
  reads `get_feed_change` first and is a different principal than the planner.
  Do not pass `--lab-mode` or `--allow-no-auth`.
- Snapshots are signed; `mecfeed-serve` refuses an unverified snapshot (503).
- `mecfeed-serve` serves only GET/HEAD on a fixed route set and has no write
  API.
- Never publish or roll back a feed as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<misp-api-key>`, `<password>`), and wait for the user's approval.
Then check the modes of the files the user wrote (`stat -c '%a %n'`);
`credentials.env`, any API-key file, TLS key and `tokens.json` must be `600`
(the TLS key must be readable by the `mecfeed-serve` user).

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the users, directories, keys and units and leaves both services
stopped. The unpacked directory name is the tarball name without `.tar.gz`:

```sh
dir=${tarball%.tar.gz}
pct push <vmid> "$tarball" /tmp/pkg.tar.gz
pct exec <vmid> -- bash -lc "cd /tmp && tar xzf pkg.tar.gz && cd $dir && ./packaging/lxc/install.sh"
```

Then follow the installer's printed next steps: create
`/etc/mecfeedmcp/feed.json` from the example, create
`/etc/mecfeedmcp/credentials.env` (`mecfeedmcp:mecfeedmcp`, mode `0600`; the
user fills it with the variable that `misp.api_key_env` names), place the TLS
files in `/etc/mecfeed-serve/`, and add feed clients with
`mecfeed-serve --generate-basic-password` (stdout is the password for the
firewall, stderr is the `basic_sha256` for `clients.json`; show the user only
where the password went, never its value). The snapshot public key the
installer prints is not a secret.

**Docker.** Follow `docs/operations.md` "Docker" and "Snapshot signing" in the
release: one host directory at `/var/lib/mecfeed-snapshots` in both containers
(writable by uid 65532 for the MCP server, `:ro` for serve), the MCP state
directory at `/var/lib/mecfeedmcp`, `snapshot-signing.pub` and `clients.json`
mounted read-only into serve, with each `$image` from step 2 (by digest). The
image ENTRYPOINTs already supply the config, token, audit-key and
signing-key paths; do not repeat them. Behind Docker NAT serve sees the bridge
gateway as the peer, so use host networking or pass `--allow-cidr` with the
firewall addresses.

**Stdio.** Copy `bin/mecfeedmcp` from the verified tarball to a user-owned path
with mode 0755. The tarball binary is Linux x86_64 and needs a recent glibc: check `uname -sm` and `ldd --version` first, and if the host is macOS, Windows, ARM or an older Linux, do not offer this path; use Docker (stdio in a container) or a source build the user approves instead. Check the flags with `mecfeedmcp --help` before registering. The server will not start without its snapshot signing key, so, with the
user's approval, create it once at a user-owned `0600` path first with
`mecfeedmcp --snapshot-signing-key-file <path> --init-snapshot-signing-key`
(it prints the public key, which is not a secret, and which `mecfeed-serve`
needs as `--trusted-snapshot-key`).
The client launches it with `--device-mapping <absolute path to feed.json>` and
the snapshot and state paths that `feed.json` and `--snapshot-signing-key-file`
name, and any `misp.api_key_env` variable in the client's environment; do not
write its value into the MCP config.

**Mint the read-only token (HTTP).** Check `mecfeedmcp token add --help` first.
Redirect stdout to a `0600` file (`umask 077`) so the secret never enters your
context, do not read that file, and tell the user its path. The user copies the
secret into their client's secret store or an environment variable. LXC, as
the service user so the token store stays readable by the service:

```sh
pct exec <vmid> -- bash -lc "umask 077; runuser -u mecfeedmcp -- mecfeedmcp --device-mapping /etc/mecfeedmcp/feed.json token add \
  --tokens-file /var/lib/mecfeedmcp/tokens.json \
  --name my-client --devices '*' --tools '*' > /root/my-client.token"
```

Start the services (the installer never does) and, if already running, reload
the token store:

```sh
pct exec <vmid> -- systemctl enable --now mecfeedmcp.service
pct exec <vmid> -- systemctl enable --now mecfeed-serve.service   # only once TLS files and clients.json exist
pct exec <vmid> -- systemctl kill -s HUP mecfeedmcp.service      # if already running
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `MECFEEDMCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30040/mcp"` and
  `"headers": {"Authorization": "Bearer ${MECFEEDMCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.mecfeed]`, with
  `url = "http://127.0.0.1:30040/mcp"` and `bearer_token_env_var = "MECFEEDMCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: a `command` of the binary path with the arguments above.

Restart or reload the client. The MCP server is on a loopback address; for
remote clients use an SSH tunnel or a TLS reverse proxy, never
`--allow-no-auth`.

## 7. Verify and report

- Call `get_feed` and `get_feed_history`, then one read-only source tool such as
  `list_indicators` (needs the MISP key), against the **one** feed and source
  the user named. Do not call a change tool.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30040/mcp -H 'content-type: application/json' -d '{}'` on the
  Docker host, or inside the guest for LXC (`pct exec <vmid> -- curl ...`). It
  should print `401` (up, rejecting unauthenticated callers). `000` means
  nothing is listening and `421` means the allowed-host list is wrong.
- For `mecfeed-serve`: `curl --cacert <ca.pem> https://<host>:8443/healthz`
  should answer without credentials from an allowed CIDR, and
  `.../feeds/<format>/<kind>` without credentials should answer `401`. With
  credentials, `404` means nothing has been published yet, and `503` means the
  stored snapshots do not verify.
- Re-check that `credentials.env`, any API-key file, the TLS key and
  `tokens.json` are mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`mecfeedmcp token list --tokens-file ...` shows names
  and scopes, never secrets), the safety mode, which firewalls are expected to
  pull from where, and how to uninstall: stop and disable both units, remove
  `/usr/local/bin/mecfeedmcp`, `/usr/local/bin/mecfeed-serve`, the units,
  `/etc/logrotate.d/mecfeedmcp-audit`, `/etc/logrotate.d/mecfeed-serve-audit`,
  `/etc/mecfeedmcp`, `/etc/mecfeed-serve`, `/var/lib/mecfeedmcp`,
  `/var/lib/mecfeed-serve`, `/var/lib/mecfeed-snapshots` and the two users
  (LXC); remove both containers and the state and snapshot directories
  (Docker); or delete the client config entry and the binary (stdio). Tell the
  user the firewalls' feed subscriptions are theirs to remove.

Never use production firewalls, real customer indicators or real credentials to
test the install.
