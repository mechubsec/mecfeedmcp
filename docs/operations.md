# Operations

> 🚧 **Under construction.** The MCP server publishes an approved snapshot
> and can read MISP. `mecfeed-serve` serves verified snapshots with client
> authentication and abuse limits; the security review is not done. Do not deploy it.

The shared `mecmcp` crates are pinned — to `v0.42.0`.

## Layout

| Path | Role |
|---|---|
| `/usr/local/bin/mecfeedmcp` | MCP server |
| `/usr/local/bin/mecfeed-serve` | read-only TLS feed server |
| `/etc/mecfeedmcp/feed.json` | operator-authored feed config (no secrets) |
| `/var/lib/mecfeedmcp/tokens.json` | bearer-token store |
| `/etc/mecfeedmcp/audit-hmac.key` | audit HMAC key (created by the installer; `0600 mecfeedmcp`) |
| `/var/lib/mecfeedmcp/changeset-state.json` | change-set state |
| `/var/lib/mecfeedmcp/changeset-state.json.published` | number and digest of the last published version |
| `/var/lib/mecfeedmcp/snapshot-signing.key` | snapshot signing key (`0600 mecfeedmcp`, never leaves the host) |
| `/var/lib/mecfeed-snapshots` | snapshots: written by the MCP server, read by mecfeed-serve (mecfeedmcp:mecfeed-serve, setgid 2750) |
| `/etc/mecfeed-serve/tls.crt`, `tls.key` | feed-server TLS material |
| `/etc/mecfeed-serve/snapshot-signing.pub` | trusted snapshot public key (`0644 root`) |
| `/etc/mecfeed-serve/clients.json` | client list (`0640 root:root`, read through `LoadCredential`) |
| `/var/lib/mecfeed-serve/audit.jsonl` | feed server access log (`0600 mecfeed-serve`) |
| `/etc/logrotate.d/mecfeedmcp-audit`, `mecfeed-serve-audit` | daily rotation of both audit logs, 14 kept |

The installer never enables either unit. Create config and credentials first,
then `systemctl enable --now mecfeedmcp.service` (and `mecfeed-serve.service`
once TLS files exist).

After renewing the feed server's certificate, run `systemctl reload mecfeed-serve`
(or send SIGHUP). It re-reads `tls.crt`, `tls.key` and the `--client-ca` file, if
set, and reopens the access log; open connections stay up. A reload that fails logs an error and keeps the
previous certificate, so check the journal. `clients.json` still needs a restart.

## Docker

Images: `ghcr.io/mechubsec/mecfeedmcp` and `ghcr.io/mechubsec/mecfeedmcp/mecfeed-serve`
(and the matching `docker.io/mechub/...` names). Both run as uid **65532**.
The MCP image's `ENTRYPOINT` keeps `--device-mapping`, `--tokens-file`, and
`--audit-hmac-key-file`, and `--snapshot-signing-key-file` so an operator `--host` override cannot drop them.
`--audit-format json` is the correct audit sink in a container (there is no
journald socket).
Mount one host directory at `/var/lib/mecfeed-snapshots` in both containers: writable by uid 65532 for the MCP server, `:ro` for `mecfeed-serve`.

`mecfeed-serve` matches its client allowlist against the TCP peer address.
Behind Docker NAT that address is the bridge gateway, so the default
loopback-only allowlist rejects every client. Use host networking, or pass
`--allow-cidr` with the firewall addresses that should pull snapshots.

`mecfeed-serve` serves `GET`/`HEAD /feeds/{format}/{kind}` from the current
verified snapshot and answers 503 when the snapshot log does not verify.
Formats: `panos-edl`, `junos-dynamic-address`, `fortigate-threat-feed`,
`opnsense-url-table`. Kinds: `address`, `prefix`, `domain` (Junos has no
`domain`). A feed path without valid credentials gets 401, or 400 when it is not valid UTF-8;
every other path is 404.

`mecfeed-serve` requires `--feed-config` (the MCP server's `feed.json`). It reads
the operator allowlists at startup and applies them to the current snapshot on
every render, so restart it after editing `feed.json`. Older versions are
verified without them. An allowlist entry that conflicts with the current
version makes it answer 503 until a new version is published without that
entry. The packaged serve unit reads `feed.json` through
`LoadCredential`, so the file stays `0640 root:mecfeedmcp`; the MCP unit runs with
`UMask=0027` so new snapshots are group-readable by `mecfeed-serve`. Installs from
before this change kept snapshots in `/var/lib/mecfeedmcp/snapshots`. To upgrade, stop
both services first so no publish lands in the old tree. Re-run the installer with
`MECFEEDMCP_FORCE_UNIT=1`: both unit files changed, and it otherwise keeps a changed
unit as customized. Set
`snapshot_dir` to `/var/lib/mecfeed-snapshots` in `feed.json`, then follow
"Upgrading from an earlier build" below: the old snapshots are not accepted.

## Egress filtering

Both units set `IPAddressDeny=` for the IPv4 link-local range (which holds the
cloud metadata endpoints), the IPv6 link-local range and the IPv6 metadata
address, and `IPAddressAllow=localhost`. `packaging/lxc/install.sh` ends with one
line per service saying what is in effect:

| `egress filter:` | Meaning |
|---|---|
| `ENFORCED` | systemd can attach its filter here, the service has a deny list, and no allow entry is reported as overriding it. It does not check which addresses the list names. |
| `NOT ENFORCED` | systemd cannot attach its filter on this host, so neither list does anything. |
| `NO POLICY` | No `IPAddressDeny=` is in effect for the service. |
| `ALLOW OVERRIDES DENY` | An `IPAddressAllow=` entry in effect, which wins over a deny entry, is `any`, is link-local or a metadata address, or is larger than one host (loopback aside) while the deny list is not `any`. |
| `UNKNOWN` | The installer could not measure it. |

The lists are read from systemd, so drop-ins and parent slices count. With
`MECFEEDMCP_REQUIRE_EGRESS_FILTER=1` anything other than `ENFORCED` fails the
install.

To deny private networks as well, add a drop-in for `mecfeedmcp` with
`systemctl edit mecfeedmcp`, with one host entry for each private address it must
still reach, such as the DNS resolver and MISP:

```ini
[Service]
IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
IPAddressAllow=192.0.2.53/32
```

Do not add this to `mecfeed-serve`: the filter applies in both directions, and it
would cut off firewalls on those networks.

### Enforcing it where systemd cannot

Filter in a layer that does see the packets.

- **nftables inside the guest** can keep the rules per service, by user. Install
  `nftables`, add this table to `/etc/nftables.conf` and run
  `systemctl enable --now nftables`. Debian's default file starts with
  `flush ruleset`, so merge by hand if something else manages rules on the host.

  ```
  table inet mecfeed_egress {
      chain output {
          type filter hook output priority filter; policy accept;
          ct state established,related accept
          meta skuid { "mecfeedmcp", "mecfeed-serve" } ip daddr 169.254.0.0/16 counter drop
          meta skuid { "mecfeedmcp", "mecfeed-serve" } ip6 daddr { fe80::/10, fd00:ec2::254 } counter drop
      }
  }
  ```

  Check it as root. The request must fail, and the first `counter` must then show
  packets:

  ```console
  runuser -u mecfeed-serve -- curl -sS --max-time 3 http://169.254.169.254/
  nft list chain inet mecfeed_egress output
  ```

- **A hypervisor firewall**, such as the Proxmox VE guest firewall: add outbound
  drop rules for the same ranges. They apply to the whole guest.
- **Cloud metadata**: a security group often does not filter the provider's own
  metadata endpoint. Use the provider's metadata settings or a rule in the guest.

## Snapshot signing

Each published version gets `versions/<N>/snapshot.sig`. `mecfeed-serve` serves
only a current version whose signature verifies against a
`--trusted-snapshot-key`; there is no unsigned mode. Each version's digest includes
its parent's digest, so the signature on the newest version covers the whole
history.

The MCP server checks the newest version's signature when it starts, and does not
start when it is missing, damaged, wrong or from a key it does not trust. It
trusts its own signing key and each key given with `--trusted-snapshot-key`. Such
a file is at most mode `0640` and owned by root or the service user. Do not
name the server's own key there: a key given twice stops the start.

Files: `/var/lib/mecfeedmcp/snapshot-signing.key` (`0600 mecfeedmcp`, never
leaves the host) and `/etc/mecfeed-serve/snapshot-signing.pub` (`0644 root`).
The installer creates both, and its next step 5 prints the public key. To serve
from another host, copy the `.pub` to `/etc/mecfeed-serve/snapshot-signing.pub`
there. To print the public key again:

```sh
runuser -u mecfeedmcp -- mecfeedmcp --snapshot-signing-key-file /var/lib/mecfeedmcp/snapshot-signing.key --print-snapshot-signing-public-key
```

Docker: create the key once, keep the public half, make it readable by the
serve container (uid 65532), and mount it there read-only at
`/etc/mecfeed-serve/snapshot-signing.pub`:

```sh
docker run --rm -v <state_dir>:/var/lib/mecfeedmcp --user 65532:65532 <image> --init-snapshot-signing-key > snapshot-signing.pub
chmod 0644 snapshot-signing.pub
```

```sh
-v "$PWD/snapshot-signing.pub:/etc/mecfeed-serve/snapshot-signing.pub:ro"
-v "$PWD/clients.json:/etc/mecfeed-serve/clients.json:ro"
```

`clients.json` is the client list (see "Client authentication").

Rotation (systemd). Each step that changes a unit ends with
`systemctl daemon-reload` and a restart; restart alone keeps the cached unit.
Change flags in a drop-in (`systemctl edit mecfeedmcp`, `systemctl edit
mecfeed-serve`) that sets an empty `ExecStart=` and then the full new
`ExecStart=`.

1. As root, create a new key at a new path and install its public key under
   `/etc/mecfeed-serve` as `root:root` mode `0644`, so serve can read it and no
   unprivileged account can change it:

   ```sh
   pub=$(runuser -u mecfeedmcp -- mecfeedmcp --snapshot-signing-key-file /var/lib/mecfeedmcp/<new-name>.key --init-snapshot-signing-key) \
     && printf '%s\n' "$pub" | install -o root -g root -m 0644 /dev/stdin /etc/mecfeed-serve/<new-name>.pub
   ```

   A failed init installs nothing. If the new key already exists (a retry), use
   `--print-snapshot-signing-public-key` in place of `--init-snapshot-signing-key`
   in the same command.
2. Copy serve's current `ExecStart` (from `systemctl cat mecfeed-serve`) into
   the drop-in and add only `--trusted-snapshot-key /etc/mecfeed-serve/<new-name>.pub`,
   then `systemctl daemon-reload` and restart serve.
3. Save the old public key where the MCP server can read it:

   ```sh
   pub=$(runuser -u mecfeedmcp -- mecfeedmcp --snapshot-signing-key-file /var/lib/mecfeedmcp/<old-name>.key --print-snapshot-signing-public-key) \
     && printf '%s\n' "$pub" | install -o root -g mecfeedmcp -m 0640 /dev/stdin /etc/mecfeedmcp/<old-name>.pub
   ```

   If the old key is gone, copy its `.pub` from `/etc/mecfeed-serve` instead, with
   the same owner and mode. Copy the MCP unit's current `ExecStart` (from `systemctl cat mecfeedmcp`)
   into the drop-in, change `--snapshot-signing-key-file` to the new key and add
   `--trusted-snapshot-key /etc/mecfeedmcp/<old-name>.pub`, then
   `systemctl daemon-reload` and restart it. Without the old public key it does not
   start, because the newest version is still signed with the old key.
4. Publish one version.
5. Remove the old key's `--trusted-snapshot-key` from both drop-ins, then
   `systemctl daemon-reload` and restart both services.

Re-running the installer resets the units to the default key path. Keep the
rotated key's path in a drop-in, and do not replace the key at the default path
while an old `.pub` sits at the default `.pub` path: the installer stops on a
`.pub` that does not match the key.

Rotation (Docker). The images fix the key paths in `ENTRYPOINT`, and
`--snapshot-signing-key-file` cannot be given twice, so the new key is made in a
separate directory and moved into place. Arguments after the image name replace
`CMD`, so every argument serve already runs with must be passed again: at least
`--listen 0.0.0.0:8443` and each `--allow-cidr` (with none, serve allows
loopback only).

1. Create the new key in an empty directory owned by 65532 with mode `0700`,
   and keep its public half:

   ```sh
   mkdir -m 0700 next && sudo chown 65532:65532 next
   pub=$(docker run --rm -v "$PWD/next:/var/lib/mecfeedmcp" --user 65532:65532 <mcp image> --init-snapshot-signing-key) \
     && printf '%s\n' "$pub" | install -m 0644 /dev/stdin next.pub
   ```

   A failed init writes no `next.pub`. If `next/snapshot-signing.key` already
   exists (a retry), use `--print-snapshot-signing-public-key` in place of
   `--init-snapshot-signing-key` in the same command.

2. Recreate serve trusting both keys. `docker restart` cannot change mounts or
   arguments, so stop and remove the container, then `docker run` it again with
   its usual options plus `-v "$PWD/next.pub:/etc/mecfeed-serve/next.pub:ro"`
   and, after the image name,
   `--listen 0.0.0.0:8443`, each `--allow-cidr` it already had, and
   `--trusted-snapshot-key /etc/mecfeed-serve/next.pub`.
3. Stop and remove the MCP container. In its state directory (the host path mounted
   at `/var/lib/mecfeedmcp`), keep the old public key and replace the signing key. A
   plain `cp` as root leaves the files owned by root, and the container cannot
   read them:

   ```sh
   sudo install -o 65532 -g 65532 -m 0640 snapshot-signing.pub <state dir>/previous.pub
   sudo install -o 65532 -g 65532 -m 0600 next/snapshot-signing.key <state dir>/snapshot-signing.key
   ```

   `docker run` it again with its usual options and, after the image name, every
   argument it already runs with (the image's own are `--transport streamable-http
   --host 127.0.0.1 --port 30040`) plus
   `--trusted-snapshot-key /var/lib/mecfeedmcp/previous.pub`.
4. Publish one version. Then recreate the MCP container without that argument and
   delete `previous.pub`.
5. Replace the mounted `snapshot-signing.pub` with `next.pub` (`0644`) and
   recreate serve with the same arguments as before (`--listen`, each
   `--allow-cidr`, and `--client-ca` when it is used), without the extra mount and `--trusted-snapshot-key`. Then
   `sudo rm -r next`.

Upgrading from an earlier build. The MCP server and `mecfeed-serve` do not accept
snapshots written by earlier builds. Set the old ones aside and publish the feed
again. `mecfeed-serve` answers 404 until the
first publish.

With systemd/LXC:

1. `systemctl stop mecfeed-serve mecfeedmcp`
2. Re-run the installer with `MECFEEDMCP_FORCE_UNIT=1` so both units get the current
   flags. This also creates the key and the `.pub` if they are missing.
   `MECFEEDMCP_FORCE_UNIT=1` overwrites hand-edited unit files: drop-ins in
   `/etc/systemd/system/<unit>.service.d/` survive, direct edits do not. Diff the
   installed units against `packaging/systemd/` first and move local changes into
   drop-ins.
3. Set the old snapshots aside. Skip this if `/var/lib/mecfeed-snapshots` is empty:

   ```sh
   mkdir -m 0700 /var/lib/mecfeed-snapshots-old
   mv /var/lib/mecfeed-snapshots/current /var/lib/mecfeed-snapshots/versions /var/lib/mecfeed-snapshots-old/
   ```

4. `systemctl start mecfeedmcp mecfeed-serve`
5. Publish the feed again (plan, approve, apply), at most 100 entries per change. A
   change planned before the upgrade must be planned again.

With Docker:

1. Stop both containers.
2. If there is no signing key yet, run the new mecfeedmcp image once with
   `--init-snapshot-signing-key` against the existing state volume, writing
   `snapshot-signing.pub`, then `chmod 0644` it (as above). `mecfeed-serve` does not
   start without the mounted `.pub`.
3. Move `current` and `versions` out of the host directory mounted at
   `/var/lib/mecfeed-snapshots`.
4. Start both containers from the new images, serve with the `.pub` mounted read-only.
5. Publish the feed again, as above.

Serve verifies once per `current` change and serves from memory. A `.sig`
changed after that is noticed at the next publish or serve restart. A set that
does not verify answers 503 and is tried again after 5 seconds, or at once when
`current` changes.

Starting over or restoring a backup. The MCP server records the last version it
published in `<changeset_state_file>.published` and does not start when the stored
snapshots do not include it. `mecfeed-serve` answers 503 when `current` goes back
to an earlier version or disappears; it remembers this only while it runs. To put
back older snapshots, or none, on purpose:

1. Stop both services.
2. Put the snapshots in place, or move `current` and `versions` aside to start
   empty.
3. Remove `/var/lib/mecfeedmcp/changeset-state.json.published`. With Docker it is
   in the host directory mounted at `/var/lib/mecfeedmcp`.
4. Start both services. The MCP server records the version it finds.

A backup needs no such step when it is taken with both services stopped and holds
the snapshots and `/var/lib/mecfeedmcp` together.

Stored snapshots changed. Before each publish the MCP server checks that the
stored snapshots are still the ones it loaded or wrote. If they are not,
`apply_feed_change` fails, nothing is published and the change stays approved.
The server's log says what it found. To repair it:

1. Put the snapshots back, for example from a backup that holds the last
   published version.
2. Apply the change again, or plan it again if it has expired.

To keep other snapshots on purpose, follow "Starting over or restoring a backup"
above. Reading all versions takes longer as the history grows.

A publish that did not finish. If the MCP server is killed in the middle of a
publish, one of two things follows:

- It does not start, and says that the publish of version N did not finish:
  `versions/<N>` exists, but `current` still names the version before it.
  `mecfeed-serve` then answers 503 after its next restart.
- It starts, but every later `apply_feed_change` fails with `snapshot was not
  stored`, because the interrupted change set is still open.

To repair it:

1. Stop both services.
2. In the first case, move `versions/<N>` out of the snapshot directory.
3. Move `changeset-state.json` aside, but keep `changeset-state.json.published`.
   Changes that were waiting for approval or publishing must be planned again.
4. Start both services. If `get_feed` does not show the interrupted change, plan,
   approve and apply it again.

If the error says instead that the record names version N, that version was
published. Keep it, and restore `current` so that it holds N.

The packaged feed server may use 2 GB of memory and no swap (`MemoryMax` and
`MemorySwapMax` in its unit). Every
stored version is held in memory, so raise it in a drop-in if the history grows
that large. In a container, set a limit with `docker run --memory`.

## Client authentication

Every feed request needs a client listed in `--clients-file`. A request with no
or wrong credentials gets 401. A listed client asking for a feed not in its
`feeds` list gets 403. `/healthz` is open to the CIDR allowlist and needs no
credentials. `--allow-cidr` still runs first. Serve needs exactly one of
`--clients-file` and `--allow-anonymous-feeds`, the explicit opt-out to
CIDR-only access. `--client-ca` is refused with `--allow-anonymous-feeds`. The
Docker image always passes `--clients-file`, so anonymous mode there needs
`--entrypoint /usr/local/bin/mecfeed-serve` followed by the image's full
argument list from `Dockerfile.serve` (including `--listen 0.0.0.0:8443`,
because Docker clears CMD when `--entrypoint` is set), with `--allow-anonymous-feeds` in place
of `--clients-file <path>`.

The file:

```json
{"version": 1, "clients": [
  {"name": "panosvm", "basic_sha256": "<64 lowercase hex>", "feeds": ["panos-edl/address", "panos-edl/domain"]},
  {"name": "vsrx-ci", "cert_sha256": "<64 lowercase hex>", "feeds": ["junos-dynamic-address/address"]}
]}
```

Rules, all checked at startup:

- `name` matches `[A-Za-z0-9._-]{1,64}` and is unique. It is the Basic username.
  A name an SRX logs in with needs 3 to 32 letters and digits only.
- `basic_sha256` and `cert_sha256` are each exactly 64 lowercase hex characters.
  A client needs at least one. A `cert_sha256` is unique across clients.
- `feeds` is non-empty with no duplicates. Each entry is `<format>/<kind>` from
  the formats and kinds above, so `junos-dynamic-address/domain` is refused.
- Unknown fields are refused, and `version` must be `1`.
- An empty `clients` list is valid and closes every feed (all answer 401).
- The file is at most 1 MiB, and must be a regular file, not a symlink.

Add a Basic client:

1. Run `mecfeed-serve --generate-basic-password`. Stdout is the password: give
   it to the firewall. Stderr is `basic_sha256: <hex>`: put that in the file.
   The password is shown once and never stored.
2. Add the client to `clients.json`, then `systemctl restart mecfeed-serve`.

PAN-OS EDL. The source URL is `https://<serve host>:8443/feeds/panos-edl/<kind>`.
The certificate profile must trust the CA that signed serve's TLS certificate.
Client authentication takes the client's name and password. The option appears
only for an HTTPS source that has a certificate profile.

SRX Basic (Junos 25.2R1+; run on vSRX 26.2R1.7). Junos limits `user-name` to 3
to 32 and `password` to 6 to 32 characters, letters and digits only. A generated
password fits; one from an earlier build (43 characters) does not, so generate a
new one and put its hash in `clients.json`.

1. Define the CA that signed serve's certificate and commit:
   `set security pki ca-profile MECFEED-CA ca-identity MECFEED-CA`. Decide on
   revocation checking; for a CA without CRL or OCSP it is
   `set security pki ca-profile MECFEED-CA revocation-check disable`.
2. Load the certificate: `request security pki ca-certificate load ca-profile
   MECFEED-CA filename <file>`. A commit that names a CA profile with no
   certificate in an SSL profile fails.
3. Subscribe. Junos needs a `path` on every feed, so the server URL stops before
   the kind:

   ```
   set services ssl initiation profile MECFEED-TLS trusted-ca MECFEED-CA
   set security dynamic-address feed-server MECFEED url https://<serve host>:8443/feeds/junos-dynamic-address
   set security dynamic-address feed-server MECFEED tls-profile MECFEED-TLS
   set security dynamic-address feed-server MECFEED validate-certificate-attributes subject-or-subject-alternative-names
   set security dynamic-address feed-server MECFEED update-interval 300
   set security dynamic-address feed-server MECFEED feed-name mecfeed-address path address
   set security dynamic-address feed-server MECFEED feed-name mecfeed-prefix path prefix
   set security dynamic-address address-name MECFEED-ADDRESS profile feed-name mecfeed-address
   set security dynamic-address address-name MECFEED-PREFIX profile feed-name mecfeed-prefix
   ```
4. Set the login on the device, not through a change-set tool, which keeps the
   text it stages:
   `set security dynamic-address feed-server MECFEED user-name <name> password <password>`.

`<serve host>` must match serve's certificate; an IP address in the subject
alternative names worked. A policy that names `MECFEED-ADDRESS` or
`MECFEED-PREFIX` is the operator's.

SRX mTLS:

1. Issue the SRX a client certificate from a client CA, with the clientAuth
   EKU or no EKU (a serverAuth-only certificate is rejected).
2. Start serve with `--client-ca <ca.pem>`. With systemd, put the CA at
   `/etc/mecfeed-serve/client-ca.pem` (`0644 root`), copy the current
   `ExecStart` into a drop-in and add the flag, then `systemctl daemon-reload`
   and restart. With Docker, mount the CA readable by uid 65532
   (`-v "$PWD/client-ca.pem:/etc/mecfeed-serve/client-ca.pem:ro"`) and pass
   `--client-ca /etc/mecfeed-serve/client-ca.pem` after the image name,
   re-passing `--listen` and every `--allow-cidr`. `--client-ca` is
   required whenever a client has `cert_sha256`.
3. Pin the certificate: run `mecfeed-serve --print-cert-fingerprint <srx-cert.pem>`
   and put the output in the client's `cert_sha256`.
4. On the SRX, reference the local certificate in the SSL initiation profile.

Rotation. Edit the file and restart serve. A new Basic password needs a new
hash. Renewing a certificate changes its fingerprint, so update `cert_sha256`
too.

Upgrading (systemd/LXC):

1. Re-run the installer with `MECFEEDMCP_FORCE_UNIT=1`. It writes the starter
   list `{"version":1,"clients":[]}` (`0640 root:root`) if the file is absent.
2. Add the clients.
3. `systemctl daemon-reload && systemctl restart mecfeed-serve`
4. Set credentials on each firewall.

Until step 2, every feed answers 401.

Upgrading (Docker): create `clients.json`, readable by uid 65532 (`0644` is
fine: it holds only hashes of 32-byte secrets and fingerprints). Mount it at
`/etc/mecfeed-serve/clients.json:ro` and recreate the serve container.

## Limits

`mecfeed-serve` limits what one client can take. Only the request and connection
rate can be changed, and no limit can be turned off.

| Limit | Value | When exceeded |
|---|---|---|
| Open connections | 128 in total, 16 per address | closed before TLS |
| New connections per address | 60 per minute, with a burst of 60 | closed before TLS |
| TLS handshake | 10 s | closed |
| Reading a request's headers, and idle time between requests | 10 s | closed |
| Connection reuse | 60 s after it opened | the response in progress finishes, then closed |
| Download progress, while the client is slower than the server | 32 KiB in every 60 s | closed |
| Request line plus headers | 16 KiB | 431 |
| Requests per address | 60 per minute, with a burst of 60 | 429 with `Retry-After` |

An address is one IPv4 address or one IPv6 /64. Every route counts toward the
rate, including `/healthz` and failed logins.

A download may take as long as it needs while it keeps up about 1 KiB/s. A
stalled one is closed within two minutes. HTTP/2 is refused.

Firewalls share one budget when they are behind one NAT address, in one IPv6
/64, or behind Docker's port mapping. If many do, raise the rate with
`--requests-per-minute <N>`, which also sets the burst and the rate of new
connections. The 16 connections per
address cannot be raised, and an idle connection holds its place for up to 10 s.
If they reach it, use host networking for Docker, or let the firewalls connect
from separate addresses (separate /64s for IPv6).

A host outside `--allow-cidr` sees a closed connection, not a 403. Each refusal
is in the [access log](#access-log) as `client refused` with `client_ip` and a `reason`: `cidr`,
`connections-per-address`, `connections-total`, `connection-rate` or `rate`. The
log has at most one line per address and reason each minute, and at most 256 such
lines a minute in total; hosts outside `--allow-cidr` have a separate 256. After
that, one line with the reason `log-limit` says that
further refusals are not logged for now. A stalled download is logged the same way, as `download closed` with the
reason `download-stalled`. Connections closed for being idle are not logged.

## Access log

`mecfeed-serve` writes one line for each request it answers, so you can see which
version a firewall last got and who was refused. The packaged unit writes JSON to
`/var/lib/mecfeed-serve/audit.jsonl` (`--audit-log-file`) and to the journal
(`--audit-format json`). In a container the lines go to stderr. They stay on this
host: nothing forwards them.

The last version each client got, by feed, and when. It also reads the rotated files:

```sh
zcat -f /var/lib/mecfeed-serve/audit.jsonl* | jq -rR 'fromjson? | select(.fields.result == "ok") | [.timestamp, .fields.caller, .fields.feed, .fields.version] | @tsv' | sort | awk -F'\t' '{ last[$2 "\t" $3] = $4 "\t" $1 } END { for (key in last) print key "\t" last[key] }'
```

| Field | Value |
|---|---|
| `caller` | the client's name in `clients.json`, also after a wrong password; else empty |
| `identity_mechanism` | `basic` or `client-cert` once the client has proved who it is, else `none` |
| `authorization` | `denied`, `allowed` (an identified client) or `no_auth` |
| `result` | `ok`, `denied` or `error` |
| `reason` | why it was refused or failed, for example `bad-password` or `not-verified` |
| `client_ip`, `method`, `status`, `duration_ms`, `bytes` | the request and its answer |
| `feed` | for example `panos-edl/address`; `other` for anything that is not a feed |
| `version`, `snapshot_digest` | the snapshot served, on 200 and 304 |

- **A 200 means served, not received.** If the client then stalls, a second line
  has the reason `download-stalled`, unless the [log limit](#limits) is reached.
- **Not logged:** passwords, user names that are not in `clients.json`, paths,
  queries, a `/healthz` answered 200, failed TLS handshakes (including a client
  certificate from the wrong CA), and requests refused before they are understood,
  such as headers over 16 KiB. Requests over the rate share one line a minute,
  within the same log limit.
- **`RUST_LOG` filters stderr, not the file.** A value such as `warn` or
  `mecfeed_serve=debug` hides the lines there. In a container, add `audit=info` to
  it, for example `mecfeed_serve=debug,audit=info`.
- **Size.** One address can write at most 60 lines a minute, roughly 30 to 40 MB a
  day. Many hostile addresses in `--allow-cidr` can write that much each. Rotation
  runs daily, and `maxsize 100M` only counts when logrotate runs. To check the
  size every hour, run `systemctl edit logrotate.timer` and add:

  ```ini
  [Timer]
  OnCalendar=
  OnCalendar=hourly
  ```
- **If the disk fills up,** feeds are still served and lines are missing from the
  file without a warning. The journal still gets them. If the file cannot be
  opened at startup, the server does not start.
- **An existing install** needs the new unit (`MECFEEDMCP_FORCE_UNIT=1`) to get
  the file. Until then the lines go to the journal only. That flag also replaces
  edited logrotate fragments.

## Tokens and audit

Match the rest of the mecmcp fleet: bearer tokens in
`/var/lib/mecfeedmcp/tokens.json` mode `0600`, owned by `mecfeedmcp`. The
audit HMAC key is `/etc/mecfeedmcp/audit-hmac.key`, created by the installer.
A container keeps it at `/var/lib/mecfeedmcp/audit-hmac.key`, and the binary
generates it on first start if it is absent. Each plan, approval, waiver,
publish, and rollback writes an audit event. The approver reads
`get_feed_change` before `approve_feed_change`.

`feed.json` holds operator prefix and domain allowlists. It never holds a
MISP API key. Name the key with `misp.api_key_env` or `misp.api_key_file`
(absolute path, mode `0600`). `misp.base_url` is an `https://` origin only.
`list_indicators` and `search_indicators` read mapped MISP attributes; they
do not plan or publish. OpenCTI is not wired.
