# mecfeedmcp reference

Detail behind the [README](../README.md). The project is under construction and has no release; do not deploy it.

## What it is for

"Block this indicator on every firewall" is a common containment action, often done by hand or by a playbook with no deterministic guardrails. `mecfeedmcp` makes it a governed change:

1. **Read** indicators (IPs, CIDRs, domains) from MISP, read-only. OpenCTI is not wired.
2. **Propose** a feed change as a [`mecmcp`](https://github.com/mechubsec/mecmcp) change set. The model proposes; deterministic validators decide.
3. **Validate** before approval (see "Admission rules").
4. **Approve** the exact digest: a human principal other than the planner. `--lab-mode` waives this second principal.
5. **Publish** a new immutable, numbered, signed snapshot. A firewall that subscribes to the feed picks it up on its next refresh, with no config commit per indicator. Rollback republishes an earlier version.

## Components

| Component | Role |
|---|---|
| `mecfeedmcp-core` | Indicator model, validators, allowlists, expiry, versioning, rollback and per-vendor renderers. Pure logic, no I/O. |
| `mecfeedmcp` | The MCP server (stdio and Streamable HTTP): MISP reader, change-set lifecycle (plan, approve, apply), audit. The component that changes a feed. |
| `mecfeed-serve` | The HTTPS server firewalls pull from. A separate binary and image. It serves published snapshots read-only, with no write API and no knowledge of approvals. |

## Admission rules

A change is admitted whole or not at all.

- At most 100 entries per change. They are added to the current feed; an entry already live is refused as a duplicate.
- Private and reserved ranges are refused, as are your own prefixes (`own_prefixes`) and allowlisted prefixes and domain suffixes (`allow_cidrs`, `allow_domain_suffixes`).
- Prefixes shorter than /24 (IPv4) or /48 (IPv6) are refused.
- Every entry expires: after 7 days by default, 30 days at most. Expired entries are left out when the feed is served.

## Feed configuration

The MCP server reads `feed.json`, named by `--device-mapping` (`-f`). `mecfeed-serve` reads the same file with `--feed-config`. There is an [example](../examples/feed.example.json). Unknown fields are refused, and the file holds no secrets.

| Field | Meaning |
|---|---|
| `version` | Must be `1` |
| `tenant` | Tenant name recorded on each change set |
| `changeset_state_file` | Absolute path of the change-set state file (or use `--state-file`) |
| `snapshot_dir` | Absolute snapshot directory. Default `/var/lib/mecfeed-snapshots` |
| `approval_ttl_secs` | How long an approval stays valid. Default 900 (`--approval-timeout-secs`) |
| `own_prefixes`, `allow_cidrs`, `allow_domain_suffixes` | Values that must never enter the feed |
| `misp` | Optional: `base_url` (`https://` origin only), exactly one of `api_key_env` or `api_key_file` (absolute path, mode `0600`), and optionally `ca_pem_path` for a private CA |

A token with `--tools '*'` can call only the read tools; `plan_feed_change`, `approve_feed_change`, `apply_feed_change` and `rollback_feed` must be named.

## Feed formats

Feeds are at `/feeds/<format>/<kind>`. Formats: `panos-edl` (PAN-OS External Dynamic List), `junos-dynamic-address` (SRX dynamic address), `fortigate-threat-feed` (FortiGate external threat feed) and `opnsense-url-table` (OPNsense URL table alias). Kinds: `address`, `prefix`, `domain`; Junos has no `domain` feed. Each firewall needs a one-time subscription.

The `fortigate-threat-feed` and `opnsense-url-table` formats are untested on devices. Their device runs are tracked, with OpenCTI as a source, in [#92](https://github.com/mechubsec/mecfeedmcp/issues/92) and are not part of 0.1.0.

## `mecfeed-serve` security design

- Rust with rustls (no OpenSSL) and `#![forbid(unsafe_code)]`; `cargo-deny` and `cargo-audit` run in CI.
- GET and HEAD only on a fixed set of routes: no directory listing, uploads or admin endpoints.
- TLS only. Clients authenticate with HTTP Basic or a client certificate, behind a client CIDR allowlist (loopback only unless `--allow-cidr` is given). `--allow-anonymous-feeds` turns client authentication off.
- Each snapshot is signed with Ed25519, and each version's digest includes its parent's, so the newest signature covers the whole history. A snapshot set that does not verify is not served (503). The MCP server makes the same check when it starts, and also refuses a set that lacks the last version it published. A stored `snapshot.json` is at most 64 MiB. `ETag` and `If-None-Match` let a client fetch only on change; neither firewall in the [lab validation](lab-validation.md) sent one.
- Connections, request rate, header size, idle time and stalled downloads are limited; see [Limits](operations.md#limits).
- Each answered feed request writes one audit line with the client, feed, result and snapshot version; see [Access log](operations.md#access-log).
- **Not done:** the security review.

Images follow mecmcp's [container standard](https://github.com/mechubsec/mecmcp/blob/main/docs/DOCKER-STANDARD.md) and [packaging standard](https://github.com/mechubsec/mecmcp/blob/main/docs/PACKAGING.md): distroless, uid 65532, no shell. The release workflows build linux/amd64 and linux/arm64 images, but nothing has been released.

## Lab validation

The [lab validation](lab-validation.md) records an end-to-end run with MISP, PAN-OS and vSRX, and how to repeat it.

## Related work outside this repository

- [`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp), [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) and [`rustopnsmcp`](https://github.com/mechubsec/rustopnsmcp) have read-only feed status tools. [`rustfortimcp`](https://github.com/mechubsec/rustfortimcp) does not yet.
- A mechub console for feed history and approvals is planned. It would use this server's change-set flow and never bypass its approval.

## Agent-guided install of a release

[guides/agent-install.md](../guides/agent-install.md) is written for the first usable release and stops until there is one. History: [mecmcp#424](https://github.com/mechubsec/mecmcp/issues/424).
