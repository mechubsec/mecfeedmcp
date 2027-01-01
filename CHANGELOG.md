# Changelog

## 0.1.0 — unreleased

- `mecfeed-serve --generate-basic-password` prints 32 hexadecimal characters (128 random bits) instead of 43 base64url characters, which Junos refuses as a feed-server password. Passwords already in `clients.json` keep working; an SRX needs a new one. The SRX subscription steps in `docs/operations.md` are corrected: Junos needs a `path` on each feed.
- SIGHUP reloads the MCP server's listener TLS certificate and key, so a renewal no longer needs a restart (mechubsec/mecmcp#697). New handshakes get the new pair and open connections stay up. If the new pair is unusable the old one keeps serving and an error is logged.
- SIGHUP (`systemctl reload mecfeed-serve`) re-reads `--tls-cert`, `--tls-key` and `--client-ca` in `mecfeed-serve` (mechubsec/mecfeedmcp#71). New handshakes get the new files and open connections stay up. If they are unusable or do not match, the previous ones keep serving and an error is logged. An existing install needs the new unit (`MECFEEDMCP_FORCE_UNIT=1`) for `systemctl reload`.
- The rustls crypto provider is aws-lc-rs (installed explicitly at startup), not ring: TLS now offers the X25519MLKEM768 hybrid post-quantum key exchange by default, and `ring` is out of the dependency graph.
- **Behaviour change:** `--lab-mode` is the shared mecmcp flag and approves a change set on creation (a `LabMode` waiver, `approver` null), so `plan_feed_change` and `rollback_feed` return an already-approved change. Calling `approve_feed_change` after planning is no longer needed and is refused because the set is already approved. Outside lab mode nothing changes. mecmcp is pinned at v0.42.0.
- Workspace scaffold: `mecfeedmcp-core`, `mecfeedmcp`, `mecfeed-serve`.
- CI, cargo-deny, cargo-audit, gitleaks, CodeQL, packaging conformance.
- Distroless images and the mecmcp v0.40.0 release pipeline.
- Images for `linux/amd64` and `linux/arm64`, each built on a native runner; the
  post-release Trivy scan covers both (mechubsec/rustjunosmcp#648).
- Images run on `distroless/base-nossl-debian13` (plus `libgcc_s.so.1` and its dpkg record), not `cc-debian13`, so they carry no `libssl3t64` or its unfixed CVE-2026-124709.
- Indicator checks reject special-purpose ranges and overly broad prefixes.
- `mecfeedmcp-core` admits indicators, versions immutable snapshots, and renders vendor feed documents.
- A domain's final label must start with a letter. Publishing re-checks the live set, and republishing an earlier snapshot names that snapshot and the current latest.
- Validation errors bound the value they echo.
- Each feed document is one format and one indicator kind. Junos has no domain document.
- A name whose last two labels are a known multi-label public suffix needs one more label.
- The MCP server publishes a snapshot only after an approved change-set digest still matches. An unapproved digest is not written.
- Feed change-control writes an audit event, and the actor type comes from the caller token. `get_feed_change` shows the canonical rows and the diff against the current snapshot, and refuses the preview when that snapshot no longer matches the stored plan.
- `list_indicators` and `search_indicators` read mapped MISP attributes over HTTPS. The API key is a file or environment reference. Operator prefix and domain allowlists load from `feed.json`.
- `mecfeed-serve` serves the current verified snapshot at `/feeds/{format}/{kind}` with ETag/If-None-Match and fails closed when the log does not verify.
- The packaged MCP server and mecfeed-serve share /var/lib/mecfeed-snapshots; serve reads feed.json through systemd LoadCredential.
- The MCP server verifies stored history without the operator allowlists, so a new allowlist entry that matches an old version no longer stops it starting.
- **Breaking:** published snapshots are signed with Ed25519 and mecfeed-serve serves only a current snapshot whose signature verifies. New required flags: `--snapshot-signing-key-file` (mecfeedmcp, to publish) and `--trusted-snapshot-key` (mecfeed-serve). The installer creates the key. Upgrading requires re-running the installer with `MECFEEDMCP_FORCE_UNIT=1` (or adding the flags to customized units by hand), because the installer keeps any unit that differs from the package and both services fail to start without the new flags. See docs/operations.md, "Snapshot signing".
- **Breaking:** a version's digest includes its parent's digest, so the newest signature covers the whole history, and the MCP server verifies that signature when it starts. Snapshots from earlier builds are not accepted: set them aside and publish the feed again (docs/operations.md, "Upgrading from an earlier build"). After a key rotation, give the MCP server the old public key with the new `--trusted-snapshot-key` until one version is published.
- **Breaking:** mecfeed-serve serves feeds only to clients listed in `--clients-file`, authenticated by HTTP Basic (generated password, stored as SHA-256) or by a client certificate pinned by fingerprint under `--client-ca`. `--allow-anonymous-feeds` restores CIDR-only access. The installer writes an empty `/etc/mecfeed-serve/clients.json`, so feeds answer 401 until clients are added. Upgrading requires re-running the installer with `MECFEEDMCP_FORCE_UNIT=1` (or adding the flags to customized units by hand), because the installer keeps any unit that differs from the package and serve fails to start without one of the new flags. See `docs/operations.md`, "Client authentication".
- A change planned without `expires_at` can be previewed and applied later. The default expiry was worked out again each time, so the digest stopped matching one second after planning.
- `mecfeed-serve` limits connections (128 in total, 16 per address), requests and new connections (60 of each per minute per address; `--requests-per-minute`), header size (16 KiB), idle time (10 s) and connection reuse (60 s), and closes a download that takes less than 32 KiB in 60 s. A host outside `--allow-cidr` now sees a closed connection instead of a 403, and HTTP/2 is refused. See `docs/operations.md`, "Limits".
- `mecfeed-serve` writes an access log: one audit line per answered request with the client, feed, result and snapshot version served. New flags `--audit-log-file` and `--audit-format`; the packaged unit writes `/var/lib/mecfeed-serve/audit.jsonl`. Logs go to stderr instead of stdout, and the `feed request denied` line is gone. See `docs/operations.md`, "Access log".
- The installer sets up daily rotation for both audit logs. Until now the package did not include it, so the MCP server's `audit.jsonl` grew until an operator set it up.
- A fuzz target for the `mecfeed-serve` request path (`fuzz/`); `cargo test` replays its seeds.
- The MCP server records the last version it published (`<changeset_state_file>.published`) and does not start when the stored snapshots do not include it; `mecfeed-serve` answers 503 when `current` goes back while it runs. See docs/operations.md, "Starting over or restoring a backup".
- Stored snapshot files have a size limit: 64 MiB for `snapshot.json`. The packaged `mecfeed-serve` unit has `MemoryMax=2G`.
- The MCP server checks the stored snapshots again before each publish and refuses when they changed. See docs/operations.md, "Stored snapshots changed".
- The MCP server names a version whose publish did not finish, and docs/operations.md has the repair steps.
- `mecfeed-serve` retries a snapshot set that does not verify every 5 seconds at most, writes at most 256 refusal lines a minute (and 256 for hosts outside `--allow-cidr`), escapes and shortens error text in its log, and sends the real `Content-Length` on HEAD.
- A refused `plan_feed_change` or `rollback_feed` names the entry and the rule, for example `feed change was not admitted: entry 1: indicator is in a reserved range`. Positions count from 0. The text never repeats the indicator.
- The installer's egress report asks systemd which `IPAddressDeny` list is in effect instead of reading the unit file, so a drop-in that clears it is reported as `NO POLICY`, not `ENFORCED`.
- The installer's egress report covers `mecfeed-serve` as well as `mecfeedmcp`, one line per service, including the lists of parent slices. An `IPAddressAllow=` entry that overrides the deny list is reported as `ALLOW OVERRIDES DENY`, not `ENFORCED`. docs/operations.md has a new "Egress filtering" section. No unit changed.
- Docs: a threat model for `mecfeed-serve` (`docs/threat-model.md`).
- Docs: every threat-model risk except R7 is accepted for 0.1.0. The FortiGate and OPNsense formats are marked untested on devices (mechubsec/mecfeedmcp#92), and the LXC path of the audit HMAC key is corrected.
- Docs: README `Install with your agent` prompt and `guides/agent-install.md`. The guide stops while the project has no usable release.
- Docs: the end-to-end lab validation with MISP, PAN-OS and vSRX (`docs/lab-validation.md`).
