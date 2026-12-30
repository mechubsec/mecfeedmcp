# mecfeed-serve access log: plan

Spec: `docs/superpowers/specs/2026-12-30-serve-access-log-design.md`. It is the authority.

## Global constraints

- `mecmcp-audit` comes from the workspace pin. No other new dependency; `Cargo.lock` gains no package.
- Never log the `Authorization` header, an unlisted user name, a raw path, a query or any other header.
- `#![forbid(unsafe_code)]`, doc comments on public items, early returns, descriptive names.
- Commit messages end with `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`.
- Do not push, open a PR, merge, tag, or touch any lab device or server.

## Task 1: the access log in `mecfeed-serve`

Files: `crates/mecfeed-serve/Cargo.toml`, `Cargo.lock`, `src/access.rs` (new), `src/main.rs`,
`src/clients.rs`, `src/limits.rs`, `src/limits_test.rs`, `tests/sighup_reloads_tls.rs`.

**Sinks.** `Args` gains `--audit-log-file <PATH>` (optional) and `--audit-format text|json` (default
`text`; clap refuses anything else). Replace the `tracing_subscriber::fmt()` setup with
`mecmcp_audit::init_tracing(&AuditConfig { format, audit_log_file, redaction: None, journald: false,
otel: None })`. Call it after `--generate-basic-password` and `--print-cert-fingerprint` have
returned, and before the client list is read. A file that cannot be opened stops startup with the path in
the error. Drop the `tracing-subscriber` dependency if nothing uses it any more.

**SIGHUP.** The existing loop first reopens the returned `AuditFileSink`, if any, then reloads TLS.
Each logs its own success or failure, and neither failure stops the other.

**The line.** `access.rs` holds one middleware and the types handlers use to report to it.

- Handlers put facts in the response's extensions: the feed label, the identified client and
  mechanism, the reason, and the served version and snapshot digest. The middleware reads them,
  measures the time and emits one `tracing::info!(target: "audit", ..., "audit")` with exactly the
  fields in the spec's table.
- It sits inside `close_old_connection` and outside the CIDR check and the rate check.
- It emits nothing for a 429, because `Gate::note` already logs that once a minute, and nothing for
  `/healthz` answered 200.
- `feed` is `<format>/<kind>` built from the parsed format and kind, else `other`. `method` is `GET`,
  `HEAD` or `other`. `bytes` is the body's exact size hint, 0 if unknown.
- `version` and `snapshot_digest` are the manifest's number and digest, on 200 and 304 only. When
  absent, omit both fields.
- `Clients::authorize` must also return how the client was identified, and so must the
  `FeedNotAllowed` denial. When a client is identified by certificate and by password, report the one
  that decided the request.
- Reasons for errors: `not-verified`, `no-snapshot`, `not-found`, `method`, `render`, `clock`. The
  denial reasons stay as they are; the second CIDR check reports `cidr`.
- Remove the `feed request denied` line. The `tracing::error!` lines stay.

**Refusals.** `Gate::note` emits on the `audit` target with `tool`, `action`, `caller` (empty),
`identity_mechanism` `none`, `authorization` and `result` `denied`, `reason` and `client_ip`. The
message stays `client refused` and the once-a-minute rule stays.

**Stalled downloads.** When `GuardedStream` closes a connection for lack of progress it logs reason
`download-stalled`, `result` `error`, under the same once-a-minute rule. The guard needs the peer's
address for this. Message: `download closed`.

Tests, each failing before the code exists:

- 200, 304, 401 (each denial reason), 403, 404 (unknown feed and unknown path), 405 and 503 each
  write exactly one line with the right `caller`, `identity_mechanism`, `authorization`, `result`,
  `reason`, `feed` and `status`. 200 and 304 carry the version and digest; the others do not.
- Basic and certificate clients get the right mechanism.
- A password, an unknown user name, a raw path with odd characters and a query string never appear.
- `/healthz` 200 writes nothing. A 429 writes one `rate` line for many requests.
- A stalled download writes one `download-stalled` line.
- With the real binary (extend `tests/`): lines reach the file with `RUST_LOG=off`; the file is 0600;
  after a rename and SIGHUP new lines go to the new file, the old one is unchanged and TLS still
  reloads; an unwritable log path stops startup.

Use `mecmcp_audit::testutil::run_with_capture` (feature `test-util`, dev-dependency) for in-process
capture. It installs a global subscriber, so convert the test that installs its own.

## Task 2: packaging

Files: `packaging/logrotate/mecfeed-serve-audit` (new), `packaging/systemd/mecfeed-serve.service`,
`packaging/lxc/install.sh`, `scripts/build-package.sh`, `scripts/verify-packaging.sh`,
`packaging/tests/package-smoke.sh`, `packaging/lxc/tests/test_installer_path_guard.sh`, and any other
list of package members.

- The serve unit adds `--audit-format json` and `--audit-log-file ${STATE_DIRECTORY}/audit.jsonl`.
- The new fragment matches `packaging/logrotate/mecfeedmcp-audit` for `/var/lib/mecfeed-serve/audit.jsonl`,
  `su mecfeed-serve mecfeed-serve`, and `systemctl kill -s HUP mecfeed-serve.service`. Its comment says
  that the signal also re-reads the TLS files, which is safe.
- The archive carries both fragments. The installer puts them in `/etc/logrotate.d/` (0644), checks both
  destinations like the other managed ones, and keeps an edited one unless `MECFEEDMCP_FORCE_UNIT=1`.
- `logrotate` joins the installer's apt packages.
- The smoke test asserts both fragments are installed, an edited one is kept, and the force flag
  replaces it. `verify-packaging.sh` asserts the two unit flags.
- `logrotate -d` accepts both fragments (run by hand; not a CI step).
- `scripts/build-package.sh` passes from a clean tree.

## Task 3: docs (controller)

`docs/operations.md` (new "Access log" section, the "Limits" log text, the install table),
`docs/reference.md`, `CHANGELOG.md`.
