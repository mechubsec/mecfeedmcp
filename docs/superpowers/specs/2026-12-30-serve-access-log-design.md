# mecfeed-serve access log (issue #4, access log slice)

`mecfeed-serve` writes one audit line for each feed request: which client asked,
for which feed, what it was told, and which snapshot version it got.

Status: approved 2026-12-30, using the shared `mecmcp-audit` crate.

## Goal

An operator can answer three questions from one file:

- Which version did this firewall last get, and when?
- Who was refused, and why?
- Did anything ask that should not have?

Today only refusals are logged, as plain text on stdout. A successful pull leaves no trace.

## What "the mecmcp audit pipeline" means here

The mecmcp standard has two parts. This slice uses the first only:

1. **Per-call audit lines:** JSON events with the tracing target `audit`, in a local
   `audit.jsonl` that is rotated. This is where access lines go.
2. **Hash-chained evidence forwarded off the host:** plans, approvals and publishes
   only. mecmcp does not forward per-call lines, and this slice does not change that.

So the access log stays on the serve host. Shipping it elsewhere is the site's log collector's job.

## What is logged

| Event | Lines |
|---|---|
| Any request under `/feeds/` with a known format and kind | one each |
| Any other path, or a feed path with an unknown format or kind | one each, with `feed` set to `other` |
| `/healthz` answered 200 | none |
| Refused by a limit (`cidr`, connection caps, `connection-rate`, `rate`) | as now: one per address and reason per minute |
| A download closed for being too slow | same cap, new reason `download-stalled` |

The request rate already bounds the log at 60 lines per minute per address.

Fields. The first group keeps mecmcp's names, so one query works on both logs:

| Field | Value |
|---|---|
| `caller` | the client's name from `clients.json`, also for a wrong password; empty if no listed client was named |
| `identity_mechanism` | `basic` or `client-cert` once the client has proved who it is, else `none` |
| `tool`, `action` | `mecfeed-serve`, `read` |
| `authorization` | `denied` when refused, `allowed` for an identified client, else `no_auth` |
| `result` | `ok` (200, 304), `denied` (401, 403, 429, dropped) or `error` (404, 405, 503) |
| `reason` | the denial reasons used today, or `not-verified`, `no-snapshot`, `not-found`, `method`, `render`, `clock` |
| `duration_ms` | time to build the response |
| `client_ip` | the peer address |
| `method` | `GET`, `HEAD` or `other` |
| `feed` | for example `panos-edl/address`, or `other` |
| `status` | the HTTP status |
| `version`, `snapshot_digest` | the snapshot served, on 200 and 304 |
| `bytes` | size of the body offered; 0 for `HEAD` |

**Never logged:** the `Authorization` header, a user name that is not in the client
list (people type passwords into that field), the raw path, the query, or any other
header. Every logged string is ours or from `clients.json`, except the peer address.

**A 200 means served, not received.** The line is written when the response is
ready. If the client then stalls, the `download-stalled` line says so.

## Design

**Use `mecmcp-audit` for the sinks, and serve's own event for the fields.**

- `mecmcp_audit::init_tracing` replaces the current `tracing_subscriber` setup. It
  creates the file with mode 0600, reopens it after rotation, and keeps audit lines
  flowing whatever `RUST_LOG` says.
- `AuditScope`, the helper MCP tools use, does not fit. It can only name a token,
  OAuth or stdio caller, so a Basic or certificate client would be recorded wrongly.

Logs move from stdout to stderr, as in the MCP server. systemd and Docker collect both.

This makes `mecmcp-audit` serve's first mecmcp dependency. It adds 25 crates to the
binary, all of them already in `Cargo.lock`. It brings no MCP code, HTTP client or second TLS
provider.

*Alternative:* write the file sink in serve, about 60 lines plus tests, and keep the
firewall-facing binary free of mecmcp. Fewer crates, but a second copy of the rotation
and filter code that mecmcp has already had to fix more than once.

**Where the line is written.** One middleware, outside the rate check and client
authentication, writes the line. Handlers attach what only they know (client,
reason, version) to the response as an extension. The `feed request denied` line goes away, because the
access line replaces it. `client refused` moves to the `audit` target.

**Failure.** A log file that cannot be opened stops startup. A write that fails later,
such as on a full disk, does not stop feeds: a firewall that loses its feed is worse
than a missing line.

**Flags.** `--audit-log-file <PATH>` and `--audit-format text|json`, named as in the
MCP server. Both are optional, so existing units still start. Without a file, lines
go to stderr only.

**Packaging.**

- The unit adds `--audit-format json --audit-log-file ${STATE_DIRECTORY}/audit.jsonl`.
- The package gains the logrotate fragments, and the installer adds `logrotate` to its
  packages. An edited fragment is kept, as edited units are.
- A logrotate fragment for serve matches the MCP server's: daily, 14 kept, SIGHUP to reopen.
  The installer installs it. Today it does not install the MCP server's fragment either, so
  that log is not rotated unless an operator copies the file; the same change covers both.
- SIGHUP already reloads TLS, so each rotation also re-reads the certificates. That is
  safe: a bad pair is refused and the old one stays. A failed reopen does not stop the
  TLS reload, or the other way round.
- The container logs to stderr, as now.

## Not in this slice

- Forwarding access lines off the host, or hash-chaining them.
- A metrics endpoint.
- Hashing `client_ip` or client names. The file is 0600 and exists to name them.
- A journald flag. Under systemd, stderr already reaches the journal.

## Tests

- A 200, 304, 401, 403, 404, 405 and 503 each write exactly one line with the right
  `caller`, `result`, `reason`, `feed` and `status`; 200 and 304 carry the version and digest.
- Basic and certificate clients get the right `identity_mechanism`.
- A password, an unknown user name, a raw path and a query string never appear in the log.
- `/healthz` writes nothing. A flood of refused requests writes one line.
- A stalled download writes `download-stalled`.
- Lines still reach the file with `RUST_LOG=off`.
- After a rename and SIGHUP, new lines go to the new file and TLS still reloads.
- An unwritable log path stops startup.
