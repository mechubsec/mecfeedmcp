# mecfeed-serve abuse limits (issue #4, limits slice)

mecfeed-serve bounds how many connections a peer can hold, how long each can
last, how large a request can be, and how often one address can ask.

## Goal

One misbehaving or hostile host in an allowed range must not stop the firewalls
from pulling their feeds. Today it can, because the listener has almost no limits:

- axum-server 0.9.2 turns off hyper's 30-second header timeout, so a client that
  finishes TLS and then sends nothing holds its connection forever.
- Nothing caps connections. `LimitNOFILE=4096` is the only ceiling.
- The CIDR check runs after the TLS handshake, so a host outside the allowlist
  still costs a handshake and a connection.
- The listener offers only `http/1.1` in ALPN, but a client that ignores ALPN can
  still speak HTTP/2, which would bypass per-connection limits.

Already bounded: the TLS handshake (10 s, axum-server's default) and the Basic
header (1 KiB). Request bodies are never read; hyper closes the connection
instead of buffering one.

Not in this slice: the access log, the threat model, fuzzing and the review. A
distributed flood is out of scope; that belongs to the network in front of serve.

## Limits

| Limit | Value | When exceeded |
|---|---|---|
| Open connections, total | 128 | dropped before TLS |
| Open connections, per address | 16 | dropped before TLS |
| New connections per address | burst of 60, refilled at 60 per minute | dropped before TLS |
| TLS handshake | 10 s | closed |
| Reading one request's headers, and idle keep-alive | 10 s | closed |
| Connection reuse | 60 s after it opened | the response in progress finishes, then closed |
| Download progress, while the client is not keeping up | 32 KiB in every 60 s | closed |
| Request line plus headers | 16 KiB | 431, closed |
| Requests per address | burst of 60, refilled at 60 per minute | 429 with `Retry-After` |

Why these values:

- 128 total: each HTTP/1.1 connection runs one request, and each request can use
  one blocking thread. That stays below the unit's `TasksMax=256`.
- Burst of 60: a firewall that polls three feeds with HEAD then GET makes 6
  requests per refresh, so ten firewalls behind one NAT address can refresh together.
- New connections use the request number: a client needs at most one connection per
  request, so a client inside its request rate never reaches it.
- 60 s reuse limit: it stops one client holding a slot by asking again and again. It
  never cuts a response short.
- 32 KiB per 60 s means a floor of about 1 KiB/s in practice: the kernel accepts data in
  lumps of about 63 KB, so a slower client leaves a window empty. A download above the
  floor may take as long as it needs. A stalled one is closed within two windows (120 s).

For the caps and the rate, an address is one IPv4 address or one IPv6 /64, and IPv4-mapped
IPv6 counts as IPv4. How `--allow-cidr` matches does not change.

One new flag, `--requests-per-minute <N>` (default 60, minimum 1), sets both the
burst and the refill of requests and of new connections, for sites with many firewalls behind one address. The other
values are constants. There is no flag to turn limits off.

## Design

**Before TLS.** A new inner acceptor sits under the existing `RustlsAcceptor`. It
reads the peer address and, in order:

1. Drops a peer outside `--allow-cidr`.
2. Takes a per-address slot and a total slot, or drops the connection.
3. Spends one token from the address's connection bucket, or drops the connection. This
   comes after the caps, so a connection they refuse costs nothing.
4. Wraps the TCP stream in a guard that holds the slot and checks download progress.
   Dropping the stream, for any reason, frees the slot.

**Download progress.** hyper hands the whole response to the socket at once, so
progress is measured in the guard, as bytes the kernel accepts:

- A 60 s window starts when a write first blocks. If at least 32 KiB was accepted by
  its end, a new window starts. If not, the write fails and the connection closes.
- A flush that completes (the whole response is in the kernel) ends the check.
- The kernel's send buffer is fixed at 64 KiB (Linux doubles it to 128 KiB). Left to grow
  by itself it can reach megabytes and drain in lumps minutes apart, so a slow but
  healthy client would look stalled.

**Reuse.** A response sent on a connection older than 60 s carries `Connection: close`.

The existing CIDR middleware stays as a second check.

**HTTP.** The server becomes `http1_only()`, with `header_read_timeout` at 10 s and
`max_buf_size` at 16 KiB (hyper-util does not expose `max_header_size`). In hyper, the header timeout also covers the idle gap
between keep-alive requests. It starts only once the previous response has fully
drained to the kernel, so it cannot cut a download.

**Rate limit.** A middleware runs after the CIDR gate and before client
authentication, so failed logins count too. It covers every route, `/healthz`
included. It is a token bucket per address, in a map capped at 4096 entries that
evicts the least recently used.

The key is the address, not the client name: it has to work before
authentication, and it is the only key in `--allow-anonymous-feeds` mode.

**Logging.** One `info` line per address and reason per minute, not one per
dropped request, so a flood cannot fill the log. It remembers up to 4096 addresses. It has the address and the reason
(`cidr`, `connections-per-address`, `connections-total`, `connection-rate`, `rate`).

**Dependencies.** No new crates. The limiter in `mecmcp-transport` is not reused:
serve deliberately has no mecmcp dependency, and that crate would pull in the whole
MCP stack. The bucket is about 40 lines.

## Behaviour changes

- A host outside `--allow-cidr` now sees a closed connection, not a 403.
- HTTP/2 without ALPN is refused.
- A download slower than about 1 KiB/s is cut off. A faster one never is.
- `docs/operations.md` gets a "Limits" section, `docs/reference.md` drops the "not
  done" note for abuse limits, and the CHANGELOG gets a bullet.

## Known limits

- Eight allowlisted addresses at 16 connections each can still fill all 128 slots.
  Each must keep asking, reading or reconnecting to do it. Keep `--allow-cidr` narrow.
- Behind Docker's userland proxy or a NAT, or in one IPv6 /64, all clients share one
  budget. Use host networking or raise `--requests-per-minute`. The 16-connection cap can
  bind first when many firewalls pull several feeds at once.
- The handshake rate is per address. Many allowed addresses, or an allowed IPv6 range
  wider than a /64, can together still spend CPU. Keep `--allow-cidr` narrow.
- How PAN-OS and Junos react to a 429 or a dropped connection, and whether they keep
  the last good list, is not verified here. #5 must check it.

## Tests

Each test must fail against the current code, except the progress test: that one
must fail if the progress rule is replaced by a fixed lifetime. Durations and caps are fields on a
limits struct, so tests can use short values. TLS tests use a real listener.

- A silent client after TLS is closed at the header timeout, as is one that sends
  half a header.
- An idle keep-alive connection is closed at the header timeout.
- A download that keeps making progress gets its whole body, even when it runs for
  several progress windows and past both the header timeout and the reuse limit.
- A client that stops reading mid-download is closed, and so is one that reads slower
  than the minimum. Both free their slot.
- A request on a connection past the reuse limit is answered with `Connection: close`.
- The connection over the per-address cap is dropped, and closing one frees a slot.
  The same holds for the total cap, and for a failed handshake.
- A peer outside the allowlist is dropped before the handshake and takes no slot.
- Headers over 16 KiB give 431. An HTTP/2 preface is refused.
- The request over the burst gives 429 with `Retry-After`; a refill allows the next;
  a second address is unaffected; 401 responses count.
- A client that reconnects past its budget is dropped before TLS. A refill admits it, a
  cap refusal costs no budget, and requests keep their own.
- Two addresses in one IPv6 /64 share a bucket. The map never exceeds its cap.
- `--requests-per-minute 0` is refused at startup.
- The existing SIGHUP reload and client-authentication tests still pass.
