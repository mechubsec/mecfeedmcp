# mecfeed-serve abuse limits: implementation plan

Spec: `docs/superpowers/specs/2026-12-29-serve-abuse-limits-design.md`

## Global Constraints

- Only `crates/mecfeed-serve`, `docs/operations.md`, `docs/reference.md`, `README.md` and `CHANGELOG.md` change. No new crates and no `Cargo.lock` change.
- `#![forbid(unsafe_code)]` stays. No `unwrap()` outside tests. Doc comments on every `pub(crate)` item. Early returns over nested `if`. No single-letter names except loop indices.
- Values: 128 connections total, 16 per address, TLS handshake 10 s (axum-server default), header timeout 10 s, reuse limit 60 s, progress 32 KiB per 60 s, headers 16 KiB, rate 60 per minute with an equal burst, maps capped at 4096 entries.
- An address is one IPv4 address or one IPv6 /64. IPv4-mapped IPv6 counts as IPv4 (`IpAddr::to_canonical`). This is for the caps and the rate only; `--allow-cidr` matching does not change.
- A download that keeps making progress is never cut off. A stalled or too-slow one is closed.
- Checks before a commit: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `cargo test --workspace --locked`.

### Task 1: Connection limits, timeouts and download progress

Files: create `crates/mecfeed-serve/src/limits.rs` and `crates/mecfeed-serve/src/limits_test.rs` (attached with `#[path]`, as `snapshots.rs` does); change `main.rs` and `tls.rs`.

`limits.rs` holds:

- `ServeLimits { connections_total: usize, connections_per_address: usize, header_timeout: Duration, reuse_limit: Duration, progress_window: Duration, progress_bytes: u64 }`, with `Default` giving the values above. Tests pass short values.
- `Gate::new(allow: Vec<IpNet>, limits: ServeLimits) -> Arc<Gate>`. It owns the CIDR allowlist; `App.allow` goes away and `App` holds `gate: Arc<Gate>`. `require_allowed_client` keeps its 403 and asks the gate.
- `Gate::admit(self: &Arc<Self>, peer: SocketAddr) -> Result<Slot, &'static str>`. In order: allowlist (`"cidr"`), per-address cap (`"connections-per-address"`), total cap (`"connections-total"`). Open connections are a `Mutex<HashMap<IpAddr, usize>>`; the total is the sum of its values. `Slot` decrements on drop and removes the entry at zero. A poisoned lock is recovered with `PoisonError::into_inner`, as `main.rs` does.
- `Gate::note(address, reason)`: one `tracing::info!` per address and reason per minute, with fields `client_ip` and `reason`. Its map is capped at 4096 entries; when full, the oldest goes.
- `LimitAcceptor { gate }`, an `axum_server::accept::Accept<TcpStream, S>` whose future is `std::future::Ready`. It calls `admit(stream.peer_addr()?)`. On refusal it notes the reason and returns an error, which drops the socket before TLS.
- `GuardedStream<T>`, holding the inner stream, the `Slot` and the progress state. Reads and shutdown pass through. `is_write_vectored` and `poll_write_vectored` forward to the inner stream. Both write methods pass their result through this:

```rust
/// Count accepted bytes; while the peer is not keeping up, require progress in every window.
fn check_progress(
    &mut self,
    context: &mut Context<'_>,
    written: Poll<io::Result<usize>>,
) -> Poll<io::Result<usize>> {
    if let Poll::Ready(result) = written {
        if let (Ok(count), Some(progress)) = (&result, &mut self.progress) {
            progress.bytes = progress.bytes.saturating_add(*count as u64);
        }
        return Poll::Ready(result);
    }
    let window = self.progress_window;
    let progress = self.progress.get_or_insert_with(|| Progress {
        bytes: 0,
        deadline: Box::pin(tokio::time::sleep(window)),
    });
    while progress.deadline.as_mut().poll(context).is_ready() {
        if progress.bytes < self.progress_bytes {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        progress.bytes = 0;
        progress.deadline.as_mut().reset(tokio::time::Instant::now() + window);
    }
    Poll::Pending
}
```

  `poll_flush` sets `self.progress = None` when the inner flush returns `Ready(Ok(()))`. rustls reaches the inner flush only once every TLS record is written.
- `listen(address: SocketAddr) -> io::Result<std::net::TcpListener>`: a `tokio::net::TcpSocket` with `set_reuseaddr(true)`, `set_send_buffer_size(64 * 1024)`, `bind`, `listen(1024)`, `into_std`. Accepted sockets inherit the send buffer size.
- `serve(listener, tls: RustlsConfig, gate: Arc<Gate>, router: Router, handle: axum_server::Handle<SocketAddr>) -> io::Result<()>`: the one place that configures the server, used by `main` and by the tests. `axum_server::from_tcp`, `http1_only()`, and on `http_builder().http1()`: `header_read_timeout(limits.header_timeout)` and `max_buf_size(16 * 1024)`.

`tls.rs`: `PeerCertAcceptor` wraps `RustlsAcceptor<LimitAcceptor>` (built with `RustlsAcceptor::new(config).acceptor(limit_acceptor)`), and implements `Accept<TcpStream, S>`. The per-connection service also inserts `Opened(Instant)`, taken when the connection was accepted.

`main.rs`: a router-wide middleware adds `Connection: close` to a response when the request's `Opened` is at least `reuse_limit` old. A request with no `Opened` (a router test) is left alone.

`start_tls` in the existing tests goes through `limits::serve`, so those tests cover the real configuration.

Tests in `limits_test.rs`. TLS tests use a real listener on 127.0.0.1, an `rcgen::generate_simple_self_signed` certificate and a small test router with a small route and a route that returns a body of several MB. To use a second client address, bind the client socket to 127.0.0.2.

- `a_silent_client_is_closed_at_the_header_timeout`, also after half a header, and also idle after one keep-alive response.
- `a_download_that_keeps_progressing_is_never_cut_off`: the client sets a small receive buffer and reads steadily, so the download lasts longer than four progress windows, the header timeout and the reuse limit. It gets every byte.
- `a_stalled_download_is_closed`: the client reads the start of the body, then stops. The slot is freed within a few windows.
- `a_download_below_the_minimum_rate_is_closed`: the client keeps reading, but too slowly.
- `a_response_after_the_reuse_limit_closes_the_connection`.
- `the_per_address_cap_drops_the_next_connection_and_frees_on_close`; the same for the total cap using a second address; a failed handshake frees its slot.
- `a_peer_outside_the_allowlist_is_dropped_before_tls_and_takes_no_slot`.
- `oversized_headers_get_431` and `http2_is_refused`.
- Unit tests: an IPv6 /64 shares one key; an IPv4-mapped address equals its IPv4 address; `note` logs once per minute per address and reason; its map never exceeds the cap.

Prove the progress test guards the right thing: temporarily make the guard fail every write after one window, see the test fail, then restore it. Put that output in the report.

Commit: `feat(serve): cap connections and close idle or stalled clients (#4)`

### Task 2: Per-address request rate

Files: `limits.rs`, `limits_test.rs`, `main.rs`.

- `ServeLimits` gains `requests_per_minute: NonZeroU32`, default 60.
- `--requests-per-minute <N>` in `Args`: `NonZeroU32`, default 60, so clap refuses 0. The help says it is per client address, that it is also the burst, and that sites with many firewalls behind one address should raise it.
- `Gate::check_rate(address: IpAddr, now: Instant) -> Result<(), u64>`: a token bucket per address key, starting full, capacity N, refilled at N per 60 s. The error is whole seconds until the next token, at least 1. The map is capped at 4096; when full, the least recently used goes. Share the capping code with `note`.
- A router-wide middleware inside the CIDR gate and outside everything else, so it covers every route, 404s and failed logins. Over the limit: 429, `Retry-After`, an empty body, and `note(address, "rate")`.

Tests: the request over the burst is 429 with `Retry-After`; a refill allows the next (pass `now`, do not sleep); a second address is unaffected; 401s and 404s count; a peer outside the allowlist still gets 403 and has no bucket; two addresses in one /64 share a bucket; the map stays at its cap; clap refuses `--requests-per-minute 0`.

Commit: `feat(serve): limit requests per client address (#4)`

### Task 3: Docs

Files: `docs/operations.md`, `docs/reference.md`, `README.md`, `CHANGELOG.md`.

- `docs/operations.md`: a "Limits" section after "Client authentication" with the table of limits, the flag, the NAT and Docker note, and what an operator sees (429, a closed connection, the log line and its reasons). Update the "Under construction" note: the abuse limits are done, the security review is not.
- `docs/reference.md`: replace the "Not done" bullet. Limits are in place. Still not done: the security review and a full access log.
- `CHANGELOG.md`: one bullet. A host outside `--allow-cidr` now sees a closed connection, not a 403.
- Do not change the README's "Under construction" text except the words "abuse limits", which are now done.

Commit: `docs: describe the feed server limits (#4)`
