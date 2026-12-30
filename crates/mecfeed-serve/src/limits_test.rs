use super::{
    Gate, MAP_CAPACITY, NOTE_INTERVAL, NOTED_CAPACITY, SEND_BUFFER_BYTES, ServeLimits, address_key,
    listen, serve,
};
use axum::{Router, middleware, routing::get};
use axum_server::{Handle, tls_rustls::RustlsConfig};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Far longer than anything here should take.
const DEADLINE: Duration = Duration::from_secs(10);
const LARGE: usize = 8 * 1024 * 1024;
const NEAR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
const FAR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

struct Server {
    address: SocketAddr,
    gate: Arc<Gate>,
    client: Arc<rustls::ClientConfig>,
    handle: Handle<SocketAddr>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

async fn start(limits: ServeLimits) -> Server {
    start_allowing("127.0.0.0/8", limits).await
}

async fn start_allowing(allow: &str, limits: ServeLimits) -> Server {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![issued.cert.der().clone()],
            PrivateKeyDer::Pkcs8(issued.signing_key.serialize_der().into()),
        )
        .expect("server config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issued.cert.der().clone()).expect("root");
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let gate = Gate::new(vec![allow.parse().expect("prefix")], limits);
    let router = Router::new()
        .route("/small", get(|| async { "ok" }))
        .route("/large", get(|| async { vec![b'x'; LARGE] }))
        .layer(middleware::from_fn_with_state(
            limits.reuse_limit,
            crate::close_old_connection,
        ));
    let listener = listen(SocketAddr::from((NEAR, 0))).expect("listen");
    let handle = Handle::new();
    tokio::spawn(serve(
        listener,
        RustlsConfig::from_config(Arc::new(config)),
        Arc::clone(&gate),
        router,
        handle.clone(),
    ));
    let address = handle.listening().await.expect("bound");
    Server {
        address,
        gate,
        client: Arc::new(client),
        handle,
    }
}

impl Server {
    /// A TCP connection from `source` with a small receive buffer.
    async fn tcp(&self, source: Ipv4Addr) -> TcpStream {
        let socket = TcpSocket::new_v4().expect("socket");
        socket.set_recv_buffer_size(64 * 1024).expect("buffer");
        socket.bind(SocketAddr::from((source, 0))).expect("bind");
        socket.connect(self.address).await.expect("connect")
    }

    async fn tls(&self, source: Ipv4Addr) -> io::Result<TlsStream<TcpStream>> {
        let tcp = self.tcp(source).await;
        let name = ServerName::try_from("localhost").expect("name");
        let connecting = TlsConnector::from(Arc::clone(&self.client)).connect(name, tcp);
        tokio::time::timeout(DEADLINE, connecting)
            .await
            .expect("handshake neither finished nor failed")
    }

    async fn wait_for_open(&self, want: usize) {
        let deadline = Instant::now() + DEADLINE;
        while self.gate.open_connections() != want {
            assert!(
                Instant::now() < deadline,
                "{} connections open, want {want}",
                self.gate.open_connections()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn send(stream: &mut TlsStream<TcpStream>, path: &str) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("request");
}

/// The response head, and whatever of the body arrived with it.
async fn read_head(stream: &mut TlsStream<TcpStream>) -> (String, usize) {
    let mut received = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&received[..end]).to_ascii_lowercase();
            return (head, received.len() - end - 4);
        }
        let read = tokio::time::timeout(DEADLINE, stream.read(&mut chunk))
            .await
            .expect("response head")
            .expect("read");
        assert_ne!(read, 0, "closed before the response head");
        received.extend_from_slice(&chunk[..read]);
    }
}

/// One small keep-alive exchange; returns the response head.
async fn get_small(stream: &mut TlsStream<TcpStream>) -> String {
    send(stream, "/small").await;
    let (head, mut body) = read_head(stream).await;
    let mut chunk = [0; 16];
    while body < 2 {
        let read = stream.read(&mut chunk).await.expect("body");
        assert_ne!(read, 0, "closed inside the body");
        body += read;
    }
    head
}

/// Everything the server sends until it closes; panics if it stays open.
async fn read_until_closed<T: AsyncReadExt + Unpin>(stream: &mut T) -> Vec<u8> {
    let mut received = Vec::new();
    // An abrupt close reports an error; what arrived before it is still in `received`.
    let _ = tokio::time::timeout(DEADLINE, stream.read_to_end(&mut received))
        .await
        .expect("connection was not closed");
    received
}

/// Read the body, pausing `pause` after every `step` bytes; returns the bytes received.
async fn read_paced(
    stream: &mut TlsStream<TcpStream>,
    mut received: usize,
    step: usize,
    pause: Duration,
) -> usize {
    let mut chunk = vec![0; 4096];
    let mut next_pause = received + step;
    while received < LARGE {
        match tokio::time::timeout(DEADLINE, stream.read(&mut chunk))
            .await
            .expect("download stopped without closing")
        {
            Ok(0) | Err(_) => break,
            Ok(read) => received += read,
        }
        if received >= next_pause {
            next_pause += step;
            tokio::time::sleep(pause).await;
        }
    }
    received
}

#[tokio::test]
async fn a_silent_client_is_closed_at_the_header_timeout() {
    let header_timeout = Duration::from_millis(300);
    let server = start(ServeLimits {
        header_timeout,
        ..ServeLimits::default()
    })
    .await;
    for sent in ["", "GET /small HTTP/1.1\r\nHost: local"] {
        let started = Instant::now();
        let mut stream = server.tls(NEAR).await.expect("tls");
        stream.write_all(sent.as_bytes()).await.expect("write");
        assert!(read_until_closed(&mut stream).await.is_empty());
        assert!(started.elapsed() >= header_timeout, "closed early");
    }

    let mut idle = server.tls(NEAR).await.expect("tls");
    let asked = Instant::now();
    get_small(&mut idle).await;
    read_until_closed(&mut idle).await;
    assert!(asked.elapsed() >= header_timeout, "closed early");
    server.wait_for_open(0).await;
}

#[tokio::test]
async fn a_download_that_keeps_progressing_is_never_cut_off() {
    let window = Duration::from_millis(300);
    let server = start(ServeLimits {
        header_timeout: window,
        reuse_limit: window,
        progress_window: window,
        ..ServeLimits::default()
    })
    .await;
    let mut stream = server.tls(NEAR).await.expect("tls");
    let started = Instant::now();
    send(&mut stream, "/large").await;
    let (head, body) = read_head(&mut stream).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    // At most 6.4 MB/s, so 8 MiB takes over 1.2 s; about twenty times the minimum rate.
    let received = read_paced(&mut stream, body, 64 * 1024, Duration::from_millis(10)).await;
    assert_eq!(received, LARGE);
    assert!(started.elapsed() > window * 4, "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_stalled_download_is_closed() {
    let window = Duration::from_millis(300);
    let server = start(ServeLimits {
        progress_window: window,
        ..ServeLimits::default()
    })
    .await;
    let mut stream = server.tls(NEAR).await.expect("tls");
    let asked = Instant::now();
    send(&mut stream, "/large").await;
    let (_, body) = read_head(&mut stream).await;
    assert_eq!(server.gate.open_connections(), 1);
    server.wait_for_open(0).await;
    assert!(asked.elapsed() >= window, "closed early");
    assert!(body + read_until_closed(&mut stream).await.len() < LARGE);
}

#[tokio::test]
async fn a_download_below_the_minimum_rate_is_closed() {
    let server = start(ServeLimits {
        progress_window: Duration::from_millis(300),
        progress_bytes: 512 * 1024,
        ..ServeLimits::default()
    })
    .await;
    let mut stream = server.tls(NEAR).await.expect("tls");
    send(&mut stream, "/large").await;
    let (_, body) = read_head(&mut stream).await;
    // At most 200 KB/s: about 60 KB a window, far below 512 KiB.
    let reading = read_paced(&mut stream, body, 4096, Duration::from_millis(20));
    tokio::pin!(reading);
    let received = tokio::select! {
        received = &mut reading => received,
        () = server.wait_for_open(0) => reading.await,
    };
    assert!(received < LARGE);
    server.wait_for_open(0).await;
}

#[tokio::test]
async fn a_response_after_the_reuse_limit_closes_the_connection() {
    let reuse_limit = Duration::from_secs(1);
    let server = start(ServeLimits {
        reuse_limit,
        ..ServeLimits::default()
    })
    .await;
    let mut stream = server.tls(NEAR).await.expect("tls");
    let young = get_small(&mut stream).await;
    assert!(!young.contains("connection: close"), "{young}");
    tokio::time::sleep(reuse_limit).await;
    let old = get_small(&mut stream).await;
    assert!(old.contains("connection: close"), "{old}");
    read_until_closed(&mut stream).await;
}

#[tokio::test]
async fn the_per_address_cap_drops_the_next_connection_and_frees_on_close() {
    let server = start(ServeLimits {
        connections_per_address: 2,
        ..ServeLimits::default()
    })
    .await;
    let first = server.tls(NEAR).await.expect("first");
    let _second = server.tls(NEAR).await.expect("second");
    assert!(server.tls(NEAR).await.is_err(), "third was admitted");
    let _other = server.tls(FAR).await.expect("another address");
    drop(first);
    server.wait_for_open(2).await;
    server.tls(NEAR).await.expect("freed slot");
}

#[tokio::test]
async fn the_total_cap_drops_the_next_connection_and_frees_on_close() {
    let server = start(ServeLimits {
        connections_total: 2,
        ..ServeLimits::default()
    })
    .await;
    let first = server.tls(NEAR).await.expect("first");
    let _second = server.tls(FAR).await.expect("second");
    assert!(server.tls(FAR).await.is_err(), "third was admitted");
    drop(first);
    server.wait_for_open(1).await;
    server.tls(FAR).await.expect("freed slot");
}

#[tokio::test]
async fn a_reconnecting_client_is_dropped_before_tls_once_its_budget_is_spent() {
    let server = start(ServeLimits {
        requests_per_minute: NonZeroU32::new(2).expect("rate"),
        ..ServeLimits::default()
    })
    .await;
    for _ in 0..2 {
        drop(server.tls(NEAR).await.expect("within the budget"));
    }
    server.wait_for_open(0).await;
    // Nothing is sent: a server that waited for a ClientHello would stay open.
    let mut third = server.tcp(NEAR).await;
    let waiting = Instant::now();
    assert!(read_until_closed(&mut third).await.is_empty());
    assert!(waiting.elapsed() < Duration::from_secs(5), "waited for TLS");
    assert_eq!(server.gate.open_connections(), 0);
    server.tls(FAR).await.expect("another address");
}

#[tokio::test]
async fn a_failed_handshake_frees_its_slot() {
    let server = start(ServeLimits {
        connections_total: 1,
        ..ServeLimits::default()
    })
    .await;
    let mut garbage = server.tcp(NEAR).await;
    server.wait_for_open(1).await;
    garbage.write_all(b"not tls at all").await.expect("write");
    server.wait_for_open(0).await;
    server.tls(NEAR).await.expect("freed slot");
}

#[tokio::test]
async fn a_peer_outside_the_allowlist_is_dropped_before_tls_and_takes_no_slot() {
    let server = start_allowing("127.0.0.1/32", ServeLimits::default()).await;
    let mut outsider = server.tcp(FAR).await;
    // Nothing is sent: a server that waited for a ClientHello would stay open.
    let waiting = Instant::now();
    assert!(read_until_closed(&mut outsider).await.is_empty());
    assert!(waiting.elapsed() < Duration::from_secs(5), "waited for TLS");
    assert_eq!(server.gate.open_connections(), 0);
    server.tls(NEAR).await.expect("allowed peer");
}

#[tokio::test]
async fn an_accepted_socket_inherits_the_send_buffer() {
    let listener = listen(SocketAddr::from((NEAR, 0))).expect("listen");
    let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
    let address = listener.local_addr().expect("address");
    let _client = TcpStream::connect(address).await.expect("connect");
    let (accepted, _) = listener.accept().await.expect("accept");
    let socket = TcpSocket::from_std_stream(accepted.into_std().expect("std"));
    // Linux reports double the requested size.
    let size = socket.send_buffer_size().expect("size");
    assert_eq!(size, 2 * SEND_BUFFER_BYTES);
}

#[tokio::test]
async fn oversized_headers_get_431() {
    let server = start(ServeLimits::default()).await;
    let start_of = "GET /small HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Pad: ";
    let pad = |length: usize| format!("{start_of}{}", "a".repeat(length - start_of.len()));

    let mut fits = server.tls(NEAR).await.expect("tls");
    let request = format!("{}\r\n\r\n", pad(15 * 1024));
    fits.write_all(request.as_bytes()).await.expect("write");
    assert!(
        read_until_closed(&mut fits)
            .await
            .starts_with(b"HTTP/1.1 200")
    );

    // Exactly the limit and unfinished, so no unread bytes turn the close into a reset.
    let mut over = server.tls(NEAR).await.expect("tls");
    over.write_all(pad(16 * 1024).as_bytes())
        .await
        .expect("write");
    assert!(
        read_until_closed(&mut over)
            .await
            .starts_with(b"HTTP/1.1 431")
    );
}

#[tokio::test]
async fn http2_is_refused() {
    let server = start(ServeLimits::default()).await;
    let mut stream = server.tls(NEAR).await.expect("tls");
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .expect("preface");
    let answer = read_until_closed(&mut stream).await;
    // An HTTP/2 server would answer with a SETTINGS frame.
    assert!(
        answer.is_empty() || answer.starts_with(b"HTTP/1."),
        "{answer:?}"
    );
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("address")
}

#[test]
fn an_ipv6_64_shares_one_key() {
    let key = address_key(address("2001:db8:1:2::1"));
    assert_eq!(
        key,
        address_key(address("2001:db8:1:2:ffff:ffff:ffff:ffff"))
    );
    assert_ne!(key, address_key(address("2001:db8:1:3::1")));
}

#[test]
fn an_ipv4_mapped_address_is_its_ipv4_address() {
    let mapped = address("::ffff:192.0.2.7");
    assert_eq!(address_key(mapped), address_key(address("192.0.2.7")));
    assert_ne!(
        address_key(mapped),
        address_key(address("::ffff:192.0.2.8"))
    );
    let gate = Gate::new(
        vec!["192.0.2.0/24".parse().expect("prefix")],
        ServeLimits::default(),
    );
    assert!(
        !gate.allows(mapped),
        "the allowlist matches the raw address"
    );
}

#[test]
fn note_logs_once_per_minute_per_address_and_reason() {
    let gate = Gate::new(Vec::new(), ServeLimits::default());
    let (first, start) = (address("192.0.2.1"), Instant::now());
    assert!(gate.note_at(first, "cidr", start));
    assert!(!gate.note_at(first, "cidr", start + NOTE_INTERVAL / 2));
    assert!(gate.note_at(first, "connections-total", start));
    assert!(gate.note_at(address("192.0.2.2"), "cidr", start));
    assert!(gate.note_at(first, "cidr", start + NOTE_INTERVAL));
}

#[test]
fn a_minute_takes_a_fixed_number_of_refusal_lines_and_one_summary() {
    let gate = Gate::new(Vec::new(), ServeLimits::default());
    let base = Instant::now();
    let numbered = |number: usize| IpAddr::V4(Ipv4Addr::from(number as u32));
    let lines = |work: &dyn Fn()| {
        mecmcp_audit::testutil::run_with_capture(work)
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let full = lines(&|| {
        for number in 0..NOTED_CAPACITY {
            assert!(gate.note_at(numbered(number), "cidr", base));
        }
    });
    assert_eq!(full.len(), NOTED_CAPACITY);
    let over = lines(&|| {
        for number in NOTED_CAPACITY..NOTED_CAPACITY + 10 {
            assert!(!gate.note_at(numbered(number), "cidr", base));
        }
        assert!(gate.noted_len() <= NOTED_CAPACITY);
    });
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(over[0].contains("WARN"), "{over:?}");
    for field in [" reason=log-limit ", " client_ip= ", " result=denied "] {
        assert!(format!("{} ", over[0]).contains(field), "{over:?}");
    }
    // Silence until the minute is over.
    let almost = base + NOTE_INTERVAL - Duration::from_secs(1);
    assert!(
        lines(&|| {
            assert!(!gate.note_at(numbered(9999), "cidr", almost));
        })
        .is_empty()
    );
    assert!(gate.note_at(numbered(9999), "cidr", base + NOTE_INTERVAL));
}

#[test]
fn a_noted_address_keeps_its_own_interval_when_the_minute_is_full() {
    let gate = Gate::new(Vec::new(), ServeLimits::default());
    let base = Instant::now();
    let numbered = |number: usize| IpAddr::V4(Ipv4Addr::from(number as u32));
    assert!(gate.note_at(numbered(0), "cidr", base));
    let later = base + Duration::from_secs(30);
    for number in 1..NOTED_CAPACITY {
        assert!(gate.note_at(numbered(number), "cidr", later));
    }
    assert!(!gate.note_at(numbered(0), "cidr", later));
    assert!(gate.note_at(numbered(0), "cidr", base + NOTE_INTERVAL));
    // The others are still young, so there is no place for a new address.
    assert!(!gate.note_at(numbered(9999), "cidr", base + NOTE_INTERVAL));
    assert!(gate.note_at(numbered(9999), "cidr", later + NOTE_INTERVAL));
}

#[test]
fn refusals_from_outside_the_allowed_ranges_have_their_own_places() {
    let numbered = |number: usize| IpAddr::V4(Ipv4Addr::from(number as u32));
    for (filled, other, summary) in [
        (
            "cidr",
            "rate",
            "further refusals from outside --allow-cidr are not logged this minute",
        ),
        (
            "rate",
            "cidr",
            "further refusals are not logged this minute",
        ),
    ] {
        let gate = Gate::new(Vec::new(), ServeLimits::default());
        let base = Instant::now();
        let logs = mecmcp_audit::testutil::run_with_capture(|| {
            for number in 0..NOTED_CAPACITY {
                assert!(gate.note_at(numbered(number), filled, base));
            }
            assert!(!gate.note_at(numbered(9999), filled, base));
            assert!(gate.note_at(numbered(9999), other, base), "{other}");
        });
        assert_eq!(logs.matches(summary).count(), 1, "{filled}");
        assert_eq!(logs.matches("reason=log-limit").count(), 1, "{filled}");
    }
}

fn per_minute(requests: u32) -> Arc<Gate> {
    let requests_per_minute = NonZeroU32::new(requests).expect("rate");
    Gate::new(
        Vec::new(),
        ServeLimits {
            requests_per_minute,
            ..ServeLimits::default()
        },
    )
}

#[test]
fn the_burst_is_allowed_then_a_refill_allows_the_next() {
    let gate = per_minute(3);
    let (peer, start) = (address("192.0.2.1"), Instant::now());
    for _ in 0..3 {
        assert_eq!(gate.check_rate(peer, start), Ok(()));
    }
    // One token every 20 s.
    assert_eq!(gate.check_rate(peer, start), Err(20));
    let almost = start + Duration::from_millis(19_500);
    assert_eq!(gate.check_rate(peer, almost), Err(1));
    let refilled = start + Duration::from_secs(21);
    assert_eq!(gate.check_rate(peer, refilled), Ok(()));
    assert!(gate.check_rate(peer, refilled).is_err());
    // An idle address earns no more than the burst.
    let much_later = start + Duration::from_secs(3600);
    for _ in 0..3 {
        assert_eq!(gate.check_rate(peer, much_later), Ok(()));
    }
    assert!(gate.check_rate(peer, much_later).is_err());
}

#[test]
fn rate_buckets_are_per_address_key() {
    let gate = per_minute(1);
    let start = Instant::now();
    assert_eq!(gate.check_rate(address("2001:db8:1:2::1"), start), Ok(()));
    assert!(gate.check_rate(address("2001:db8:1:2::2"), start).is_err());
    assert_eq!(gate.check_rate(address("2001:db8:1:3::1"), start), Ok(()));
    assert_eq!(gate.check_rate(address("192.0.2.1"), start), Ok(()));
    assert!(gate.check_rate(address("::ffff:192.0.2.1"), start).is_err());
    assert_eq!(gate.check_rate(address("192.0.2.2"), start), Ok(()));
}

#[test]
fn the_bucket_map_evicts_the_least_recently_used_at_its_cap() {
    let gate = per_minute(1);
    let start = Instant::now();
    let numbered = |number: usize| IpAddr::from(Ipv4Addr::from(number as u32));
    let at = |number: usize| start + Duration::from_micros(number as u64);
    for number in 0..MAP_CAPACITY {
        assert_eq!(gate.check_rate(numbered(number), at(number)), Ok(()));
    }
    // Using the first again makes the second the least recently used.
    assert!(gate.check_rate(numbered(0), at(MAP_CAPACITY)).is_err());
    let newcomer = MAP_CAPACITY + 1;
    assert_eq!(gate.check_rate(numbered(newcomer), at(newcomer)), Ok(()));
    assert_eq!(gate.bucket_count(), MAP_CAPACITY);
    assert!(gate.check_rate(numbered(0), at(newcomer)).is_err());
    assert_eq!(gate.check_rate(numbered(1), at(newcomer)), Ok(()));
}

/// A gate admitting 192.0.2.0/24 with `connections` new connections a minute.
fn admitting(connections: u32) -> Arc<Gate> {
    Gate::new(
        vec!["192.0.2.0/24".parse().expect("prefix")],
        ServeLimits {
            connections_per_address: 2,
            requests_per_minute: NonZeroU32::new(connections).expect("rate"),
            ..ServeLimits::default()
        },
    )
}

#[test]
fn new_connections_are_limited_per_address_and_refill() {
    let gate = admitting(2);
    let start = Instant::now();
    let (peer, other) = (
        SocketAddr::from(([192, 0, 2, 1], 1)),
        SocketAddr::from(([192, 0, 2, 2], 1)),
    );
    for _ in 0..2 {
        drop(gate.admit(peer, start).expect("within the budget"));
    }
    assert_eq!(gate.admit(peer, start).err(), Some("connection-rate"));
    assert_eq!(gate.open_connections(), 0);
    assert!(gate.admit(other, start).is_ok());
    // One token every 30 s.
    let refilled = start + Duration::from_secs(31);
    assert!(gate.admit(peer, refilled).is_ok());
    assert_eq!(gate.admit(peer, refilled).err(), Some("connection-rate"));
}

#[test]
fn a_connection_refused_by_a_cap_costs_no_budget() {
    let gate = admitting(3);
    let (peer, start) = (SocketAddr::from(([192, 0, 2, 1], 1)), Instant::now());
    let first = gate.admit(peer, start).expect("first");
    let _second = gate.admit(peer, start).expect("second");
    for _ in 0..5 {
        let refused = gate.admit(peer, start).err();
        assert_eq!(refused, Some("connections-per-address"));
    }
    drop(first);
    assert!(gate.admit(peer, start).is_ok());
}

#[test]
fn connections_and_requests_have_separate_budgets() {
    let gate = admitting(1);
    let (peer, start) = (SocketAddr::from(([192, 0, 2, 1], 1)), Instant::now());
    assert!(gate.admit(peer, start).is_ok());
    assert_eq!(gate.admit(peer, start).err(), Some("connection-rate"));
    assert_eq!(gate.check_rate(peer.ip(), start), Ok(()));
    assert!(gate.check_rate(peer.ip(), start).is_err());
}

#[test]
fn stalled_downloads_write_one_line() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let logs = mecmcp_audit::testutil::run_with_capture(|| {
        runtime.block_on(async {
            let server = start(ServeLimits {
                progress_window: Duration::from_millis(300),
                ..ServeLimits::default()
            })
            .await;
            for _ in 0..2 {
                let mut stream = server.tls(NEAR).await.expect("tls");
                send(&mut stream, "/large").await;
                read_head(&mut stream).await;
                server.wait_for_open(0).await;
            }
        });
    });
    let lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("download-stalled"))
        .collect();
    assert_eq!(lines.len(), 1, "{logs}");
    for field in [
        "audit: download closed",
        "tool=mecfeed-serve",
        "action=read",
        "caller= ",
        "identity_mechanism=none",
        "authorization=no_auth",
        "result=error",
        "client_ip=127.0.0.1",
    ] {
        assert!(lines[0].contains(field), "no {field:?} in {}", lines[0]);
    }
}
