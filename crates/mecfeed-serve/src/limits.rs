//! Connection limits, request rate, timeouts and download progress for the feed listener.

use crate::{
    access::{ACTION, TOOL},
    tls::PeerCertAcceptor,
};
use axum::Router;
use axum_server::{accept::Accept, tls_rustls::RustlsConfig};
use ipnet::IpNet;
use std::{
    collections::HashMap,
    future::Ready,
    hash::Hash,
    io::{self, IoSlice},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream},
    time::Sleep,
};

/// Kernel send buffer per connection; left to autotune, it drains in lumps minutes apart.
const SEND_BUFFER_BYTES: u32 = 64 * 1024;
/// Listen backlog.
const BACKLOG: u32 = 1024;
/// Log reason for a download closed for lack of progress.
const STALLED: &str = "download-stalled";
/// Largest request line plus headers.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// How often one address and reason is logged.
const NOTE_INTERVAL: Duration = Duration::from_secs(60);
/// Most entries kept in each per-address map.
const MAP_CAPACITY: usize = 4096;
/// Most address-and-reason lines in one minute, for each of the two classes: refusals from
/// outside the allowed ranges, and all others.
const NOTED_CAPACITY: usize = 256;

/// The listener's limits. Tests pass short values.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ServeLimits {
    /// Open connections, all addresses together.
    pub(crate) connections_total: usize,
    /// Open connections from one address.
    pub(crate) connections_per_address: usize,
    /// Time to read one request's headers, including the idle gap before them.
    pub(crate) header_timeout: Duration,
    /// Connection age after which a response closes it.
    pub(crate) reuse_limit: Duration,
    /// Window in which a blocked download must make progress.
    pub(crate) progress_window: Duration,
    /// Bytes the kernel must accept in each window.
    pub(crate) progress_bytes: u64,
    /// Requests per minute from one address, which is also the burst. New connections
    /// have a separate budget of the same size.
    pub(crate) requests_per_minute: NonZeroU32,
    /// Time before a snapshot load that failed for one `current` value is tried again.
    pub(crate) load_retry: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            connections_total: 128,
            connections_per_address: 16,
            header_timeout: Duration::from_secs(10),
            reuse_limit: Duration::from_secs(60),
            progress_window: Duration::from_secs(60),
            // About half a socket-writable lump (~63 KB), so one lump satisfies a window.
            progress_bytes: 32 * 1024,
            requests_per_minute: NonZeroU32::MIN.saturating_add(59),
            load_retry: Duration::from_secs(5),
        }
    }
}

/// Whether `reason` is the refusal of an address outside the allowed ranges.
fn outside_ranges(reason: &str) -> bool {
    reason == "cidr"
}

/// One IPv4 address or one IPv6 /64; an IPv4-mapped address counts as IPv4.
fn address_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (!0 << 64))),
        v4 => v4,
    }
}

/// Evict the least recently used entry when `key` is new and the map is full.
fn make_room<K: Copy + Eq + Hash, V>(map: &mut HashMap<K, V>, key: &K, used: fn(&V) -> Instant) {
    if map.len() < MAP_CAPACITY || map.contains_key(key) {
        return;
    }
    let oldest = map
        .iter()
        .min_by_key(|(_, value)| used(value))
        .map(|(key, _)| *key);
    if let Some(oldest) = oldest {
        map.remove(&oldest);
    }
}

/// One address's token bucket.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// The client allowlist, the open-connection counts, the request rates and the denial log.
#[derive(Debug)]
pub(crate) struct Gate {
    allow: Vec<IpNet>,
    /// The limits this gate and its server enforce.
    pub(crate) limits: ServeLimits,
    open: Mutex<HashMap<IpAddr, usize>>,
    noted: Mutex<HashMap<(IpAddr, &'static str), Instant>>,
    /// When each class last got the line saying that no more refusals are logged,
    /// indexed by [`outside_ranges`].
    overflow_noted: Mutex<[Option<Instant>; 2]>,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    connection_buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl Gate {
    /// A gate admitting `allow`, with no connection open.
    pub(crate) fn new(allow: Vec<IpNet>, limits: ServeLimits) -> Arc<Self> {
        Arc::new(Self {
            allow,
            limits,
            open: Mutex::default(),
            noted: Mutex::default(),
            overflow_noted: Mutex::default(),
            buckets: Mutex::default(),
            connection_buckets: Mutex::default(),
        })
    }

    /// Whether the client allowlist admits `address`.
    pub(crate) fn allows(&self, address: IpAddr) -> bool {
        self.allow.iter().any(|net| net.contains(&address))
    }

    /// Take a connection slot for `peer`.
    ///
    /// # Errors
    ///
    /// Returns the denial reason when the peer is outside the allowlist, a cap is full, or the
    /// address has opened too many connections in the last minute.
    pub(crate) fn admit(
        self: &Arc<Self>,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<Slot, &'static str> {
        if !self.allows(peer.ip()) {
            return Err("cidr");
        }
        let key = address_key(peer.ip());
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let held = open.get(&key).copied().unwrap_or(0);
        if held >= self.limits.connections_per_address {
            return Err("connections-per-address");
        }
        if open.values().sum::<usize>() >= self.limits.connections_total {
            return Err("connections-total");
        }
        // Last, so a connection a cap refuses costs no budget.
        if self.spend(&self.connection_buckets, key, now).is_err() {
            return Err("connection-rate");
        }
        open.insert(key, held + 1);
        Ok(Slot {
            gate: Arc::clone(self),
            key,
        })
    }

    /// Log a refused or closed connection, at most once per address and reason per minute,
    /// and at most `NOTED_CAPACITY` such lines a minute in each class.
    pub(crate) fn note(&self, address: IpAddr, reason: &'static str) {
        self.note_at(address, reason, Instant::now());
    }

    /// [`Gate::note`] at a given time; `true` when this address and reason got its line.
    fn note_at(&self, address: IpAddr, reason: &'static str, now: Instant) -> bool {
        let key = (address_key(address), reason);
        let mut noted = self.noted.lock().unwrap_or_else(PoisonError::into_inner);
        if noted
            .get(&key)
            .is_some_and(|last| now.saturating_duration_since(*last) < NOTE_INTERVAL)
        {
            return false;
        }
        if !noted.contains_key(&key) {
            noted.retain(|_, last| now.saturating_duration_since(*last) < NOTE_INTERVAL);
            let class = outside_ranges(reason);
            let held = noted
                .keys()
                .filter(|(_, held)| outside_ranges(held) == class)
                .count();
            if held >= NOTED_CAPACITY {
                drop(noted);
                self.note_overflow(class, now);
                return false;
            }
        }
        noted.insert(key, now);
        drop(noted);
        // A stall is not a refusal: the client had already been let in.
        let (authorization, result, message) = if reason == STALLED {
            ("no_auth", "error", "download closed")
        } else {
            ("denied", "denied", "client refused")
        };
        // The raw address, because that is what the allowlist matched.
        tracing::info!(
            target: "audit",
            caller = %"",
            identity_mechanism = %"none",
            tool = %TOOL,
            action = %ACTION,
            authorization = %authorization,
            result = %result,
            reason = %reason,
            client_ip = %address,
            "{message}"
        );
        true
    }

    /// Say once per interval that further refusals of one class are not logged.
    fn note_overflow(&self, outside: bool, now: Instant) {
        let mut noted = self
            .overflow_noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let last = &mut noted[usize::from(outside)];
        if last.is_some_and(|last| now.saturating_duration_since(last) < NOTE_INTERVAL) {
            return;
        }
        *last = Some(now);
        let message = if outside {
            "further refusals from outside --allow-cidr are not logged this minute"
        } else {
            "further refusals are not logged this minute"
        };
        tracing::warn!(
            target: "audit",
            caller = %"",
            identity_mechanism = %"none",
            tool = %TOOL,
            action = %ACTION,
            authorization = %"denied",
            result = %"denied",
            reason = %"log-limit",
            client_ip = %"",
            "{message}"
        );
    }

    /// Spend one request from the address's bucket.
    ///
    /// # Errors
    ///
    /// Returns the whole seconds until the next request is allowed, at least 1.
    pub(crate) fn check_rate(&self, address: IpAddr, now: Instant) -> Result<(), u64> {
        self.spend(&self.buckets, address_key(address), now)
    }

    /// Spend one token from `key`'s bucket in `buckets`, or return the seconds until one is free.
    fn spend(
        &self,
        buckets: &Mutex<HashMap<IpAddr, Bucket>>,
        key: IpAddr,
        now: Instant,
    ) -> Result<(), u64> {
        let burst = f64::from(self.limits.requests_per_minute.get());
        let per_second = burst / 60.0;
        let mut buckets = buckets.lock().unwrap_or_else(PoisonError::into_inner);
        make_room(&mut buckets, &key, |bucket| bucket.updated);
        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: burst,
            updated: now,
        });
        let idle = now.saturating_duration_since(bucket.updated);
        bucket.tokens = (bucket.tokens + idle.as_secs_f64() * per_second).min(burst);
        // Concurrent requests can arrive out of order; time must not run backwards.
        bucket.updated = bucket.updated.max(now);
        if bucket.tokens < 1.0 {
            return Err(((1.0 - bucket.tokens) / per_second).ceil().max(1.0) as u64);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    /// Addresses that have a bucket.
    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    fn noted_len(&self) -> usize {
        self.noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Open connections across all addresses.
    #[cfg(test)]
    fn open_connections(&self) -> usize {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .sum()
    }
}

/// One open connection; dropping it frees the slot.
#[derive(Debug)]
pub(crate) struct Slot {
    gate: Arc<Gate>,
    key: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self
            .gate
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(held) = open.get_mut(&self.key) else {
            return;
        };
        *held -= 1;
        if *held == 0 {
            open.remove(&self.key);
        }
    }
}

/// Refuses a connection before TLS, or guards the admitted stream.
#[derive(Clone, Debug)]
pub(crate) struct LimitAcceptor {
    /// Decides who is admitted.
    pub(crate) gate: Arc<Gate>,
}

impl<S> Accept<TcpStream, S> for LimitAcceptor {
    type Stream = GuardedStream<TcpStream>;
    type Service = S;
    type Future = Ready<io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let admitted = stream.peer_addr().and_then(|peer| {
            let slot = self.gate.admit(peer, Instant::now()).map_err(|reason| {
                self.gate.note(peer.ip(), reason);
                io::Error::new(io::ErrorKind::ConnectionRefused, reason)
            })?;
            let guarded = GuardedStream {
                inner: stream,
                slot,
                peer: peer.ip(),
                progress: None,
                progress_window: self.gate.limits.progress_window,
                progress_bytes: self.gate.limits.progress_bytes,
            };
            Ok((guarded, service))
        });
        std::future::ready(admitted)
    }
}

/// A stream that holds its connection slot and closes a download that stops progressing.
#[derive(Debug)]
pub(crate) struct GuardedStream<T> {
    inner: T,
    slot: Slot,
    /// Who is downloading, for the log.
    peer: IpAddr,
    /// Set from the first blocked write until the next completed flush.
    progress: Option<Progress>,
    progress_window: Duration,
    progress_bytes: u64,
}

/// One progress window of a blocked download.
#[derive(Debug)]
struct Progress {
    bytes: u64,
    deadline: Pin<Box<Sleep>>,
}

impl<T> GuardedStream<T> {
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
                self.slot.gate.note(self.peer, STALLED);
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            progress.bytes = 0;
            progress
                .deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + window);
        }
        Poll::Pending
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for GuardedStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for GuardedStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(context, buffer);
        self.check_progress(context, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write_vectored(context, buffers);
        self.check_progress(context, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.inner).poll_flush(context);
        // rustls reaches this flush only once every TLS record is written.
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.progress = None;
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// A listening socket whose accepted sockets inherit the fixed send buffer.
/// Must be called within a tokio runtime.
///
/// # Errors
///
/// Returns an error when the socket cannot be created, configured, bound or listened on.
pub(crate) fn listen(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_send_buffer_size(SEND_BUFFER_BYTES)?;
    socket.bind(address)?;
    socket.listen(BACKLOG)?.into_std()
}

/// Serve `router` over TLS with the gate's limits. The one place the server is configured.
///
/// # Errors
///
/// Returns an error when the listener cannot be used.
pub(crate) async fn serve(
    listener: std::net::TcpListener,
    tls: RustlsConfig,
    gate: Arc<Gate>,
    router: Router,
    handle: axum_server::Handle<SocketAddr>,
) -> io::Result<()> {
    let header_timeout = gate.limits.header_timeout;
    let mut server = axum_server::from_tcp(listener)?
        .handle(handle)
        .acceptor(PeerCertAcceptor::new(tls, gate))
        .http1_only();
    server
        .http_builder()
        .http1()
        .header_read_timeout(header_timeout)
        .max_buf_size(MAX_HEADER_BYTES);
    server
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await
}

#[cfg(test)]
#[path = "limits_test.rs"]
mod limits_test;
