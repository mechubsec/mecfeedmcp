//! Read-only TLS feed server. Firewalls pull published snapshots; this
//! process never writes and has no approval API.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod access;
mod clients;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
mod limits;
mod snapshots;
mod tls;

use access::{Feed, Identity, Reason, Served};
use anyhow::{Context, Result};
use axum::{
    Extension, Router,
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::any,
};
use axum_server::tls_rustls::RustlsConfig;
use base64::Engine;
use clap::Parser;
use clients::{Clients, Denial};
use ipnet::IpNet;
use limits::{Gate, ServeLimits};
use mecfeedmcp_core::{
    FeedFormat, IndicatorKind, Limits, Policy, PublicKey, TrustedKeys, render_feed,
};
use mecmcp_audit::{AuditConfig, AuditFormat};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use snapshots::Loaded;
use std::{
    net::SocketAddr,
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::signal::unix::{SignalKind, signal};

/// Read-only feed HTTP server. TLS is required; there is no plaintext mode.
#[derive(Debug, Parser)]
#[command(name = "mecfeed-serve", version, about)]
struct Args {
    /// Bind address, host:port.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,

    /// PEM certificate chain (leaf first).
    #[arg(long, required_unless_present_any = ["generate_basic_password", "print_cert_fingerprint"])]
    tls_cert: Option<PathBuf>,

    /// PEM private key.
    #[arg(long, required_unless_present_any = ["generate_basic_password", "print_cert_fingerprint"])]
    tls_key: Option<PathBuf>,

    /// Operator feed.json. Its prefix and domain allowlists are re-applied to
    /// every published version before it is verified and before each render.
    #[arg(long, required_unless_present_any = ["generate_basic_password", "print_cert_fingerprint"])]
    feed_config: Option<PathBuf>,

    /// Directory of versioned snapshots; the current one must carry a trusted signature. May be empty.
    #[arg(long, required_unless_present_any = ["generate_basic_password", "print_cert_fingerprint"])]
    snapshot_dir: Option<PathBuf>,

    /// Public key trusted to sign snapshots: a file holding one base64 Ed25519 key.
    /// Repeatable; at least one is required.
    #[arg(long = "trusted-snapshot-key", required_unless_present_any = ["generate_basic_password", "print_cert_fingerprint"])]
    trusted_snapshot_key: Vec<PathBuf>,

    /// Client IP/CIDR allowlist. Repeatable. Empty means loopback only.
    #[arg(long = "allow-cidr")]
    allow_cidr: Vec<IpNet>,

    /// Feed client list (JSON). Every feed request must come from a listed client.
    #[arg(
        long,
        conflicts_with = "allow_anonymous_feeds",
        required_unless_present_any = ["allow_anonymous_feeds", "generate_basic_password", "print_cert_fingerprint"]
    )]
    clients_file: Option<PathBuf>,

    /// Serve feeds to any client the CIDR allowlist admits, without client authentication.
    #[arg(long)]
    allow_anonymous_feeds: bool,

    /// PEM CA certificates that sign client certificates. Required when a client has `cert_sha256`.
    #[arg(long, value_name = "PEM", conflicts_with = "allow_anonymous_feeds")]
    client_ca: Option<PathBuf>,

    /// Print a new Basic password on stdout and its `basic_sha256` on stderr, then exit.
    #[arg(long, conflicts_with = "print_cert_fingerprint")]
    generate_basic_password: bool,

    /// Requests per minute from one client address (an IPv4 address or IPv6 /64),
    /// and also the burst. New connections have a separate budget of the same size.
    /// Raise it for sites with many firewalls behind one address.
    #[arg(long, value_name = "N", default_value_t = ServeLimits::default().requests_per_minute)]
    requests_per_minute: NonZeroU32,

    /// Print the SHA-256 of the first certificate in a PEM file (for `cert_sha256`), then exit.
    #[arg(long, value_name = "PEM")]
    print_cert_fingerprint: Option<PathBuf>,

    /// Also append the audit (access) lines, as JSON, to this file. SIGHUP reopens it.
    #[arg(long, value_name = "PATH")]
    audit_log_file: Option<PathBuf>,

    /// Format of the log on stderr.
    #[arg(long, value_name = "FORMAT", default_value = "text", value_parser = ["text", "json"])]
    audit_format: String,
}

/// The slice of feed.json that serve needs. MCP-only keys are accepted but not
/// read; any other key is rejected so a typo cannot drop an allowlist. The
/// accepted key set mirrors `FeedConfig` in `crates/mecfeedmcp/src/config.rs` and
/// `FeedConfig::policy`; both must change together.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // MCP-only keys are typed IgnoredAny and never read.
struct FeedPolicyConfig {
    version: u32,
    #[serde(default)]
    tenant: IgnoredAny,
    #[serde(default)]
    changeset_state_file: IgnoredAny,
    #[serde(default)]
    snapshot_dir: IgnoredAny,
    #[serde(default)]
    approval_ttl_secs: IgnoredAny,
    #[serde(default)]
    misp: IgnoredAny,
    #[serde(default)]
    own_prefixes: Vec<String>,
    #[serde(default)]
    allow_cidrs: Vec<String>,
    #[serde(default)]
    allow_domain_suffixes: Vec<String>,
}

impl FeedPolicyConfig {
    fn policy(&self) -> Result<Policy> {
        if self.version != 1 {
            anyhow::bail!("feed config version must be 1");
        }
        let parse = |values: &[String]| -> Result<Vec<IpNet>> {
            values
                .iter()
                .map(|value| {
                    value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("feed config has an unparsable CIDR"))
                })
                .collect()
        };
        Policy::try_new(
            parse(&self.own_prefixes)?,
            parse(&self.allow_cidrs)?,
            self.allow_domain_suffixes.iter().map(String::as_str),
            Limits::default(),
        )
        .context("feed config policy is not acceptable")
    }
}

fn load_policy(path: &std::path::Path) -> Result<Policy> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading feed config {}", path.display()))?;
    let config: FeedPolicyConfig = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing feed config {}", path.display()))?;
    config.policy()
}

/// Load every `--trusted-snapshot-key` file into one trust list.
///
/// # Errors
///
/// Returns an error when a file cannot be read or parsed, when none is given,
/// or when two files hold the same key.
fn load_trusted_keys(paths: &[PathBuf]) -> Result<TrustedKeys> {
    let keys = paths
        .iter()
        .map(|path| {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading trusted snapshot key {}", path.display()))?;
            PublicKey::from_base64(&text)
                .with_context(|| format!("parsing trusted snapshot key {}", path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    TrustedKeys::new(keys).context("trusted snapshot keys are not acceptable")
}

#[derive(Clone)]
struct App {
    snapshot_dir: PathBuf,
    gate: Arc<Gate>,
    policy: Policy,
    /// Keys the current snapshot's signature must verify against.
    trusted: TrustedKeys,
    /// Feed clients; `None` when `--allow-anonymous-feeds` was given.
    clients: Option<Arc<Clients>>,
    /// Serializes reloads so an older load can never overwrite a newer one.
    reload: Arc<tokio::sync::Mutex<LastFailure>>,
    /// Last fully verified load. Readers only ever see a complete, verified set.
    cache: Arc<RwLock<Option<Arc<Loaded>>>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    if args.generate_basic_password {
        let (password, digest) = generate_basic_password(provider.secure_random)?;
        println!("{password}");
        eprintln!("basic_sha256: {digest}");
        return Ok(());
    }
    if let Some(path) = &args.print_cert_fingerprint {
        println!("{}", cert_fingerprint(path)?);
        return Ok(());
    }
    // Installed before any file is read: an early SIGHUP waits here instead of ending the process.
    let mut hangup =
        signal(SignalKind::hangup()).context("installing the TLS reload signal handler")?;
    let audit_sink = mecmcp_audit::init_tracing(&AuditConfig {
        format: AuditFormat::parse(&args.audit_format),
        audit_log_file: args.audit_log_file.clone(),
        redaction: None,
        journald: false,
        otel: None,
    })
    .with_context(|| match &args.audit_log_file {
        Some(path) => format!("opening the audit log {}", path.display()),
        None => "setting up logging".to_string(),
    })?;
    let (Some(tls_cert), Some(tls_key), Some(feed_config), Some(snapshot_dir)) = (
        args.tls_cert.clone(),
        args.tls_key.clone(),
        args.feed_config.clone(),
        args.snapshot_dir.clone(),
    ) else {
        anyhow::bail!("--tls-cert, --tls-key, --feed-config and --snapshot-dir are required");
    };
    if !snapshot_dir.is_dir() {
        anyhow::bail!(
            "snapshot directory {} is missing or not a directory",
            snapshot_dir.display()
        );
    }

    provider
        .clone()
        .install_default()
        .map_err(|_| anyhow::anyhow!("failed to install the rustls aws-lc-rs crypto provider"))?;

    let policy = load_policy(&feed_config)?;
    let trusted = load_trusted_keys(&args.trusted_snapshot_key)?;
    // clap enforces this too; this is the fail-closed backstop.
    let clients = match (&args.clients_file, args.allow_anonymous_feeds) {
        (Some(path), _) => Some(Arc::new(clients::load(path)?)),
        (None, false) => {
            anyhow::bail!("--clients-file is required unless --allow-anonymous-feeds is set")
        }
        (None, true) => {
            tracing::warn!(
                "--allow-anonymous-feeds: feeds are served without client authentication"
            );
            None
        }
    };
    check_client_ca(clients.as_deref(), args.client_ca.as_deref())?;
    // Startup and SIGHUP load through this one closure, so a reload checks no less.
    let provider = Arc::new(provider);
    let client_ca = args.client_ca;
    let load_tls = move || {
        tls::server_config(
            &tls_cert,
            &tls_key,
            client_ca.as_deref(),
            Arc::clone(&provider),
        )
    };
    let tls = RustlsConfig::from_config(load_tls()?);
    let reloadable = tls.clone();
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            // Log rotation and certificate renewal share the signal; neither may stop the other.
            if let Some(sink) = &audit_sink {
                match sink.reopen() {
                    Ok(()) => tracing::info!("audit log reopened"),
                    Err(error) => tracing::error!(
                        error = %log_text(error),
                        path = %sink.path().display(),
                        "audit log reopen failed; still writing to the old file"
                    ),
                }
            }
            match load_tls() {
                Ok(config) => {
                    reloadable.reload_from_config(config);
                    tracing::info!("listener TLS certificate reloaded");
                }
                Err(error) => tracing::error!(
                    error = %log_text(format_args!("{error:#}")),
                    "listener TLS reload failed; keeping the previous certificate"
                ),
            }
        }
    });
    let allow = if args.allow_cidr.is_empty() {
        vec![
            "127.0.0.0/8"
                .parse()
                .map_err(|err| anyhow::anyhow!("loopback v4 prefix: {err}"))?,
            "::1/128"
                .parse()
                .map_err(|err| anyhow::anyhow!("loopback v6 prefix: {err}"))?,
        ]
    } else {
        args.allow_cidr
    };

    let limits = ServeLimits {
        requests_per_minute: args.requests_per_minute,
        ..ServeLimits::default()
    };
    let gate = Gate::new(allow, limits);
    let app = App {
        snapshot_dir,
        gate: Arc::clone(&gate),
        policy,
        trusted,
        clients,
        reload: Arc::default(),
        cache: Arc::default(),
    };
    let router = router(app);

    let listener =
        limits::listen(args.listen).with_context(|| format!("listening on {}", args.listen))?;

    tracing::info!(listen = %args.listen, "mecfeed-serve listening (TLS only)");
    limits::serve(listener, tls, gate, router, axum_server::Handle::new())
        .await
        .context("feed server exited")?;
    Ok(())
}

/// Refuse certificate clients without a CA to verify their chains.
fn check_client_ca(clients: Option<&Clients>, client_ca: Option<&std::path::Path>) -> Result<()> {
    if clients.is_some_and(Clients::needs_client_ca) && client_ca.is_none() {
        anyhow::bail!("the client list has certificate clients; --client-ca is required");
    }
    Ok(())
}

/// A new Basic password (32 random bytes, base64url without padding) and its `basic_sha256`.
fn generate_basic_password(random: &dyn rustls::crypto::SecureRandom) -> Result<(String, String)> {
    let mut bytes = [0u8; 32];
    random
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("no secure random source"))?;
    let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let digest = hex(&Sha256::digest(password.as_bytes()));
    Ok((password, digest))
}

/// SHA-256 of the first certificate in a PEM file, as lowercase hex.
fn cert_fingerprint(path: &std::path::Path) -> Result<String> {
    let cert = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading certificate {}", path.display()))?
        .next()
        .with_context(|| format!("{} holds no certificate", path.display()))?
        .with_context(|| format!("parsing certificate {}", path.display()))?;
    Ok(hex(&Sha256::digest(cert.as_ref())))
}

async fn healthz(method: Method) -> Response {
    match method {
        Method::GET | Method::HEAD => StatusCode::OK.into_response(),
        _ => (StatusCode::METHOD_NOT_ALLOWED, Extension(Reason("method"))).into_response(),
    }
}

/// Router-wide client allowlist: applies to every route, matched or not.
async fn require_allowed_client(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(app): State<App>,
    request: Request,
    next: Next,
) -> Response {
    if !app.gate.allows(addr.ip()) {
        return (StatusCode::FORBIDDEN, Extension(Reason("cidr"))).into_response();
    }
    next.run(request).await
}

/// Router-wide request rate per client address; failed logins and unknown paths count too.
async fn require_rate(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(app): State<App>,
    request: Request,
    next: Next,
) -> Response {
    let Err(wait_seconds) = app.gate.check_rate(addr.ip(), Instant::now()) else {
        return next.run(request).await;
    };
    app.gate.note(addr.ip(), "rate");
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, HeaderValue::from(wait_seconds))],
    )
        .into_response()
}

/// Close a connection that has been open for `reuse_limit`, once this response is sent.
async fn close_old_connection(
    State(reuse_limit): State<Duration>,
    request: Request,
    next: Next,
) -> Response {
    let old = request
        .extensions()
        .get::<tls::Opened>()
        .is_some_and(|opened| opened.0.elapsed() >= reuse_limit);
    let mut response = next.run(request).await;
    if old {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// `WWW-Authenticate` value on every 401.
const BASIC_CHALLENGE: &str = "Basic realm=\"mecfeed\", charset=\"UTF-8\"";

/// Feed-route client authentication. Runs before the format and kind are parsed,
/// so an unauthenticated caller learns nothing about which feeds exist. It also
/// tells the access log which feed was asked for and by whom.
async fn require_client(
    State(app): State<App>,
    Path((format, kind)): Path<(String, String)>,
    request: Request,
    next: Next,
) -> Response {
    let feed = format!("{format}/{kind}");
    // Only tokens that parse reach the log.
    let known = parse_format(&format).is_some() && parse_kind(&kind).is_some();
    let label = known.then(|| Feed(feed.clone()));
    let mut identity = Identity::default();
    let mut response = match &app.clients {
        None => next.run(request).await,
        Some(clients) => {
            let peer = request
                .extensions()
                .get::<tls::PeerCert>()
                .and_then(|peer| peer.0);
            let authorization = request.headers().get(header::AUTHORIZATION);
            match clients.authorize(peer.as_ref(), authorization, &feed) {
                Ok((caller, mechanism)) => {
                    identity = Identity {
                        caller,
                        mechanism: Some(mechanism),
                    };
                    next.run(request).await
                }
                Err(denial) => {
                    identity.caller = denial.client().unwrap_or_default().to_string();
                    let reason = Extension(Reason(denial.reason()));
                    if let Denial::FeedNotAllowed { mechanism, .. } = denial {
                        identity.mechanism = Some(mechanism);
                        (StatusCode::FORBIDDEN, reason).into_response()
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            [(
                                header::WWW_AUTHENTICATE,
                                HeaderValue::from_static(BASIC_CHALLENGE),
                            )],
                            reason,
                        )
                            .into_response()
                    }
                }
            }
        }
    };
    let extensions = response.extensions_mut();
    extensions.insert(identity);
    if let Some(label) = label {
        extensions.insert(label);
    }
    response
}

fn router(app: App) -> Router {
    let reuse_limit = app.gate.limits.reuse_limit;
    Router::new()
        .route("/feeds/{format}/{kind}", any(feed))
        // Only the feed route above is covered; routes added after it are not.
        .route_layer(middleware::from_fn_with_state(app.clone(), require_client))
        .route("/healthz", any(healthz))
        .fallback(|| async { not_found("not-found") })
        // A later layer wraps an earlier one: the CIDR gate runs before the rate,
        // and the access log sees what both of them answer.
        .layer(middleware::from_fn_with_state(app.clone(), require_rate))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            require_allowed_client,
        ))
        .layer(middleware::from_fn(access::log))
        .layer(middleware::from_fn_with_state(
            reuse_limit,
            close_old_connection,
        ))
        .with_state(app)
}

fn not_found(reason: &'static str) -> Response {
    (StatusCode::NOT_FOUND, Extension(Reason(reason))).into_response()
}

fn unavailable(reason: &'static str) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, Extension(Reason(reason))).into_response()
}

/// Error text for one log line: control characters escaped, at most 512 characters.
fn log_text(error: impl std::fmt::Display) -> String {
    error.to_string().escape_debug().take(512).collect()
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect()
}

fn parse_format(token: &str) -> Option<FeedFormat> {
    match token {
        "panos-edl" => Some(FeedFormat::PanosEdl),
        "junos-dynamic-address" => Some(FeedFormat::JunosDynamicAddress),
        "fortigate-threat-feed" => Some(FeedFormat::FortigateThreatFeed),
        "opnsense-url-table" => Some(FeedFormat::OpnsenseUrlTable),
        _ => None,
    }
}

fn parse_kind(token: &str) -> Option<IndicatorKind> {
    match token {
        "address" => Some(IndicatorKind::Ip),
        "prefix" => Some(IndicatorKind::Cidr),
        "domain" => Some(IndicatorKind::Domain),
        _ => None,
    }
}

/// The `current` value whose load failed last, and when.
type LastFailure = Option<(Option<u64>, Instant)>;

/// The cached set, when it was loaded for `current`.
fn cached_for(app: &App, current: Option<u64>) -> Option<Arc<Loaded>> {
    app.cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .filter(|loaded| loaded.current == current)
}

/// Return the verified snapshot set for the current pointer, loading it on a change.
///
/// `Err` means fail closed: the pointer or the log could not be verified.
async fn verified(app: &App) -> Result<Arc<Loaded>> {
    let dir = app.snapshot_dir.clone();
    let current = tokio::task::spawn_blocking(move || snapshots::current_number(&dir))
        .await
        .context("reading current panicked")??;
    if let Some(loaded) = cached_for(app, current) {
        return Ok(loaded);
    }
    let mut last_failure = Arc::clone(&app.reload).lock_owned().await;
    let app = app.clone();
    // The task owns the lock and stores the result, also when the client goes away.
    tokio::task::spawn_blocking(move || load_current(&app, &mut last_failure))
        .await
        .context("loading snapshots panicked")?
}

/// Load the set `current` names now and cache it. The caller holds the reload lock.
///
/// A verified set stays the reference: `current` may not go back, and a newer set
/// must contain its latest version.
fn load_current(app: &App, last_failure: &mut LastFailure) -> Result<Arc<Loaded>> {
    // Read again: another load may have finished while this one waited for the lock.
    let current = snapshots::current_number(&app.snapshot_dir)?;
    if let Some(loaded) = cached_for(app, current) {
        return Ok(loaded);
    }
    let previous = app
        .cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if previous
        .as_ref()
        .is_some_and(|loaded| current < loaded.current)
    {
        anyhow::bail!("current is behind the version already verified");
    }
    if last_failure
        .is_some_and(|(failed, at)| failed == current && at.elapsed() < app.gate.limits.load_retry)
    {
        anyhow::bail!("loading this version failed a moment ago; not repeated yet");
    }
    let loaded =
        snapshots::load(&app.snapshot_dir, app.policy.clone(), &app.trusted).and_then(|loaded| {
            let kept = previous
                .as_ref()
                .and_then(|previous| previous.versions.latest())
                .is_none_or(|snapshot| {
                    let manifest = snapshot.manifest();
                    loaded
                        .versions
                        .document(manifest.number())
                        .is_some_and(|document| document.digest == manifest.digest())
                });
            if !kept {
                anyhow::bail!("the stored set does not include the version already verified");
            }
            Ok(Arc::new(loaded))
        });
    match &loaded {
        Ok(loaded) => {
            *app.cache.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(loaded));
            *last_failure = None;
        }
        Err(_) => *last_failure = Some((current, Instant::now())),
    }
    loaded
}

/// RFC 9110 section 13.1.2: `*` or any listed tag, weak comparison.
fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
        })
}

async fn feed(
    method: Method,
    headers: HeaderMap,
    State(app): State<App>,
    Path((format_token, kind_token)): Path<(String, String)>,
) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))],
            Extension(Reason("method")),
        )
            .into_response();
    }
    let (Some(format), Some(kind)) = (parse_format(&format_token), parse_kind(&kind_token)) else {
        return not_found("not-found");
    };
    if !format.supports(kind) {
        return not_found("not-found");
    }
    let loaded = match verified(&app).await {
        Ok(loaded) => loaded,
        Err(error) => {
            let error = log_text(format_args!("{error:#}"));
            tracing::error!(%error, "snapshot set does not verify");
            return unavailable("not-verified");
        }
    };
    let Some(latest) = loaded.versions.latest() else {
        return not_found("no-snapshot");
    };
    let Some(now) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
    else {
        tracing::error!("system clock is before the epoch or out of range");
        return unavailable("clock");
    };
    // render_feed rejects a document holding any expired entry and nothing
    // sweeps the log, so entries must expire on their own at serve time.
    let live: Vec<_> = latest
        .entries()
        .iter()
        .filter(|entry| entry.expires_at() > now)
        .cloned()
        .collect();
    let body = match render_feed(format, kind, &live, loaded.versions.policy(), now) {
        Ok(body) => body,
        Err(error) => {
            tracing::error!(error = %log_text(error), "feed does not render");
            return unavailable("render");
        }
    };
    let digest = Sha256::digest(body.as_bytes());
    let etag = format!("\"sha256-{}\"", hex(&digest));
    let Ok(etag_value) = HeaderValue::from_str(&etag) else {
        return unavailable("render");
    };
    let cache_control = (header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let served = Extension(Served {
        version: latest.manifest().number(),
        digest: latest.manifest().digest().to_string(),
    });
    if etag_matches(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag_value), cache_control],
            served,
        )
            .into_response();
    }
    // Stated, so HEAD announces the length GET sends.
    let length = HeaderValue::from(body.len());
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body)
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CONTENT_LENGTH, length),
            (header::ETAG, etag_value),
            cache_control,
        ],
        served,
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{App, FeedPolicyConfig, Gate, ServeLimits, hex, load_trusted_keys, router};
    use axum::{
        body::{Body, to_bytes},
        extract::connect_info::MockConnectInfo,
        http::{Method, Request, StatusCode, header},
    };
    use base64::prelude::*;
    use ed25519_dalek::{Signer, SigningKey};
    use mecfeedmcp_core::{
        FeedVersions, IndicatorKind, Limits, Policy, Proposal, ProposedEntry, PublicKey,
        TrustedKeys, encode_signature_file, signed_message,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use sha2::{Digest, Sha256};
    use std::{
        net::{IpAddr, SocketAddr},
        path::Path,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    const DAY: i64 = 86_400;

    fn now() -> i64 {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch");
        i64::try_from(elapsed.as_secs()).expect("clock fits i64")
    }

    fn entry(kind: IndicatorKind, value: &str, seen: i64, expires_at: i64) -> ProposedEntry {
        ProposedEntry {
            kind,
            value: value.to_string(),
            source: "lab".to_string(),
            confidence: 50,
            first_seen: seen,
            last_seen: seen,
            expires_at: Some(expires_at),
            allow_broad_prefix: false,
        }
    }

    fn feed_versions() -> FeedVersions {
        let policy =
            Policy::try_new(vec![], vec![], Vec::<&str>::new(), Limits::default()).expect("policy");
        FeedVersions::open(policy)
    }

    /// Publish `entries` at `at` as the next version.
    fn publish(versions: &mut FeedVersions, at: i64, entries: Vec<ProposedEntry>) {
        versions
            .publish(&Proposal { entries }, at)
            .expect("publish");
    }

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_text(key: &SigningKey) -> String {
        BASE64_STANDARD.encode(key.verifying_key().as_bytes())
    }

    fn trusted(keys: &[&SigningKey]) -> TrustedKeys {
        TrustedKeys::new(
            keys.iter()
                .map(|key| PublicKey::from_base64(&public_text(key)).expect("public key"))
                .collect(),
        )
        .expect("trusted")
    }

    /// `snapshot.sig` bytes for `digest`, signed by `key`.
    fn signature_for(key: &SigningKey, digest: &str) -> Vec<u8> {
        let key_id = PublicKey::from_base64(&public_text(key))
            .expect("public key")
            .key_id()
            .to_string();
        let signature = key.sign(&signed_message(digest).expect("message"));
        encode_signature_file(&key_id, &BASE64_STANDARD.encode(signature.to_bytes()))
    }

    fn sig_path(dir: &Path, version: u64) -> std::path::PathBuf {
        dir.join(format!("versions/{version}/snapshot.sig"))
    }

    /// Write every version and the `current` pointer, as `mecfeedmcp` does.
    fn write_layout(dir: &Path, versions: &FeedVersions, count: u64, current: u64) {
        for number in 1..=count {
            let version_dir = dir.join("versions").join(number.to_string());
            std::fs::create_dir_all(&version_dir).expect("version dir");
            let document = versions.document(number).expect("document");
            std::fs::write(
                version_dir.join("snapshot.json"),
                serde_json::to_vec(&document).expect("serialize"),
            )
            .expect("write snapshot");
            std::fs::write(
                version_dir.join("snapshot.sig"),
                signature_for(&test_key(1), &document.digest),
            )
            .expect("write signature");
        }
        std::fs::write(dir.join("current"), format!("{current}\n")).expect("write current");
    }

    fn one_version_dir() -> tempfile::TempDir {
        one_version().0
    }

    /// A one-version directory and the log it was written from.
    fn one_version() -> (tempfile::TempDir, FeedVersions) {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = now();
        let mut versions = feed_versions();
        publish(
            &mut versions,
            at,
            vec![
                entry(IndicatorKind::Ip, "1.0.0.1", at, at + DAY),
                entry(IndicatorKind::Ip, "1.0.0.2", at, at + DAY),
                entry(IndicatorKind::Domain, "bad.example.net", at, at + DAY),
            ],
        );
        write_layout(dir.path(), &versions, 1, 1);
        (dir, versions)
    }

    fn app(dir: &Path) -> axum::Router {
        app_for_peer(dir, [127, 0, 0, 1])
    }

    fn app_for_peer(dir: &Path, peer: [u8; 4]) -> axum::Router {
        app_with_policy(dir, peer, empty_policy())
    }

    fn empty_policy() -> Policy {
        Policy::try_new(vec![], vec![], Vec::<&str>::new(), Limits::default()).expect("policy")
    }

    fn app_with_policy(dir: &Path, peer: [u8; 4], policy: Policy) -> axum::Router {
        app_with(dir, peer, policy, trusted(&[&test_key(1)]))
    }

    fn app_with_trust(dir: &Path, keys: TrustedKeys) -> axum::Router {
        app_with(dir, [127, 0, 0, 1], empty_policy(), keys)
    }

    fn app_with(dir: &Path, peer: [u8; 4], policy: Policy, keys: TrustedKeys) -> axum::Router {
        router(App {
            snapshot_dir: dir.to_path_buf(),
            gate: loopback_gate(),
            policy,
            trusted: keys,
            clients: None,
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        })
        .layer(MockConnectInfo(SocketAddr::from((peer, 1))))
    }

    /// The real router with a two-request burst, as seen from `peer`.
    fn rate_limited(dir: &Path, peer: [u8; 4]) -> (std::sync::Arc<Gate>, axum::Router) {
        let gate = Gate::new(
            vec!["127.0.0.0/8".parse().expect("loopback")],
            ServeLimits {
                requests_per_minute: std::num::NonZeroU32::new(2).expect("rate"),
                ..ServeLimits::default()
            },
        );
        let app = router(App {
            gate: std::sync::Arc::clone(&gate),
            snapshot_dir: dir.to_path_buf(),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: Some(std::sync::Arc::new(panos_clients())),
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        })
        .layer(MockConnectInfo(SocketAddr::from((peer, 1))));
        (gate, app)
    }

    #[tokio::test]
    async fn failed_logins_and_unknown_paths_count_toward_the_rate() {
        let dir = one_version_dir();
        let (_, app) = rate_limited(dir.path(), [127, 0, 0, 1]);
        let feed = "/feeds/panos-edl/address";
        let (status, _, _) = send_as(&app, Method::GET, feed, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = send_as(&app, Method::GET, "/nope", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let good = basic_header("panosvm", PANOS_PASSWORD);
        for uri in [feed, "/healthz", "/nope"] {
            let (status, headers, body) = send_as(&app, Method::GET, uri, Some(&good)).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{uri}");
            let wait: u64 = headers[header::RETRY_AFTER]
                .to_str()
                .expect("ascii")
                .parse()
                .expect("seconds");
            assert!((1..=30).contains(&wait), "{wait}");
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn a_peer_outside_the_allowlist_gets_403_and_no_bucket() {
        let dir = one_version_dir();
        let (gate, app) = rate_limited(dir.path(), [8, 8, 8, 8]);
        for _ in 0..3 {
            let (status, _, _) = send_as(&app, Method::GET, "/healthz", None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        assert_eq!(gate.bucket_count(), 0);
    }

    #[test]
    fn requests_per_minute_defaults_to_60_and_refuses_zero() {
        use clap::Parser;
        let base = ["mecfeed-serve", "--generate-basic-password"];
        let parsed = super::Args::try_parse_from(base).expect("default");
        assert_eq!(parsed.requests_per_minute.get(), 60);
        let with = |value: &'static str| {
            super::Args::try_parse_from(base.iter().chain(&["--requests-per-minute", value]))
        };
        assert_eq!(with("600").expect("600").requests_per_minute.get(), 600);
        assert!(with("0").is_err());
    }

    fn loopback_gate() -> std::sync::Arc<Gate> {
        Gate::new(
            vec!["127.0.0.0/8".parse().expect("loopback")],
            ServeLimits::default(),
        )
    }

    const PANOS_PASSWORD: &str = "s3cret-password";

    #[test]
    fn helpers_parse_without_serving_flags() {
        use clap::Parser;
        assert!(
            super::Args::try_parse_from(["mecfeed-serve", "--generate-basic-password"]).is_ok()
        );
        assert!(
            super::Args::try_parse_from(["mecfeed-serve", "--print-cert-fingerprint", "c.pem"])
                .is_ok()
        );
        assert!(
            super::Args::try_parse_from([
                "mecfeed-serve",
                "--generate-basic-password",
                "--print-cert-fingerprint",
                "c.pem"
            ])
            .is_err()
        );
        assert!(super::Args::try_parse_from(["mecfeed-serve"]).is_err());
    }

    #[test]
    fn client_ca_conflicts_with_anonymous_mode() {
        use clap::Parser;
        assert!(
            super::Args::try_parse_from([
                "mecfeed-serve",
                "--tls-cert",
                "c",
                "--tls-key",
                "k",
                "--feed-config",
                "f",
                "--snapshot-dir",
                "d",
                "--trusted-snapshot-key",
                "p",
                "--allow-anonymous-feeds",
                "--client-ca",
                "ca.pem",
            ])
            .is_err()
        );
    }

    #[test]
    fn a_certificate_client_needs_client_ca() {
        let json = format!(
            r#"{{"version":1,"clients":[{{"name":"vsrx-ci","cert_sha256":"{}","feeds":["junos-dynamic-address/address"]}}]}}"#,
            "ab".repeat(32)
        );
        let clients = crate::clients::Clients::from_json(json.as_bytes()).expect("clients");
        let error = super::check_client_ca(Some(&clients), None).expect_err("refused");
        assert!(format!("{error:#}").contains("--client-ca"));
        super::check_client_ca(Some(&clients), Some(Path::new("ca.pem"))).expect("ok with CA");
        super::check_client_ca(Some(&panos_clients()), None).expect("basic-only needs no CA");
        super::check_client_ca(None, None).expect("anonymous");
    }

    #[test]
    fn generated_password_matches_its_hash() {
        let random = rustls::crypto::aws_lc_rs::default_provider().secure_random;
        let (password, digest) = super::generate_basic_password(random).expect("password");
        assert_eq!(password.len(), 43);
        assert!(
            password
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
        assert_eq!(digest, hex(&Sha256::digest(password.as_bytes())));
        let (other, _) = super::generate_basic_password(random).expect("password");
        assert_ne!(password, other);
    }

    #[test]
    fn cert_fingerprint_is_the_sha256_of_the_first_der() {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["vsrx-ci".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("client.pem");
        std::fs::write(&path, cert.pem()).expect("write pem");
        assert_eq!(
            super::cert_fingerprint(&path).expect("fingerprint"),
            hex(&Sha256::digest(cert.der()))
        );
        std::fs::write(&path, "not a pem").expect("write");
        assert!(super::cert_fingerprint(&path).is_err());
    }

    fn panos_clients() -> crate::clients::Clients {
        let json = format!(
            r#"{{"version":1,"clients":[{{"name":"panosvm","basic_sha256":"{}","feeds":["panos-edl/address"]}}]}}"#,
            hex(&Sha256::digest(PANOS_PASSWORD.as_bytes()))
        );
        crate::clients::Clients::from_json(json.as_bytes()).expect("clients")
    }

    fn app_with_clients(dir: &Path) -> axum::Router {
        router(App {
            snapshot_dir: dir.to_path_buf(),
            gate: loopback_gate(),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: Some(std::sync::Arc::new(panos_clients())),
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        })
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    fn basic_header(user: &str, password: &str) -> String {
        format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!("{user}:{password}"))
        )
    }

    async fn send_as(
        app: &axum::Router,
        method: Method,
        uri: &str,
        authorization: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.expect("body");
        (parts.status, parts.headers, bytes.to_vec())
    }

    #[tokio::test]
    async fn path_variants_never_serve_without_credentials() {
        let dir = one_version_dir();
        let app = app_with_clients(dir.path());
        // 404 where the route shape does not match; 401 where it does. Never 200.
        let cases = [
            ("/feeds/panos-edl/address/", StatusCode::NOT_FOUND),
            ("/feeds//panos-edl/address", StatusCode::NOT_FOUND),
            ("/feeds/panos-edl%2Faddress", StatusCode::NOT_FOUND),
            ("/feeds/PANOS-EDL/address", StatusCode::UNAUTHORIZED),
            ("/FEEDS/panos-edl/address", StatusCode::NOT_FOUND),
            ("/feeds/panos-edl/address?x=1", StatusCode::UNAUTHORIZED),
            ("/feeds/panos-edl/%61ddress", StatusCode::UNAUTHORIZED),
        ];
        for (uri, want) in cases {
            let (status, _, _) = send_as(&app, Method::GET, uri, None).await;
            assert_eq!(status, want, "{uri}");
        }
        // `%61ddress` decodes to `address`: authorization and the handler agree on it.
        let good = basic_header("panosvm", PANOS_PASSWORD);
        let (status, _, _) =
            send_as(&app, Method::GET, "/feeds/panos-edl/%61ddress", Some(&good)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn feeds_need_a_listed_client_and_unknown_paths_do_not_leak() {
        let dir = one_version_dir();
        let app = app_with_clients(dir.path());
        for uri in ["/feeds/panos-edl/address", "/feeds/nope/nothing"] {
            for method in [Method::GET, Method::HEAD] {
                let (status, headers, body) = send_as(&app, method, uri, None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
                assert_eq!(
                    headers.get(header::WWW_AUTHENTICATE).expect("challenge"),
                    "Basic realm=\"mecfeed\", charset=\"UTF-8\""
                );
                assert!(body.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn wrong_password_and_unknown_user_are_401() {
        let dir = one_version_dir();
        let app = app_with_clients(dir.path());
        for header_value in [
            basic_header("panosvm", "wrong"),
            basic_header("nobody", PANOS_PASSWORD),
        ] {
            let (status, _, body) = send_as(
                &app,
                Method::GET,
                "/feeds/panos-edl/address",
                Some(&header_value),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn a_listed_client_gets_its_feed_and_403_elsewhere() {
        let dir = one_version_dir();
        let good = basic_header("panosvm", PANOS_PASSWORD);
        let app = app_with_clients(dir.path());
        let (status, headers, body) =
            send_as(&app, Method::GET, "/feeds/panos-edl/address", Some(&good)).await;
        assert_eq!(status, StatusCode::OK);
        let (_, anonymous_headers, anonymous_body) = send(
            &app_for_peer(dir.path(), [127, 0, 0, 1]),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(body, anonymous_body);
        assert_eq!(
            headers.get(header::ETAG),
            anonymous_headers.get(header::ETAG)
        );
        let (status, _, body) =
            send_as(&app, Method::GET, "/feeds/panos-edl/domain", Some(&good)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn healthz_needs_no_client() {
        let dir = one_version_dir();
        let (status, _, _) =
            send_as(&app_with_clients(dir.path()), Method::GET, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Run `work` on this thread and return everything it logged.
    fn captured(work: impl Future<Output = ()>) -> String {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        mecmcp_audit::testutil::run_with_capture(|| runtime.block_on(work))
    }

    fn audit_lines(logs: &str) -> Vec<&str> {
        logs.lines()
            .filter(|line| line.contains(" audit: "))
            .collect()
    }

    /// Assert that `line` holds each `key=value` of `fields` exactly.
    fn assert_fields(line: &str, fields: &str) {
        for field in fields.split(' ') {
            assert!(
                line.split(' ').any(|found| found == field),
                "no {field:?} in {line}"
            );
        }
    }

    const PINNED: [u8; 32] = [7; 32];

    /// A Basic client and a certificate client; `peer` is what the handshake presented.
    fn app_with_both(dir: &Path, peer: Option<[u8; 32]>) -> axum::Router {
        let json = format!(
            r#"{{"version":1,"clients":[
                {{"name":"panosvm","basic_sha256":"{}","feeds":["panos-edl/address"]}},
                {{"name":"vsrx-ci","cert_sha256":"{}","feeds":["panos-edl/address"]}}
            ]}}"#,
            hex(&Sha256::digest(PANOS_PASSWORD.as_bytes())),
            hex(&PINNED),
        );
        router(App {
            snapshot_dir: dir.to_path_buf(),
            gate: loopback_gate(),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: Some(std::sync::Arc::new(
                crate::clients::Clients::from_json(json.as_bytes()).expect("clients"),
            )),
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        })
        .layer(axum::Extension(crate::tls::PeerCert(peer)))
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    /// The single audit line one request writes.
    fn one_line(app: &axum::Router, method: Method, uri: &str, auth: Option<&str>) -> String {
        let logs = captured(async {
            send_as(app, method, uri, auth).await;
        });
        let lines = audit_lines(&logs);
        assert_eq!(lines.len(), 1, "{uri}: {logs}");
        lines[0].to_string()
    }

    #[test]
    fn a_served_feed_is_logged_with_its_version() {
        let dir = one_version_dir();
        let digest = feed_document_digest(dir.path(), 1);
        let app = app_with_both(dir.path(), None);
        let good = basic_header("panosvm", PANOS_PASSWORD);
        let uri = "/feeds/panos-edl/address";
        let line = one_line(&app, Method::GET, uri, Some(&good));
        assert_fields(
            &line,
            "tool=mecfeed-serve action=read caller=panosvm identity_mechanism=basic \
             authorization=allowed result=ok reason= client_ip=127.0.0.1 method=GET \
             feed=panos-edl/address status=200 version=1 bytes=16",
        );
        assert_fields(&line, &format!("snapshot_digest={digest}"));
        assert!(line.contains(" duration_ms="), "{line}");
        let line = one_line(&app, Method::HEAD, uri, Some(&good));
        assert_fields(&line, "status=200 method=HEAD bytes=0 version=1");

        // 304: the same identity and snapshot, and no body.
        let logs = captured(async {
            let request = Request::get(uri)
                .header(header::AUTHORIZATION, &good)
                .header(header::IF_NONE_MATCH, "*")
                .body(Body::empty())
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        });
        let lines = audit_lines(&logs);
        assert_eq!(lines.len(), 1, "{logs}");
        assert_fields(
            lines[0],
            "caller=panosvm identity_mechanism=basic authorization=allowed result=ok reason= \
             feed=panos-edl/address status=304 version=1 bytes=0",
        );
        assert_fields(lines[0], &format!("snapshot_digest={digest}"));
    }

    #[test]
    fn a_certificate_client_is_logged_as_one() {
        let dir = one_version_dir();
        let app = app_with_both(dir.path(), Some(PINNED));
        let line = one_line(&app, Method::GET, "/feeds/panos-edl/address", None);
        assert_fields(
            &line,
            "caller=vsrx-ci identity_mechanism=client-cert authorization=allowed status=200",
        );
        // Both identities could be served; the certificate decides.
        let good = basic_header("panosvm", PANOS_PASSWORD);
        let line = one_line(&app, Method::GET, "/feeds/panos-edl/address", Some(&good));
        assert_fields(&line, "caller=vsrx-ci identity_mechanism=client-cert");
        let line = one_line(&app, Method::GET, "/feeds/panos-edl/domain", None);
        assert_fields(
            &line,
            "caller=vsrx-ci identity_mechanism=client-cert authorization=denied result=denied \
             reason=feed-not-allowed feed=panos-edl/domain status=403",
        );
    }

    #[test]
    fn each_refusal_and_error_writes_one_line_without_a_version() {
        let dir = one_version_dir();
        let unsigned = one_version_dir();
        std::fs::remove_file(sig_path(unsigned.path(), 1)).expect("remove");
        let empty = tempfile::tempdir().expect("tempdir");
        let app = app_with_both(dir.path(), None);
        let other_cert = app_with_both(dir.path(), Some([9; 32]));
        let unsigned = app_with_both(unsigned.path(), None);
        let empty = app_with_both(empty.path(), None);
        let anonymous = app_for_peer(dir.path(), [127, 0, 0, 1]);
        let outsider = app_for_peer(dir.path(), [8, 8, 8, 8]);
        let good = basic_header("panosvm", PANOS_PASSWORD);
        let wrong = basic_header("panosvm", "wrong");
        let unknown = basic_header("nobody", PANOS_PASSWORD);
        let (good, wrong, unknown) = (
            Some(good.as_str()),
            Some(wrong.as_str()),
            Some(unknown.as_str()),
        );
        let address = "/feeds/panos-edl/address";
        let cases = [
            (
                &app,
                Method::GET,
                address,
                None,
                "caller= identity_mechanism=none authorization=denied result=denied \
              reason=no-credentials feed=panos-edl/address status=401",
            ),
            (
                &app,
                Method::GET,
                address,
                unknown,
                "caller= identity_mechanism=none authorization=denied result=denied \
              reason=unknown-user feed=panos-edl/address status=401",
            ),
            (
                &app,
                Method::GET,
                address,
                wrong,
                "caller=panosvm identity_mechanism=none authorization=denied result=denied \
              reason=bad-password feed=panos-edl/address status=401",
            ),
            (
                &other_cert,
                Method::GET,
                address,
                None,
                "caller= identity_mechanism=none authorization=denied result=denied \
              reason=cert-not-listed feed=panos-edl/address status=401",
            ),
            (
                &app,
                Method::GET,
                "/feeds/panos-edl/domain",
                good,
                "caller=panosvm identity_mechanism=basic authorization=denied result=denied \
              reason=feed-not-allowed feed=panos-edl/domain status=403",
            ),
            (
                &outsider,
                Method::GET,
                address,
                None,
                "caller= identity_mechanism=none authorization=denied result=denied \
              reason=cidr feed=other status=403",
            ),
            (
                &app,
                Method::GET,
                "/feeds/nope/nothing",
                None,
                "authorization=denied reason=no-credentials feed=other status=401",
            ),
            (
                &anonymous,
                Method::GET,
                "/feeds/nope/nothing",
                None,
                "caller= identity_mechanism=none authorization=no_auth result=error \
              reason=not-found feed=other status=404",
            ),
            (
                &anonymous,
                Method::GET,
                "/feeds/junos-dynamic-address/domain",
                None,
                "result=error reason=not-found feed=junos-dynamic-address/domain status=404",
            ),
            (
                &anonymous,
                Method::GET,
                "/nope",
                None,
                "authorization=no_auth result=error reason=not-found feed=other status=404",
            ),
            (
                &app,
                Method::POST,
                address,
                good,
                "caller=panosvm identity_mechanism=basic authorization=allowed result=error \
              reason=method method=other feed=panos-edl/address status=405",
            ),
            (
                &anonymous,
                Method::POST,
                "/healthz",
                None,
                "authorization=no_auth result=error reason=method feed=other status=405",
            ),
            (
                &unsigned,
                Method::GET,
                address,
                good,
                "caller=panosvm authorization=allowed result=error reason=not-verified \
              feed=panos-edl/address status=503",
            ),
            (
                &empty,
                Method::GET,
                address,
                good,
                "caller=panosvm authorization=allowed result=error reason=no-snapshot \
              feed=panos-edl/address status=404",
            ),
            (
                &anonymous,
                Method::GET,
                address,
                None,
                "caller= identity_mechanism=none authorization=no_auth result=ok \
              feed=panos-edl/address status=200 version=1",
            ),
        ];
        for (app, method, uri, auth, fields) in cases {
            let line = one_line(app, method, uri, auth);
            assert_fields(&line, fields);
            if !fields.contains("status=200") {
                assert!(!line.contains("version="), "{line}");
                assert!(!line.contains("snapshot_digest="), "{line}");
            }
        }
    }

    #[test]
    fn secrets_unlisted_names_and_raw_paths_are_never_logged() {
        let dir = one_version_dir();
        let app = app_with_both(dir.path(), None);
        let wrong = basic_header("panosvm", "wrong-password-value");
        let typed = basic_header("password-as-user-value", "x");
        let logs = captured(async {
            for (uri, auth) in [
                ("/feeds/panos-edl/address?token=query-value", &wrong),
                ("/feeds/panos-edl/address", &typed),
                ("/feeds/panos-edl/odd%22%0Apath-value", &wrong),
                ("/raw-path-value/%2e%2e?q=query-value", &typed),
            ] {
                send_as(&app, Method::GET, uri, Some(auth)).await;
            }
        });
        assert_eq!(audit_lines(&logs).len(), 4, "{logs}");
        for secret in [
            "wrong-password-value",
            "password-as-user-value",
            "query-value",
            "path-value",
            "odd",
            "Basic",
            &wrong[6..],
            &typed[6..],
        ] {
            assert!(!logs.contains(secret), "{secret} in {logs}");
        }
    }

    #[test]
    fn healthz_writes_nothing_and_a_flood_writes_one_rate_line() {
        let dir = one_version_dir();
        let healthy = app_with_clients(dir.path());
        let logs = captured(async {
            send_as(&healthy, Method::GET, "/healthz", None).await;
            send_as(&healthy, Method::HEAD, "/healthz", None).await;
        });
        assert_eq!(audit_lines(&logs), Vec::<&str>::new(), "{logs}");

        let (_, limited) = rate_limited(dir.path(), [127, 0, 0, 1]);
        let logs = captured(async {
            for _ in 0..10 {
                send_as(&limited, Method::GET, "/healthz", None).await;
            }
        });
        let lines = audit_lines(&logs);
        assert_eq!(lines.len(), 1, "{logs}");
        assert_fields(
            lines[0],
            "tool=mecfeed-serve action=read caller= identity_mechanism=none \
             authorization=denied result=denied reason=rate client_ip=127.0.0.1",
        );
    }

    #[test]
    fn audit_format_is_text_or_json() {
        use clap::Parser;
        let with = |value: &'static str| {
            super::Args::try_parse_from([
                "mecfeed-serve",
                "--generate-basic-password",
                "--audit-format",
                value,
            ])
        };
        assert!(with("text").is_ok());
        assert!(with("json").is_ok());
        assert!(with("yaml").is_err());
    }

    #[test]
    fn exactly_one_client_mode_is_required() {
        use clap::Parser;
        let base = [
            "mecfeed-serve",
            "--tls-cert",
            "c",
            "--tls-key",
            "k",
            "--feed-config",
            "f",
            "--snapshot-dir",
            "d",
            "--trusted-snapshot-key",
            "p",
        ];
        assert!(super::Args::try_parse_from(base).is_err());
        assert!(
            super::Args::try_parse_from(base.iter().chain(&["--allow-anonymous-feeds"])).is_ok()
        );
        assert!(super::Args::try_parse_from(base.iter().chain(&["--clients-file", "x"])).is_ok());
        assert!(
            super::Args::try_parse_from(base.iter().chain(&[
                "--clients-file",
                "x",
                "--allow-anonymous-feeds"
            ]))
            .is_err()
        );
    }

    fn two_version_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = now();
        let mut versions = feed_versions();
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.1", at, at + DAY)],
        );
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.3", at, at + DAY)],
        );
        write_layout(dir.path(), &versions, 2, 2);
        dir
    }

    fn feed_document_digest(dir: &Path, version: u64) -> String {
        let bytes = std::fs::read(dir.join(format!("versions/{version}/snapshot.json")))
            .expect("read snapshot");
        serde_json::from_slice::<mecfeedmcp_core::SnapshotDocument>(&bytes)
            .expect("parse snapshot")
            .digest
    }

    async fn send(
        app: &axum::Router,
        method: Method,
        uri: &str,
        if_none_match: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(value) = if_none_match {
            request = request.header(header::IF_NONE_MATCH, value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.expect("body");
        (parts.status, parts.headers, bytes.to_vec())
    }

    fn etag_of(body: &[u8]) -> String {
        format!("\"sha256-{}\"", hex(&Sha256::digest(body)))
    }

    async fn status_of(app: &axum::Router) -> StatusCode {
        send(app, Method::GET, "/feeds/panos-edl/address", None)
            .await
            .0
    }

    #[tokio::test]
    async fn missing_signature_fails_closed() {
        let dir = one_version_dir();
        std::fs::remove_file(sig_path(dir.path(), 1)).expect("remove");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn signature_by_an_untrusted_key_fails_closed() {
        let dir = one_version_dir();
        let digest = feed_document_digest(dir.path(), 1);
        std::fs::write(
            sig_path(dir.path(), 1),
            signature_for(&test_key(9), &digest),
        )
        .expect("write");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn signature_over_another_digest_fails_closed() {
        let dir = one_version_dir();
        let other = "ab".repeat(32);
        std::fs::write(sig_path(dir.path(), 1), signature_for(&test_key(1), &other))
            .expect("write");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn signature_copied_from_another_version_fails_closed() {
        let dir = two_version_dir();
        std::fs::copy(sig_path(dir.path(), 1), sig_path(dir.path(), 2)).expect("copy");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_changed_older_version_is_refused() {
        let dir = two_version_dir();
        let at = now();
        let mut other = feed_versions();
        publish(
            &mut other,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.9", at, at + DAY)],
        );
        std::fs::write(
            dir.path().join("versions/1/snapshot.json"),
            serde_json::to_vec(&other.document(1).expect("document")).expect("serialize"),
        )
        .expect("write snapshot");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// Move the second row into the first row's source label; digest unchanged.
    fn fold_second_row(
        mut document: mecfeedmcp_core::SnapshotDocument,
    ) -> mecfeedmcp_core::SnapshotDocument {
        let second = document.entries.remove(1);
        let first = &mut document.entries[0];
        first.source = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\nip\t{}\t{}",
            first.source,
            first.confidence,
            first.first_seen,
            first.last_seen,
            first.expires_at,
            u8::from(first.broad_explicit),
            second.value,
            second.source
        );
        first.confidence = second.confidence;
        first.first_seen = second.first_seen;
        first.last_seen = second.last_seen;
        first.expires_at = second.expires_at;
        first.broad_explicit = second.broad_explicit;
        document
    }

    #[tokio::test]
    async fn a_row_merged_into_another_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = now();
        let mut versions = feed_versions();
        publish(
            &mut versions,
            at,
            vec![
                entry(IndicatorKind::Ip, "1.0.0.1", at, at + DAY),
                entry(IndicatorKind::Ip, "1.0.0.2", at, at + DAY),
            ],
        );
        write_layout(dir.path(), &versions, 1, 1);
        let folded = fold_second_row(versions.document(1).expect("document"));
        std::fs::write(
            dir.path().join("versions/1/snapshot.json"),
            serde_json::to_vec(&folded).expect("serialize"),
        )
        .expect("write snapshot");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_bad_historical_signature_is_not_read() {
        let dir = two_version_dir();
        std::fs::write(sig_path(dir.path(), 1), b"garbage").expect("write");
        assert_eq!(status_of(&app(dir.path())).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_symlinked_signature_fails_closed() {
        let dir = one_version_dir();
        let path = sig_path(dir.path(), 1);
        let real = dir.path().join("real.sig");
        std::fs::rename(&path, &real).expect("move");
        std::os::unix::fs::symlink(&real, &path).expect("symlink");
        assert_eq!(
            status_of(&app(dir.path())).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn either_of_two_trusted_keys_verifies() {
        let dir = one_version_dir();
        let digest = feed_document_digest(dir.path(), 1);
        std::fs::write(
            sig_path(dir.path(), 1),
            signature_for(&test_key(2), &digest),
        )
        .expect("write");
        let keys = trusted(&[&test_key(1), &test_key(2)]);
        assert_eq!(
            status_of(&app_with_trust(dir.path(), keys)).await,
            StatusCode::OK
        );
    }

    #[test]
    fn trusted_key_files_are_checked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = dir.path().join("good.pub");
        let bad = dir.path().join("bad.pub");
        std::fs::write(&good, format!("{}\n", public_text(&test_key(1)))).expect("write");
        std::fs::write(&bad, "not a key\n").expect("write");
        assert!(load_trusted_keys(std::slice::from_ref(&good)).is_ok());
        assert!(load_trusted_keys(&[]).is_err());
        assert!(load_trusted_keys(&[good.clone(), good.clone()]).is_err());
        assert!(load_trusted_keys(&[good, bad]).is_err());
        assert!(load_trusted_keys(&[dir.path().join("missing.pub")]).is_err());
    }

    #[tokio::test]
    async fn operator_allowlisted_value_in_a_published_version_fails_closed() {
        let dir = one_version_dir();
        let policy = Policy::try_new(
            vec![],
            vec!["1.0.0.0/24".parse().expect("cidr")],
            Vec::<&str>::new(),
            Limits::default(),
        )
        .expect("policy");
        let app = app_with_policy(dir.path(), [127, 0, 0, 1], policy);
        let (status, _, body) = send(&app, Method::GET, "/feeds/panos-edl/address", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.is_empty());
    }

    #[test]
    fn feed_config_accepts_mcp_keys_and_rejects_bad_input() {
        let example = include_str!("../../../examples/feed.example.json");
        let ok: FeedPolicyConfig = serde_json::from_str(example).expect("example parses");
        ok.policy().expect("policy");
        let with_misp = example.replacen(
            "\"tenant\"",
            "\"misp\": {\"base_url\": \"https://misp.example.org\"}, \"tenant\"",
            1,
        );
        serde_json::from_str::<FeedPolicyConfig>(&with_misp).expect("misp parses");
        let parse = |text: &str| serde_json::from_str::<FeedPolicyConfig>(text);
        assert!(parse(r#"{"version":1,"tenant":"lab","allow_cirds":["1.0.0.0/24"]}"#).is_err());
        assert!(parse(r#"{"tenant":"lab"}"#).is_err());
        assert!(parse(r#"{"version":2}"#).expect("parses").policy().is_err());
        let bad = parse(r#"{"version":1,"allow_cidrs":["not-a-cidr"]}"#).expect("parses");
        assert!(bad.policy().is_err());
        let bad_suffix = parse(r#"{"version":1,"allow_domain_suffixes":["x"]}"#).expect("parses");
        assert!(bad_suffix.policy().is_err());
    }

    #[tokio::test]
    async fn allowlist_entry_matching_only_history_does_not_block_a_clean_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old = now() - 10 * DAY;
        let at = now();
        let mut versions = feed_versions();
        publish(
            &mut versions,
            old,
            vec![entry(IndicatorKind::Ip, "1.0.0.1", old, old + DAY)],
        );
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.2", at, at + DAY)],
        );
        let second = versions.document(2).expect("v2");
        assert!(second.entries.iter().all(|row| row.value != "1.0.0.1"));
        write_layout(dir.path(), &versions, 2, 2);
        let policy = Policy::try_new(
            vec![],
            vec!["1.0.0.1/32".parse().expect("cidr")],
            Vec::<&str>::new(),
            Limits::default(),
        )
        .expect("policy");
        let app = app_with_policy(dir.path(), [127, 0, 0, 1], policy);
        let (status, _, body) = send(&app, Method::GET, "/feeds/panos-edl/address", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"1.0.0.2\n");
    }

    #[tokio::test]
    async fn a_recorded_broad_exception_in_history_does_not_block_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old = now() - 10 * DAY;
        let at = now();
        let permitting = Limits {
            permit_explicit_broad: true,
            ..Limits::default()
        };
        let mut versions = FeedVersions::open(
            Policy::try_new(vec![], vec![], Vec::<&str>::new(), permitting).expect("policy"),
        );
        publish(
            &mut versions,
            old,
            vec![ProposedEntry {
                allow_broad_prefix: true,
                ..entry(IndicatorKind::Cidr, "1.0.0.0/16", old, old + DAY)
            }],
        );
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.2", at, at + DAY)],
        );
        write_layout(dir.path(), &versions, 2, 2);
        let (status, _, body) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"1.0.0.2\n");
    }

    #[tokio::test]
    async fn the_real_router_closes_an_old_connection() {
        let dir = one_version_dir();
        let gate = Gate::new(
            vec!["127.0.0.0/8".parse().expect("loopback")],
            ServeLimits {
                reuse_limit: std::time::Duration::ZERO,
                ..ServeLimits::default()
            },
        );
        let app = router(App {
            gate,
            snapshot_dir: dir.path().to_path_buf(),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: None,
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        })
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        let old = Request::builder()
            .uri("/healthz")
            .extension(crate::tls::Opened(std::time::Instant::now()))
            .body(Body::empty())
            .expect("request");
        let response = app.clone().oneshot(old).await.expect("response");
        assert_eq!(response.headers()[header::CONNECTION], "close");
        // Without an accept time, as in the other router tests, nothing is added.
        let (_, headers, _) = send(&app, Method::GET, "/healthz", None).await;
        assert!(!headers.contains_key(header::CONNECTION));
    }

    #[tokio::test]
    async fn allowlist_covers_unmatched_routes() {
        let dir = one_version_dir();
        let outsider = app_for_peer(dir.path(), [8, 8, 8, 8]);
        let (status, _, _) = send(&outsider, Method::GET, "/nope", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = send(&outsider, Method::GET, "/healthz", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = send(&app(dir.path()), Method::GET, "/nope", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unreadable_snapshot_dir_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = one_version_dir();
        let mode = std::fs::metadata(dir.path()).expect("meta").permissions();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000))
            .expect("chmod");
        let readable = std::fs::read_dir(dir.path()).is_ok();
        let (status, _, _) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        std::fs::set_permissions(dir.path(), mode).expect("restore");
        if !readable {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[tokio::test]
    async fn serves_rendered_feed_with_content_type_and_etag() {
        let dir = one_version_dir();
        let (status, headers, body) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"1.0.0.1\n1.0.0.2\n");
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
        assert_eq!(
            headers[header::ETAG].to_str().expect("etag"),
            etag_of(&body)
        );
    }

    #[tokio::test]
    async fn if_none_match_gives_304_only_on_a_match() {
        let dir = one_version_dir();
        let app = app(dir.path());
        let uri = "/feeds/panos-edl/address";
        let (_, headers, body) = send(&app, Method::GET, uri, None).await;
        let etag = etag_of(&body);
        assert_eq!(headers[header::ETAG].to_str().expect("etag"), etag);
        let weak = format!("\"other\", W/{etag}");
        for matching in [etag.as_str(), weak.as_str(), "*"] {
            let (status, headers, body) = send(&app, Method::GET, uri, Some(matching)).await;
            assert_eq!(status, StatusCode::NOT_MODIFIED, "{matching}");
            assert_eq!(headers[header::ETAG].to_str().expect("etag"), etag);
            assert!(body.is_empty());
        }
        let (status, _, body) = send(&app, Method::GET, uri, Some("\"sha256-nope\"")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn head_has_headers_and_no_body() {
        let dir = one_version_dir();
        let (status, headers, body) = send(
            &app(dir.path()),
            Method::HEAD,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(header::ETAG));
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn new_current_version_is_served_with_a_new_etag() {
        let (dir, mut versions) = one_version();
        let app = app(dir.path());
        let uri = "/feeds/panos-edl/address";
        let (_, first, _) = send(&app, Method::GET, uri, None).await;
        let at = now();
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.3", at, at + DAY)],
        );
        write_layout(dir.path(), &versions, 2, 2);
        let (status, second, body) = send(&app, Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.ends_with(b"1.0.0.3\n"), "{body:?}");
        assert_ne!(first[header::ETAG], second[header::ETAG]);
    }

    #[tokio::test]
    async fn tampered_snapshot_fails_closed() {
        let dir = one_version_dir();
        let path = dir.path().join("versions/1/snapshot.json");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("1.0.0.1"));
        std::fs::write(&path, text.replace("1.0.0.1", "1.0.0.9")).expect("tamper");
        let (status, _, body) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn stale_current_and_version_gaps_fail_closed() {
        let at = now();
        let mut versions = feed_versions();
        for value in ["1.0.0.1", "1.0.0.2", "1.0.0.3"] {
            publish(
                &mut versions,
                at,
                vec![entry(IndicatorKind::Ip, value, at, at + DAY)],
            );
        }
        let stale = tempfile::tempdir().expect("tempdir");
        write_layout(stale.path(), &versions, 3, 2);
        let gap = tempfile::tempdir().expect("tempdir");
        write_layout(gap.path(), &versions, 3, 3);
        std::fs::remove_dir_all(gap.path().join("versions/2")).expect("remove");
        for dir in [&stale, &gap] {
            let (status, _, body) = send(
                &app(dir.path()),
                Method::GET,
                "/feeds/panos-edl/address",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn symlinked_snapshot_fails_closed() {
        let dir = one_version_dir();
        let real = dir.path().join("versions/1/snapshot.json");
        let moved = dir.path().join("elsewhere.json");
        std::fs::rename(&real, &moved).expect("move");
        std::os::unix::fs::symlink(&moved, &real).expect("symlink");
        let (status, _, _) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn empty_snapshot_dir_is_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (status, _, body) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn unknown_routes_and_unsupported_pairs_are_not_found() {
        let dir = one_version_dir();
        let app = app(dir.path());
        for uri in [
            "/feeds/junos-dynamic-address/domain",
            "/feeds/nope/address",
            "/feeds/panos-edl/nope",
            "/feeds/panos-edl",
            "/feeds",
            "/",
        ] {
            let (status, _, body) = send(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            assert!(body.is_empty(), "{uri}");
        }
    }

    #[tokio::test]
    async fn post_is_405_and_disallowed_peer_is_403() {
        let dir = one_version_dir();
        let uri = "/feeds/panos-edl/address";
        let (status, headers, _) = send(&app(dir.path()), Method::POST, uri, None).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers[header::ALLOW], "GET, HEAD");
        let outsider = app_for_peer(dir.path(), [8, 8, 8, 8]);
        let (status, _, _) = send(&outsider, Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn expired_entries_are_omitted_but_live_ones_are_served() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = now() - 10 * DAY;
        let mut versions = feed_versions();
        publish(
            &mut versions,
            at,
            vec![
                entry(IndicatorKind::Ip, "1.0.0.1", at, at + DAY),
                entry(IndicatorKind::Ip, "1.0.0.2", at, at + 20 * DAY),
            ],
        );
        write_layout(dir.path(), &versions, 1, 1);
        let (status, _, body) = send(
            &app(dir.path()),
            Method::GET,
            "/feeds/panos-edl/address",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"1.0.0.2\n");
    }

    #[test]
    fn loopback_is_allowed_by_default_prefix() {
        let gate = loopback_gate();
        assert!(gate.allows(IpAddr::from([127, 0, 0, 1])));
        assert!(!gate.allows(IpAddr::from([8, 8, 8, 8])));
    }

    #[test]
    fn crate_version_is_nonempty() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
        assert!(!mecfeedmcp_core::version().is_empty());
    }

    struct Pki {
        ca: CertifiedIssuer<'static, KeyPair>,
    }

    impl Pki {
        fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            Self {
                ca: CertifiedIssuer::self_signed(params, KeyPair::generate().expect("key"))
                    .expect("ca"),
            }
        }

        /// A leaf for `name`: (cert DER, key DER, cert PEM, key PEM).
        fn leaf(
            &self,
            name: &str,
            usage: ExtendedKeyUsagePurpose,
        ) -> (
            CertificateDer<'static>,
            PrivateKeyDer<'static>,
            String,
            String,
        ) {
            let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate().expect("key");
            let cert = params.signed_by(&key, &self.ca).expect("leaf");
            (
                cert.der().clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                cert.pem(),
                key.serialize_pem(),
            )
        }
    }

    /// Serve the real router over TLS with `--client-ca` set to `pki`'s CA.
    async fn start_tls(dir: &Path, pki: &Pki, clients_json: &str) -> SocketAddr {
        let files = tempfile::tempdir().expect("tls files");
        let (_, _, cert_pem, key_pem) = pki.leaf("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let (cert_path, key_path, ca_path) = (
            files.path().join("tls.crt"),
            files.path().join("tls.key"),
            files.path().join("client-ca.pem"),
        );
        std::fs::write(&cert_path, cert_pem).expect("cert");
        std::fs::write(&key_path, key_pem).expect("key");
        std::fs::write(&ca_path, pki.ca.pem()).expect("ca");
        let config = crate::tls::server_config(
            &cert_path,
            &key_path,
            Some(&ca_path),
            std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .expect("server config");
        let app = App {
            snapshot_dir: dir.to_path_buf(),
            gate: loopback_gate(),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: Some(std::sync::Arc::new(
                crate::clients::Clients::from_json(clients_json.as_bytes()).expect("clients"),
            )),
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        };
        let handle = axum_server::Handle::new();
        let listener =
            crate::limits::listen(SocketAddr::from(([127, 0, 0, 1], 0))).expect("listen");
        tokio::spawn(crate::limits::serve(
            listener,
            axum_server::tls_rustls::RustlsConfig::from_config(config),
            std::sync::Arc::clone(&app.gate),
            router(app),
            handle.clone(),
        ));
        handle.listening().await.expect("bound")
    }

    /// GET the panos-edl address feed over TLS; returns the raw response.
    async fn tls_get(
        addr: SocketAddr,
        pki: &Pki,
        client: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
        authorization: Option<String>,
    ) -> std::io::Result<String> {
        tls_request("GET", addr, pki, client, authorization).await
    }

    /// Ask for the panos-edl address feed over TLS; returns the raw response.
    async fn tls_request(
        method: &str,
        addr: SocketAddr,
        pki: &Pki,
        client: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
        authorization: Option<String>,
    ) -> std::io::Result<String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca.der().clone()).expect("root");
        let builder = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
        let config = match client {
            Some((cert, key)) => builder
                .with_client_auth_cert(vec![cert], key)
                .expect("client cert"),
            None => builder.with_no_client_auth(),
        };
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await?;
        let mut request = format!(
            "{method} /feeds/panos-edl/address HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        );
        if let Some(value) = authorization {
            request.push_str(&format!("Authorization: {value}\r\n"));
        }
        request.push_str("\r\n");
        tls.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    }

    fn tls_clients(pinned: &CertificateDer<'_>) -> String {
        format!(
            r#"{{"version":1,"clients":[
                {{"name":"vsrx-ci","cert_sha256":"{}","feeds":["panos-edl/address"]}},
                {{"name":"panosvm","basic_sha256":"{}","feeds":["panos-edl/address"]}}
            ]}}"#,
            hex(&Sha256::digest(pinned.as_ref())),
            hex(&Sha256::digest(b"pw")),
        )
    }

    #[tokio::test]
    async fn a_pinned_client_certificate_gets_the_feed() {
        let dir = one_version_dir();
        let pki = Pki::new();
        let (cert, key, _, _) = pki.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let addr = start_tls(dir.path(), &pki, &tls_clients(&cert)).await;
        let response = tls_get(addr, &pki, Some((cert, key)), None)
            .await
            .expect("response");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[tokio::test]
    async fn a_ca_signed_but_unlisted_certificate_is_401() {
        let dir = one_version_dir();
        let pki = Pki::new();
        let (pinned, _, _, _) = pki.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let (other, other_key, _, _) = pki.leaf("other", ExtendedKeyUsagePurpose::ClientAuth);
        let addr = start_tls(dir.path(), &pki, &tls_clients(&pinned)).await;
        let response = tls_get(addr, &pki, Some((other, other_key)), None)
            .await
            .expect("response");
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    }

    #[tokio::test]
    async fn a_certificate_from_another_ca_fails_the_handshake() {
        let dir = one_version_dir();
        let pki = Pki::new();
        let (pinned, pinned_key, _, _) = pki.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let foreign = Pki::new();
        let (cert, key, _, _) = foreign.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let addr = start_tls(dir.path(), &pki, &tls_clients(&pinned)).await;
        // The same listener serves the pinned certificate, so the refusal below is the CA.
        let accepted = tls_get(addr, &pki, Some((pinned, pinned_key)), None)
            .await
            .expect("pinned certificate response");
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        // TLS 1.3 may report the rejection on the first read rather than at connect.
        if let Ok(response) = tls_get(addr, &pki, Some((cert, key)), None).await {
            assert!(!response.starts_with("HTTP/"), "{response}");
        }
    }

    #[tokio::test]
    async fn no_certificate_with_good_basic_gets_the_feed() {
        let dir = one_version_dir();
        let pki = Pki::new();
        let (pinned, _, _, _) = pki.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let addr = start_tls(dir.path(), &pki, &tls_clients(&pinned)).await;
        let response = tls_get(addr, &pki, None, Some(basic_header("panosvm", "pw")))
            .await
            .expect("response");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[tokio::test]
    async fn head_and_get_send_the_same_length() {
        let dir = one_version_dir();
        let pki = Pki::new();
        let (pinned, _, _, _) = pki.leaf("vsrx-ci", ExtendedKeyUsagePurpose::ClientAuth);
        let addr = start_tls(dir.path(), &pki, &tls_clients(&pinned)).await;
        let mut lengths = Vec::new();
        for method in ["GET", "HEAD"] {
            let response = tls_request(
                method,
                addr,
                &pki,
                None,
                Some(basic_header("panosvm", "pw")),
            )
            .await
            .expect("response");
            let (head, body) = response.split_once("\r\n\r\n").expect("head and body");
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert_eq!(body.is_empty(), method == "HEAD", "{method}: {body}");
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .expect("content-length")
                .to_string();
            lengths.push(length);
        }
        assert_eq!(lengths, ["16", "16"]);
    }

    #[test]
    fn a_refused_snapshot_writes_one_bounded_error_line() {
        let dir = one_version_dir();
        let path = dir.path().join("versions/1/snapshot.json");
        let text = std::fs::read_to_string(&path).expect("read");
        let kind = format!(r#""kind":"two\nlines{}""#, "x".repeat(4000));
        let changed = text.replacen(r#""kind":"ip""#, &kind, 1);
        assert_ne!(changed, text);
        std::fs::write(&path, changed).expect("write");
        let app = app(dir.path());
        let logs = captured(async {
            assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);
        });
        let lines: Vec<&str> = logs.lines().collect();
        assert_eq!(lines.len(), 2, "{logs}");
        assert!(lines[0].contains("does not verify"), "{logs}");
        assert!(lines[0].contains("two\\nlines"), "{logs}");
        assert!(lines[0].len() < 700, "{}", lines[0].len());
    }

    /// An app whose failed loads are repeated after `load_retry`.
    fn retrying_app(dir: &Path, load_retry: Duration) -> App {
        App {
            snapshot_dir: dir.to_path_buf(),
            gate: Gate::new(
                vec!["127.0.0.0/8".parse().expect("loopback")],
                ServeLimits {
                    load_retry,
                    ..ServeLimits::default()
                },
            ),
            policy: empty_policy(),
            trusted: trusted(&[&test_key(1)]),
            clients: None,
            reload: std::sync::Arc::default(),
            cache: std::sync::Arc::default(),
        }
    }

    fn local(app: App) -> axum::Router {
        router(app).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    #[test]
    fn a_lower_or_removed_current_is_not_served_after_a_verified_set() {
        let dir = two_version_dir();
        let app = app(dir.path());
        let logs = captured(async {
            assert_eq!(status_of(&app).await, StatusCode::OK);
            let newer = dir.path().join("versions/2");
            let aside = dir.path().join("aside");
            let current = dir.path().join("current");

            std::fs::rename(&newer, &aside).expect("move");
            std::fs::write(&current, "1\n").expect("write");
            assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);

            std::fs::remove_file(&current).expect("remove");
            std::fs::rename(dir.path().join("versions"), dir.path().join("kept")).expect("move");
            assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);

            std::fs::rename(dir.path().join("kept"), dir.path().join("versions")).expect("move");
            std::fs::rename(&aside, &newer).expect("move");
            std::fs::write(&current, "2\n").expect("write");
            assert_eq!(status_of(&app).await, StatusCode::OK);
        });
        let behind = "current is behind the version already verified";
        assert_eq!(logs.matches(behind).count(), 2, "{logs}");
    }

    #[tokio::test]
    async fn a_higher_set_must_contain_the_verified_version() {
        let dir = one_version_dir();
        let app = app(dir.path());
        assert_eq!(status_of(&app).await, StatusCode::OK);
        let at = now();
        let mut other = feed_versions();
        for value in ["1.0.0.8", "1.0.0.9"] {
            publish(
                &mut other,
                at,
                vec![entry(IndicatorKind::Ip, value, at, at + DAY)],
            );
        }
        write_layout(dir.path(), &other, 2, 2);
        assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_failed_load_waits_before_it_is_repeated() {
        for (load_retry, after) in [
            (Duration::from_secs(3600), StatusCode::SERVICE_UNAVAILABLE),
            (Duration::ZERO, StatusCode::OK),
        ] {
            let dir = one_version_dir();
            let app = local(retrying_app(dir.path(), load_retry));
            let signature = std::fs::read(sig_path(dir.path(), 1)).expect("read");
            std::fs::remove_file(sig_path(dir.path(), 1)).expect("remove");
            assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);
            std::fs::write(sig_path(dir.path(), 1), signature).expect("restore");
            assert_eq!(status_of(&app).await, after, "{load_retry:?}");
        }
    }

    #[tokio::test]
    async fn a_changed_current_is_loaded_at_once() {
        let (dir, mut versions) = one_version();
        let app = local(retrying_app(dir.path(), Duration::from_secs(3600)));
        std::fs::remove_file(sig_path(dir.path(), 1)).expect("remove");
        assert_eq!(status_of(&app).await, StatusCode::SERVICE_UNAVAILABLE);
        let at = now();
        publish(
            &mut versions,
            at,
            vec![entry(IndicatorKind::Ip, "1.0.0.3", at, at + DAY)],
        );
        write_layout(dir.path(), &versions, 2, 2);
        assert_eq!(status_of(&app).await, StatusCode::OK);
    }

    #[test]
    fn a_dropped_request_leaves_its_load_holding_the_lock() {
        // One blocking thread, so a task queued on it holds back the ones behind it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        let dir = one_version_dir();
        let app = retrying_app(dir.path(), Duration::from_secs(5));
        runtime.block_on(async {
            let mut request = Box::pin(super::verified(&app));
            // First poll: reading `current` is queued, then the blocker behind it.
            tokio::select! {
                biased;
                _ = &mut request => panic!("finished early"),
                () = std::future::ready(()) => {}
            }
            let (started, has_started) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).expect("send");
                released.recv().expect("release");
            });
            has_started.recv().expect("the blocker runs");
            // Second poll: the load is queued behind the blocker; then the client goes away.
            tokio::select! {
                biased;
                _ = &mut request => panic!("finished early"),
                () = std::future::ready(()) => {}
            }
            drop(request);
            assert!(app.reload.try_lock().is_err(), "a second load could start");
            release.send(()).expect("release");
            blocker.await.expect("blocker");
            let _reload = app.reload.lock().await;
            assert!(app.cache.read().expect("cache").is_some(), "not stored");
        });
    }
}
