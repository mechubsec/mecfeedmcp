//! Fuzz harness for everything the router does with a parsed request.
//!
//! Each input is one request. The expected status, headers, body and log line
//! come from the model here, which never calls the server's own authorization
//! or matching functions.
//!
//! Input: a flags byte (bits 0-1: peer certificate, bit 2: refused address),
//! then `METHOD target`, then `Name: value` lines.

use crate::{
    App, Gate, ServeLimits,
    clients::Clients,
    hex, router,
    tls::{Opened, PeerCert},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use mecfeedmcp_core::{
    FeedVersions, IndicatorKind, Limits, Policy, Proposal, ProposedEntry, PublicKey, TrustedKeys,
    encode_signature_file, signed_message,
};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    num::NonZeroU32,
    sync::{Arc, LazyLock, Mutex, PoisonError},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span,
};

const PASSWORD: &str = "fw1-password";
const PINNED: [u8; 32] = [7; 32];
const UNPINNED: [u8; 32] = [9; 32];
// Both clients list the last feed, so the certificate's precedence is visible.
const BASIC_FEEDS: [&str; 3] = [
    "panos-edl/address",
    "panos-edl/domain",
    "opnsense-url-table/address",
];
const CERT_FEEDS: [&str; 2] = ["junos-dynamic-address/prefix", "opnsense-url-table/address"];
const ALLOWED_PEER: [u8; 4] = [127, 0, 0, 1];
const REFUSED_PEER: [u8; 4] = [192, 0, 2, 1];
const FORMATS: [&str; 4] = [
    "panos-edl",
    "junos-dynamic-address",
    "fortigate-threat-feed",
    "opnsense-url-table",
];
const KINDS: [&str; 3] = ["address", "prefix", "domain"];
/// Words a log value may hold whatever the request says.
const FIXED_WORDS: [&str; 16] = [
    "method",
    "cidr",
    "no-credentials",
    "unknown-user",
    "bad-password",
    "cert-not-listed",
    "feed-not-allowed",
    "not-found",
    "mecfeed-serve",
    "client-cert",
    "no_auth",
    "127.0.0.1",
    "192.0.2.1",
    "400 Bad Request",
    "rejecting request",
    "axum::extract::path::FailedToDeserializePathParams",
];

struct Harness {
    runtime: tokio::runtime::Runtime,
    router: Router,
    digest: String,
    // Lives in a static, so the directory is left in TMPDIR when the process ends.
    _dir: tempfile::TempDir,
}

static HARNESS: LazyLock<Harness> = LazyLock::new(harness);

/// Write one signed version and put the real router in front of it.
fn harness() -> Harness {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .expect("clock after epoch");
    let entry = |kind, value: &str| ProposedEntry {
        kind,
        value: value.to_string(),
        source: "lab".to_string(),
        confidence: 50,
        first_seen: now,
        last_seen: now,
        expires_at: Some(now + 29 * 86_400),
        allow_broad_prefix: false,
    };
    let policy = Policy::try_new(vec![], vec![], Vec::<&str>::new(), Limits::default())
        .expect("default policy");
    let mut versions = FeedVersions::open(policy.clone());
    let entries = vec![
        entry(IndicatorKind::Ip, "1.0.0.1"),
        entry(IndicatorKind::Ip, "1.0.0.2"),
        entry(IndicatorKind::Cidr, "1.0.1.0/24"),
        entry(IndicatorKind::Domain, "bad.example.net"),
    ];
    versions
        .publish(&Proposal { entries }, now)
        .expect("publish");
    let document = versions.document(1).expect("version 1");

    let signing = SigningKey::from_bytes(&[1; 32]);
    let public = PublicKey::from_base64(&STANDARD.encode(signing.verifying_key().as_bytes()))
        .expect("public key");
    let signature = signing.sign(&signed_message(&document.digest).expect("message"));
    let dir = tempfile::tempdir().expect("tempdir");
    let version_dir = dir.path().join("versions/1");
    std::fs::create_dir_all(&version_dir).expect("version dir");
    std::fs::write(
        version_dir.join("snapshot.json"),
        serde_json::to_vec(&document).expect("serialize"),
    )
    .expect("write snapshot");
    std::fs::write(
        version_dir.join("snapshot.sig"),
        encode_signature_file(public.key_id(), &STANDARD.encode(signature.to_bytes())),
    )
    .expect("write signature");
    std::fs::write(dir.path().join("current"), "1\n").expect("write current");

    let clients = serde_json::json!({"version": 1, "clients": [
        {"name": "fw1", "basic_sha256": hex(&Sha256::digest(PASSWORD)), "feeds": BASIC_FEEDS},
        {"name": "srx1", "cert_sha256": hex(&PINNED), "feeds": CERT_FEEDS},
    ]});
    let gate = Gate::new(
        vec!["127.0.0.0/8".parse().expect("loopback")],
        ServeLimits {
            requests_per_minute: NonZeroU32::MAX,
            ..ServeLimits::default()
        },
    );
    let router = router(App {
        snapshot_dir: dir.path().to_path_buf(),
        gate,
        policy,
        trusted: TrustedKeys::new(vec![public]).expect("trusted"),
        clients: Some(Arc::new(
            Clients::from_json(clients.to_string().as_bytes()).expect("clients"),
        )),
        reload: Arc::default(),
        cache: Arc::default(),
    });
    Harness {
        runtime: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime"),
        router,
        digest: document.digest,
        _dir: dir,
    }
}

/// One decoded input.
struct Input {
    certificate: Option<[u8; 32]>,
    refused: bool,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

/// `None` for anything the `http` crate would not hand to the router.
fn decode(data: &[u8]) -> Option<Input> {
    let (flags, text) = data.split_first()?;
    let mut lines = text.split(|byte| *byte == b'\n');
    let mut first = lines.next()?.splitn(2, |byte| *byte == b' ');
    let method = Method::from_bytes(first.next()?).ok()?;
    let uri = Uri::try_from(first.next()?).ok()?;
    let mut headers = HeaderMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let colon = line.iter().position(|byte| *byte == b':')?;
        let name = header::HeaderName::from_bytes(&line[..colon]).ok()?;
        // hyper strips the whitespace around a value before the router sees it.
        let mut value = &line[colon + 1..];
        while let [b' ' | b'\t', rest @ ..] = value {
            value = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = value {
            value = rest;
        }
        headers
            .try_append(name, HeaderValue::from_bytes(value).ok()?)
            .ok()?;
    }
    Some(Input {
        certificate: match flags & 3 {
            1 => Some(PINNED),
            2 => Some(UNPINNED),
            _ => None,
        },
        refused: flags & 4 != 0,
        method,
        uri,
        headers,
    })
}

fn peer(input: &Input) -> SocketAddr {
    let address = if input.refused {
        REFUSED_PEER
    } else {
        ALLOWED_PEER
    };
    SocketAddr::from((address, 1))
}

/// Send `input` to `uri` with the extensions the acceptor adds.
async fn send(input: &Input, uri: &Uri) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = input.method.clone();
    *request.uri_mut() = uri.clone();
    *request.headers_mut() = input.headers.clone();
    let extensions = request.extensions_mut();
    extensions.insert(PeerCert(input.certificate));
    extensions.insert(Opened(Instant::now()));
    extensions.insert(ConnectInfo(peer(input)));
    let response = HARNESS
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("body");
    (parts.status, parts.headers, bytes.to_vec())
}

/// `%XX` decoding; a `%` without two hex digits stays as it is.
fn percent_decode(segment: &str) -> Vec<u8> {
    let digit = |byte: &u8| char::from(*byte).to_digit(16);
    let mut out = Vec::new();
    let mut rest = segment.as_bytes();
    while let [byte, tail @ ..] = rest {
        if let (b'%', [high, low, after @ ..]) = (*byte, tail)
            && let (Some(high), Some(low)) = (digit(high), digit(low))
        {
            out.push((high * 16 + low) as u8);
            rest = after;
            continue;
        }
        out.push(*byte);
        rest = tail;
    }
    out
}

/// The two raw segments of `/feeds/{format}/{kind}`. The router matches an
/// empty format (`/feeds//x`), not an empty kind.
fn feed_segments(path: &str) -> Option<(&str, &str)> {
    let (format, kind) = path.strip_prefix("/feeds/")?.split_once('/')?;
    (!kind.is_empty() && !kind.contains('/')).then_some((format, kind))
}

/// User and password of the first `Authorization` value, when it is usable Basic.
fn basic_credentials(value: &HeaderValue) -> Option<(String, String)> {
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    let (scheme, encoded) = text.split_once(' ')?;
    if text.len() > 1024 || !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

/// The document a listed feed must serve, by its kind.
fn known_body(feed: &str) -> &'static str {
    match feed.rsplit('/').next() {
        Some("address") => "1.0.0.1\n1.0.0.2\n",
        Some("prefix") => "1.0.1.0/24\n",
        Some("domain") => "bad.example.net\n",
        _ => panic!("no document for {feed}"),
    }
}

fn names_tag(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|tag| tag.trim_matches([' ', '\t']))
        .any(|tag| tag == "*" || tag == etag || tag.strip_prefix("W/") == Some(etag))
}

/// What the server must answer and log.
struct Expected {
    status: StatusCode,
    /// The feed a 200 or 304 serves.
    served: Option<String>,
    /// The non-UTF-8 parameter of a 400.
    rejected: Option<&'static str>,
    caller: &'static str,
    mechanism: &'static str,
    reason: &'static str,
    feed: String,
}

impl Expected {
    fn new(status: StatusCode, reason: &'static str) -> Self {
        Self {
            status,
            served: None,
            rejected: None,
            caller: "",
            mechanism: "none",
            reason,
            feed: "other".to_string(),
        }
    }
}

fn expected(input: &Input) -> Expected {
    if input.refused {
        return Expected::new(StatusCode::FORBIDDEN, "cidr");
    }
    let reads = input.method == Method::GET || input.method == Method::HEAD;
    if input.uri.path() == "/healthz" {
        return if reads {
            Expected::new(StatusCode::OK, "")
        } else {
            Expected::new(StatusCode::METHOD_NOT_ALLOWED, "method")
        };
    }
    let Some((format, kind)) = feed_segments(input.uri.path()) else {
        return Expected::new(StatusCode::NOT_FOUND, "not-found");
    };
    let Ok(format) = String::from_utf8(percent_decode(format)) else {
        return Expected {
            rejected: Some("format"),
            ..Expected::new(StatusCode::BAD_REQUEST, "")
        };
    };
    let Ok(kind) = String::from_utf8(percent_decode(kind)) else {
        return Expected {
            rejected: Some("kind"),
            ..Expected::new(StatusCode::BAD_REQUEST, "")
        };
    };
    let feed = format!("{format}/{kind}");
    let label = if FORMATS.contains(&format.as_str()) && KINDS.contains(&kind.as_str()) {
        feed.clone()
    } else {
        "other".to_string()
    };
    let credentials = input
        .headers
        .get(header::AUTHORIZATION)
        .and_then(basic_credentials);
    let by_certificate =
        (input.certificate == Some(PINNED)).then_some(("srx1", "client-cert", &CERT_FEEDS[..]));
    let by_basic = credentials
        .as_ref()
        .is_some_and(|(user, password)| user == "fw1" && password == PASSWORD)
        .then_some(("fw1", "basic", &BASIC_FEEDS[..]));
    // The certificate comes first, so it is what gets reported when both would do.
    let identities = [by_certificate, by_basic];
    let allowed = identities
        .iter()
        .flatten()
        .find(|(_, _, feeds)| feeds.contains(&feed.as_str()));
    let Some(&(caller, mechanism, _)) = allowed.or_else(|| identities.iter().flatten().next())
    else {
        // A listed name is reported even when its password is wrong.
        let (reason, caller) = match &credentials {
            Some((user, _)) if user == "fw1" => ("bad-password", "fw1"),
            Some((user, _)) if user == "srx1" => ("bad-password", "srx1"),
            Some(_) => ("unknown-user", ""),
            None if input.certificate.is_some() => ("cert-not-listed", ""),
            None => ("no-credentials", ""),
        };
        return Expected {
            caller,
            feed: label,
            ..Expected::new(StatusCode::UNAUTHORIZED, reason)
        };
    };
    let identified = |status, reason| Expected {
        caller,
        mechanism,
        feed: label.clone(),
        ..Expected::new(status, reason)
    };
    if allowed.is_none() {
        return identified(StatusCode::FORBIDDEN, "feed-not-allowed");
    }
    if !reads {
        return identified(StatusCode::METHOD_NOT_ALLOWED, "method");
    }
    let etag = format!("\"sha256-{}\"", hex(&Sha256::digest(known_body(&feed))));
    let status = if names_tag(&input.headers, &etag) {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };
    Expected {
        served: Some(feed),
        ..identified(status, "")
    }
}

/// axum's body for a parameter that is not UTF-8.
fn rejection(parameter: &str) -> String {
    format!("Invalid URL: Invalid UTF-8 in `{parameter}`")
}

/// The body the answer must carry.
fn expected_body(input: &Input, want: &Expected) -> String {
    if input.method == Method::HEAD {
        return String::new();
    }
    if let Some(parameter) = want.rejected {
        return rejection(parameter);
    }
    match &want.served {
        Some(feed) if want.status == StatusCode::OK => known_body(feed).to_string(),
        _ => String::new(),
    }
}

/// The length `Content-Length` and the log give. For `HEAD`, a rejection still
/// reports its body's length.
fn counted_length(input: &Input, want: &Expected) -> usize {
    match want.rejected {
        Some(parameter) => rejection(parameter).len(),
        None => expected_body(input, want).len(),
    }
}

/// Every header the router may answer with, by name and value. There are no others.
fn expected_headers(input: &Input, want: &Expected) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let mut add = |name, value: &str| {
        headers.insert(
            name,
            HeaderValue::from_str(value).expect("a fixed header value"),
        );
    };
    // A HEAD 200 announces the length of the document it does not send.
    let length = match &want.served {
        Some(feed) if input.method == Method::HEAD && want.status == StatusCode::OK => {
            known_body(feed).len()
        }
        _ => counted_length(input, want),
    };
    add(header::CONTENT_LENGTH, &length.to_string());
    if let Some(feed) = &want.served {
        let etag = format!("\"sha256-{}\"", hex(&Sha256::digest(known_body(feed))));
        add(header::ETAG, &etag);
        add(header::CACHE_CONTROL, "no-cache");
    }
    if want.rejected.is_some() || (want.served.is_some() && want.status == StatusCode::OK) {
        add(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    }
    if want.status == StatusCode::UNAUTHORIZED {
        add(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"mecfeed\", charset=\"UTF-8\"",
        );
    }
    // Only the feed route names its methods.
    if want.status == StatusCode::METHOD_NOT_ALLOWED && input.uri.path() != "/healthz" {
        add(header::ALLOW, "GET, HEAD");
    }
    headers
}

/// The one audit line, field for field. `duration_ms` is checked apart.
fn check_log(logs: &str, input: &Input, want: &Expected) {
    let lines: Vec<&str> = logs.lines().collect();
    if input.uri.path() == "/healthz" && want.status == StatusCode::OK {
        assert!(lines.is_empty(), "healthz was logged: {logs}");
        return;
    }
    assert_eq!(lines.len(), 1, "not exactly one line: {logs:?}");
    let (_, text) = lines[0]
        .split_once(" audit: audit ")
        .expect("an audit line");
    let mut found: Vec<(&str, String)> = text
        .split(' ')
        .map(|field| {
            let (key, value) = field.split_once('=').expect("key=value");
            if key == "duration_ms" {
                assert!(value.parse::<u64>().is_ok(), "duration_ms: {logs:?}");
                return (key, String::new());
            }
            (key, value.to_string())
        })
        .collect();

    let denied = matches!(
        want.status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    );
    let ok = matches!(want.status, StatusCode::OK | StatusCode::NOT_MODIFIED);
    let authorization = if denied {
        "denied"
    } else if want.mechanism == "none" {
        "no_auth"
    } else {
        "allowed"
    };
    let result = if denied {
        "denied"
    } else if ok {
        "ok"
    } else {
        "error"
    };
    let method = match input.method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        _ => "other",
    };
    let mut fields = vec![
        ("caller", want.caller.to_string()),
        ("identity_mechanism", want.mechanism.to_string()),
        ("tool", "mecfeed-serve".to_string()),
        ("action", "read".to_string()),
        ("authorization", authorization.to_string()),
        ("result", result.to_string()),
        ("reason", want.reason.to_string()),
        ("duration_ms", String::new()),
        ("client_ip", peer(input).ip().to_string()),
        ("method", method.to_string()),
        ("feed", want.feed.clone()),
        ("status", want.status.as_str().to_string()),
        ("bytes", counted_length(input, want).to_string()),
    ];
    if want.served.is_some() {
        fields.push(("version", "1".to_string()));
        fields.push(("snapshot_digest", HARNESS.digest.clone()));
    }
    found.sort_unstable();
    fields.sort_unstable();
    assert_eq!(found, fields, "audit fields: {logs:?}");
}

/// Keeps the value of every event and span, at any level and from any target.
#[derive(Clone, Default)]
struct Everything(Arc<Mutex<Vec<String>>>);

impl Visit for Everything {
    fn record_str(&mut self, _: &Field, value: &str) {
        let mut values = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        values.push(value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

impl Subscriber for Everything {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        attributes.record(&mut self.clone());
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, values: &span::Record<'_>) {
        values.record(&mut self.clone());
    }

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut self.clone());
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// The request's `Authorization` values and Basic passwords that would be
/// recognisable in a log: 8 bytes or more, and in no text that may be logged.
fn secrets(input: &Input) -> Vec<String> {
    let mut found = Vec::new();
    for value in input.headers.get_all(header::AUTHORIZATION) {
        found.extend(basic_credentials(value).map(|(_, password)| password));
        found.extend(std::str::from_utf8(value.as_bytes()).map(str::to_string));
    }
    let elsewhere = input
        .headers
        .iter()
        .filter(|(name, _)| **name != header::AUTHORIZATION)
        .map(|(_, value)| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .chain([input.uri.to_string(), input.method.to_string()])
        .chain(FIXED_WORDS.map(str::to_string))
        .chain(
            FORMATS
                .iter()
                .flat_map(|format| KINDS.map(|kind| format!("{format}/{kind}"))),
        )
        .chain(["format", "kind"].map(rejection))
        .chain([HARNESS.digest.clone()])
        .collect::<Vec<_>>();
    found.retain(|secret| secret.len() >= 8 && !elsewhere.iter().any(|text| text.contains(secret)));
    found
}

/// Send the request again and look for its secrets in everything it traces.
fn check_trace(input: &Input) {
    let secrets = secrets(input);
    if secrets.is_empty() {
        return;
    }
    let everything = Everything::default();
    tracing::subscriber::with_default(everything.clone(), || {
        tracing::trace!("capture-canary");
        HARNESS.runtime.block_on(send(input, &input.uri));
    });
    let values = everything.0.lock().unwrap_or_else(PoisonError::into_inner);
    // The canary is skipped by position: a request may carry the same text.
    let (canary, traced) = values.split_first().expect("the trace capture saw nothing");
    assert_eq!(canary, "capture-canary");
    for secret in &secrets {
        assert!(
            !traced.iter().any(|value| value.contains(secret)),
            "an Authorization secret was traced: {traced:?}"
        );
    }
}

/// Run one input and assert the whole answer, the audit line and the traces.
///
/// Returns the status, or `None` when the input is not a request.
///
/// # Panics
///
/// When a property does not hold.
pub fn request(data: &[u8]) -> Option<StatusCode> {
    let input = decode(data)?;
    let mut answer = None;
    let logs = mecmcp_audit::testutil::run_with_capture(|| {
        answer = Some(HARNESS.runtime.block_on(send(&input, &input.uri)));
    });
    let (status, headers, body) = answer.expect("the capture ran the request");
    let want = expected(&input);
    assert_eq!(status, want.status, "status");
    assert_eq!(headers, expected_headers(&input, &want), "headers");
    assert_eq!(body, expected_body(&input, &want).into_bytes(), "body");

    if status == StatusCode::UNAUTHORIZED {
        // A listed feed and one that does not exist must answer alike.
        for uri in ["/feeds/panos-edl/address", "/feeds/none/such"] {
            let other = HARNESS
                .runtime
                .block_on(send(&input, &Uri::from_static(uri)));
            assert_eq!(other, (status, headers.clone(), body.clone()), "{uri}");
        }
    }

    check_log(&logs, &input, &want);
    check_trace(&input);
    Some(status)
}

#[cfg(test)]
mod tests {
    use super::request;

    #[test]
    fn seeds_replay_and_reach_every_expected_status() {
        let seeds =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/request");
        let mut reached = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(seeds).expect("seed directory") {
            let path = entry.expect("seed").path();
            let data = std::fs::read(&path).expect("read seed");
            println!("{}", path.display());
            let status = request(&data).expect("a seed is a request");
            reached.insert(status.as_u16());
        }
        for status in [200, 304, 400, 401, 403, 404, 405] {
            assert!(reached.contains(&status), "no seed reaches {status}");
        }
    }
}
