//! Fuzz harness for everything the router does with a parsed request.
//!
//! Each input is one request. The expected status comes from the model here,
//! which never calls the server's own authorization or matching functions.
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
    sync::{Arc, LazyLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

const PASSWORD: &str = "fw1-password";
const PINNED: [u8; 32] = [7; 32];
const UNPINNED: [u8; 32] = [9; 32];
const BASIC_FEEDS: [&str; 2] = ["panos-edl/address", "panos-edl/domain"];
const CERT_FEEDS: [&str; 1] = ["junos-dynamic-address/prefix"];
const ALLOWED_PEER: [u8; 4] = [127, 0, 0, 1];
const REFUSED_PEER: [u8; 4] = [192, 0, 2, 1];
const FORMATS: [&str; 4] = [
    "panos-edl",
    "junos-dynamic-address",
    "fortigate-threat-feed",
    "opnsense-url-table",
];
const REASONS: [&str; 9] = [
    "",
    "method",
    "cidr",
    "no-credentials",
    "unknown-user",
    "bad-password",
    "cert-not-listed",
    "feed-not-allowed",
    "not-found",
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

/// Whether the first `Authorization` value is `fw1` with its password. The
/// base64 engine accepts one encoding per byte string, so text is compared.
fn proves_basic(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .filter(|value| value.len() <= 1024)
        .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
    else {
        return false;
    };
    value.split_once(' ').is_some_and(|(scheme, encoded)| {
        scheme.eq_ignore_ascii_case("basic")
            && encoded.trim() == STANDARD.encode(format!("fw1:{PASSWORD}"))
    })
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

/// What the server must answer: the status, and the feed when it serves one.
fn expected(input: &Input) -> (StatusCode, Option<String>) {
    if input.refused {
        return (StatusCode::FORBIDDEN, None);
    }
    let reads = input.method == Method::GET || input.method == Method::HEAD;
    if input.uri.path() == "/healthz" {
        let status = if reads {
            StatusCode::OK
        } else {
            StatusCode::METHOD_NOT_ALLOWED
        };
        return (status, None);
    }
    let Some((format, kind)) = feed_segments(input.uri.path()) else {
        return (StatusCode::NOT_FOUND, None);
    };
    let (Ok(format), Ok(kind)) = (
        String::from_utf8(percent_decode(format)),
        String::from_utf8(percent_decode(kind)),
    ) else {
        return (StatusCode::BAD_REQUEST, None);
    };
    let feed = format!("{format}/{kind}");
    let by_certificate = input.certificate == Some(PINNED);
    let by_basic = proves_basic(&input.headers);
    let listed = (by_certificate && CERT_FEEDS.contains(&feed.as_str()))
        || (by_basic && BASIC_FEEDS.contains(&feed.as_str()));
    if !listed {
        let status = if by_certificate || by_basic {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        return (status, None);
    }
    if !reads {
        return (StatusCode::METHOD_NOT_ALLOWED, None);
    }
    let etag = format!("\"sha256-{}\"", hex(&Sha256::digest(known_body(&feed))));
    let status = if names_tag(&input.headers, &etag) {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };
    (status, Some(feed))
}

/// axum's body for a parameter that is not UTF-8.
fn rejection(parameter: &str) -> String {
    format!("Invalid URL: Invalid UTF-8 in `{parameter}`")
}

/// Every captured line is the one audit line, and every value on it is from a
/// fixed set, so no request text can have reached the log.
fn check_log(logs: &str, input: &Input, status: StatusCode, body_length: usize) {
    let lines: Vec<&str> = logs.lines().collect();
    if input.uri.path() == "/healthz" && status == StatusCode::OK {
        assert!(lines.is_empty(), "healthz was logged: {logs}");
        return;
    }
    assert_eq!(lines.len(), 1, "not exactly one line: {logs:?}");
    let (_, fields) = lines[0]
        .split_once(" audit: audit ")
        .expect("an audit line");
    let served = matches!(status, StatusCode::OK | StatusCode::NOT_MODIFIED);
    let method = match input.method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        _ => "other",
    };
    let mut seen = Vec::new();
    for field in fields.split(' ') {
        let (key, value) = field.split_once('=').expect("key=value");
        assert!(!seen.contains(&key), "{key} twice: {logs:?}");
        seen.push(key);
        let good = match key {
            "caller" => ["", "fw1", "srx1"].contains(&value),
            "identity_mechanism" => ["none", "basic", "client-cert"].contains(&value),
            "tool" => value == "mecfeed-serve",
            "action" => value == "read",
            "authorization" => ["denied", "allowed", "no_auth"].contains(&value),
            "result" => ["ok", "denied", "error"].contains(&value),
            "reason" => REASONS.contains(&value),
            "duration_ms" => value.parse::<u64>().is_ok(),
            "client_ip" => value == peer(input).ip().to_string(),
            "method" => value == method,
            "feed" => {
                value == "other"
                    || value.split_once('/').is_some_and(|(format, kind)| {
                        FORMATS.contains(&format) && ["address", "prefix", "domain"].contains(&kind)
                    })
            }
            "status" => value == status.as_str(),
            "version" => served && value == "1",
            "snapshot_digest" => served && value == HARNESS.digest,
            // Known server quirk: axum drops a HEAD body after the log layer
            // has counted it, so a HEAD 400 logs the rejection's length.
            "bytes" if input.method == Method::HEAD && status == StatusCode::BAD_REQUEST => {
                ["format", "kind"]
                    .iter()
                    .any(|name| value == rejection(name).len().to_string())
            }
            "bytes" => value == body_length.to_string(),
            _ => false,
        };
        assert!(good, "unexpected {field:?}: {logs:?}");
    }
    let wanted = if served { 15 } else { 13 };
    assert_eq!(seen.len(), wanted, "missing fields: {logs:?}");
}

/// Run one input and assert the security properties on the answer and the log.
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
    let (want, feed) = expected(&input);
    assert_eq!(status, want, "status");

    let get = input.method == Method::GET;
    match &feed {
        Some(feed) => {
            let document = known_body(feed);
            let etag = format!("\"sha256-{}\"", hex(&Sha256::digest(document)));
            assert_eq!(headers[header::ETAG], etag.as_str());
            assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
            let sent = if get && status == StatusCode::OK {
                document
            } else {
                ""
            };
            assert_eq!(body, sent.as_bytes(), "body");
        }
        None => {
            assert!(!headers.contains_key(header::ETAG), "ETag");
            assert!(
                !headers.contains_key(header::CACHE_CONTROL),
                "Cache-Control"
            );
            // axum's own rejection of a non-UTF-8 parameter: fixed text, no request bytes.
            let rejected = status == StatusCode::BAD_REQUEST
                && ["format", "kind"]
                    .iter()
                    .any(|name| body == rejection(name).into_bytes());
            assert!(body.is_empty() || rejected, "body {body:?}");
        }
    }

    if status == StatusCode::UNAUTHORIZED {
        assert!(headers.contains_key(header::WWW_AUTHENTICATE), "challenge");
        // A listed feed and one that does not exist must answer alike.
        for uri in ["/feeds/panos-edl/address", "/feeds/none/such"] {
            let other = HARNESS
                .runtime
                .block_on(send(&input, &Uri::from_static(uri)));
            assert_eq!(other, (status, headers.clone(), body.clone()), "{uri}");
        }
    }

    check_log(&logs, &input, status, body.len());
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
        for status in [200, 304, 401, 403, 404, 405] {
            assert!(reached.contains(&status), "no seed reaches {status}");
        }
    }
}
