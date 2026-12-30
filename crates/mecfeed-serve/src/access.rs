//! The access log: one audit line for each request the router answers.
//!
//! Field names follow `mecmcp-audit`, so one query covers both logs. Its
//! `AuditScope` cannot name a Basic or certificate client, so the event is ours.

use axum::{
    body::{Body, HttpBody},
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
};
use std::{net::SocketAddr, time::Instant};

/// `tool` on every line this server writes to the audit target.
pub(crate) const TOOL: &str = "mecfeed-serve";
/// `action` on every such line: this server only reads.
pub(crate) const ACTION: &str = "read";

/// How a client proved who it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    /// HTTP Basic.
    Basic,
    /// A pinned client certificate.
    ClientCert,
}

impl Mechanism {
    fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::ClientCert => "client-cert",
        }
    }
}

// What inner layers attach to a response for the line. None of it is request text.

/// `<format>/<kind>` of a feed request whose format and kind are both known.
#[derive(Clone)]
pub(crate) struct Feed(pub(crate) String);

/// The listed client a request named.
#[derive(Clone, Default)]
pub(crate) struct Identity {
    /// The name from the client list.
    pub(crate) caller: String,
    /// `None` when the client did not prove who it is.
    pub(crate) mechanism: Option<Mechanism>,
}

/// Why the request was refused or failed.
#[derive(Clone, Copy)]
pub(crate) struct Reason(pub(crate) &'static str);

/// The snapshot a 200 or 304 came from.
#[derive(Clone)]
pub(crate) struct Served {
    /// The manifest's version number.
    pub(crate) version: u64,
    /// The manifest's digest.
    pub(crate) digest: String,
}

/// Write the access line once the response is ready.
pub(crate) async fn log(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = match *request.method() {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        _ => "other",
    };
    let health_check = request.uri().path() == "/healthz";
    let response: Response<Body> = next.run(request).await;
    let status = response.status();
    // A 429 is already logged, once a minute, by `Gate::note`.
    if status == StatusCode::TOO_MANY_REQUESTS || (health_check && status == StatusCode::OK) {
        return response;
    }
    let extensions = response.extensions();
    let identity = extensions.get::<Identity>().cloned().unwrap_or_default();
    let denied = matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
    let authorization = if denied {
        "denied"
    } else if identity.mechanism.is_some() {
        "allowed"
    } else {
        "no_auth"
    };
    let result = if denied {
        "denied"
    } else if matches!(status, StatusCode::OK | StatusCode::NOT_MODIFIED) {
        "ok"
    } else {
        "error"
    };
    let served = extensions.get::<Served>();
    tracing::info!(
        target: "audit",
        caller = %identity.caller,
        identity_mechanism = %identity.mechanism.map_or("none", Mechanism::as_str),
        tool = %TOOL,
        action = %ACTION,
        authorization = %authorization,
        result = %result,
        reason = %extensions.get::<Reason>().map_or("", |reason| reason.0),
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        client_ip = %addr.ip(),
        method = %method,
        feed = %extensions.get::<Feed>().map_or("other", |feed| feed.0.as_str()),
        status = status.as_u16(),
        version = served.map(|served| served.version),
        snapshot_digest = served.map(|served| tracing::field::display(&served.digest)),
        bytes = response.body().size_hint().exact().unwrap_or(0),
        "audit"
    );
    response
}
