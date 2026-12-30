//! SIGHUP re-reads the listener certificate, key and client CA without a restart.
//!
//! Runs the real binary. Every key is generated at run time.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

type Issued = rcgen::CertifiedKey<rcgen::KeyPair>;
type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

const DEADLINE: Duration = Duration::from_secs(15);
const RELOADED: &str = "TLS certificate reloaded";
const REFUSED: &str = "TLS reload failed";

fn issue() -> Issued {
    rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap()
}

fn write_pair(dir: &Path, cert: &Issued, key: &Issued) {
    std::fs::write(dir.join("tls.crt"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), key.signing_key.serialize_pem()).unwrap();
}

/// Snapshot directory, trust key and first TLS pair; returns the command so far.
fn serve_command(dir: &Path, port: u16, first: &Issued) -> Command {
    write_pair(dir, first, first);
    std::fs::create_dir(dir.join("snapshots")).unwrap();
    let public = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
    std::fs::write(
        dir.join("signing.pub"),
        base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_mecfeed-serve"));
    command
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .arg("--tls-cert")
        .arg(dir.join("tls.crt"))
        .arg("--tls-key")
        .arg(dir.join("tls.key"))
        .arg("--feed-config")
        .arg(dir.join("feed.json"))
        .arg("--snapshot-dir")
        .arg(dir.join("snapshots"))
        .arg("--trusted-snapshot-key")
        .arg(dir.join("signing.pub"))
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The running server and its log lines; killed on drop.
struct Server {
    child: Child,
    logs: mpsc::Receiver<String>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn spawn(mut command: Command) -> Self {
        let mut child = command.spawn().unwrap();
        // Logs go to stderr; a test that pipes nothing just gets no lines.
        let stderr = child.stderr.take().unwrap();
        let (sender, logs) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
        Self { child, logs }
    }

    fn hangup(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn wait_for_log(&self, needle: &str) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.logs.recv_timeout(left) {
                Ok(line) if line.contains(needle) => return,
                Ok(_) => {}
                Err(error) => panic!("no {needle:?} log line: {error}"),
            }
        }
    }

    fn assert_alive(&mut self) {
        assert_eq!(self.child.try_wait().unwrap(), None, "server exited");
    }
}

/// A new handshake, or `None` when it fails. No session is ever resumed.
fn connect(port: u16, trusted: &[&Issued], client: Option<&Issued>) -> Option<Tls> {
    let mut roots = rustls::RootCertStore::empty();
    for issued in trusted {
        roots.add(issued.cert.der().clone()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let config = match client {
        None => builder.with_no_client_auth(),
        Some(issued) => builder
            .with_client_auth_cert(
                vec![issued.cert.der().clone()],
                PrivateKeyDer::Pkcs8(issued.signing_key.serialize_der().into()),
            )
            .unwrap(),
    };
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    let mut tls =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut stream).ok()?;
    }
    Some(rustls::StreamOwned::new(tls, stream))
}

/// One keep-alive `GET /healthz`; `true` on a 200.
fn healthy(tls: &mut Tls) -> bool {
    get(tls, "/healthz").starts_with(b"HTTP/1.1 200")
}

/// One keep-alive `GET`; the response head, or what arrived before a failure.
fn get(tls: &mut Tls, path: &str) -> Vec<u8> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if tls.write_all(request.as_bytes()).is_err() {
        return Vec::new();
    }
    let mut response = Vec::new();
    let mut chunk = [0; 512];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
        }
    }
    response
}

fn wait_for_listener(port: u16, trusted: &Issued) -> Tls {
    let deadline = Instant::now() + DEADLINE;
    loop {
        if let Some(tls) = connect(port, &[trusted], None) {
            return tls;
        }
        assert!(Instant::now() < deadline, "server never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn served_certificate(port: u16, trusted: &[&Issued]) -> CertificateDer<'static> {
    let tls = connect(port, trusted, None).expect("handshake");
    tls.conn.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

struct Running {
    server: Server,
    dir: tempfile::TempDir,
    port: u16,
    first: Issued,
}

fn start() -> Running {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.json"), r#"{"version":1}"#).unwrap();
    let (port, first) = (free_port(), issue());
    let mut command = serve_command(dir.path(), port, &first);
    command.arg("--allow-anonymous-feeds");
    let server = Server::spawn(command);
    wait_for_listener(port, &first);
    Running {
        server,
        dir,
        port,
        first,
    }
}

#[test]
fn sighup_serves_the_new_pair_and_keeps_open_connections() {
    let mut running = start();
    let second = issue();
    let trusted = [&running.first, &second];
    let mut open = connect(running.port, &trusted, None).unwrap();
    assert!(healthy(&mut open));

    write_pair(running.dir.path(), &second, &second);
    assert_eq!(
        &served_certificate(running.port, &trusted),
        running.first.cert.der(),
        "replacing the files alone must change nothing"
    );
    running.server.hangup();
    running.server.wait_for_log(RELOADED);

    assert_eq!(
        &served_certificate(running.port, &trusted),
        second.cert.der()
    );
    assert!(healthy(&mut open), "the open connection was dropped");
    running.server.assert_alive();
}

#[test]
fn sighup_keeps_the_old_pair_when_the_new_files_are_unusable() {
    let mut running = start();
    let (second, third) = (issue(), issue());
    let trusted = [&running.first, &second, &third];
    let cert_path: PathBuf = running.dir.path().join("tls.crt");
    let cases: [(&str, &dyn Fn()); 3] = [
        ("broken", &|| {
            std::fs::write(&cert_path, "not a certificate").unwrap();
        }),
        ("mismatched", &|| {
            write_pair(running.dir.path(), &second, &third);
        }),
        ("missing", &|| {
            std::fs::remove_file(&cert_path).unwrap();
        }),
    ];
    for (name, damage) in cases {
        damage();
        running.server.hangup();
        running.server.wait_for_log(REFUSED);
        assert_eq!(
            &served_certificate(running.port, &trusted),
            running.first.cert.der(),
            "{name} pair replaced the old one"
        );
        running.server.assert_alive();
    }

    // A later good pair is still picked up.
    write_pair(running.dir.path(), &second, &second);
    running.server.hangup();
    running.server.wait_for_log(RELOADED);
    assert_eq!(
        &served_certificate(running.port, &trusted),
        second.cert.der()
    );
}

/// A CA certificate PEM and one client identity it signed.
fn client_ca() -> (String, Issued) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let signing_key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client".to_owned()])
        .unwrap()
        .signed_by(&signing_key, &issuer)
        .unwrap();
    (ca_pem, Issued { cert, signing_key })
}

#[test]
fn sighup_rereads_the_client_ca() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.json"), r#"{"version":1}"#).unwrap();
    std::fs::write(
        dir.path().join("clients.json"),
        r#"{"version":1,"clients":[]}"#,
    )
    .unwrap();
    let (old_ca, old_client) = client_ca();
    let (new_ca, new_client) = client_ca();
    let ca_path = dir.path().join("client-ca.pem");
    std::fs::write(&ca_path, old_ca).unwrap();
    let (port, server_pair) = (free_port(), issue());
    let mut command = serve_command(dir.path(), port, &server_pair);
    command
        .arg("--clients-file")
        .arg(dir.path().join("clients.json"))
        .arg("--client-ca")
        .arg(&ca_path);
    let server = Server::spawn(command);
    wait_for_listener(port, &server_pair);
    // TLS 1.3 reports a refused client certificate only on the first exchange.
    let accepted = |client: &Issued| {
        connect(port, &[&server_pair], Some(client)).is_some_and(|mut tls| healthy(&mut tls))
    };
    assert!(accepted(&old_client));
    assert!(!accepted(&new_client));

    std::fs::write(&ca_path, new_ca).unwrap();
    server.hangup();
    server.wait_for_log(RELOADED);

    assert!(accepted(&new_client));
    assert!(!accepted(&old_client));
}

#[test]
fn sighup_during_startup_does_not_end_the_process() {
    let dir = tempfile::tempdir().unwrap();
    // A FIFO as feed.json holds startup at a known point until it is written.
    let feed = dir.path().join("feed.json");
    assert!(
        Command::new("mkfifo")
            .arg(&feed)
            .status()
            .unwrap()
            .success()
    );
    let (port, first) = (free_port(), issue());
    let mut command = serve_command(dir.path(), port, &first);
    command.arg("--allow-anonymous-feeds");
    let mut server = Server::spawn(command);

    let (opened, writer) = mpsc::channel();
    // Opening for write returns only once the server has opened the FIFO.
    std::thread::spawn(move || {
        let _ = opened.send(std::fs::OpenOptions::new().write(true).open(feed));
    });
    let mut writer = writer
        .recv_timeout(DEADLINE)
        .expect("server never read feed.json")
        .unwrap();
    server.hangup();
    writer.write_all(br#"{"version":1}"#).unwrap();
    drop(writer);

    server.wait_for_log(RELOADED);
    wait_for_listener(port, &first);
    server.assert_alive();
}

/// One request that writes an access line: a path that does not exist.
fn missing_page(port: u16, trusted: &[&Issued]) {
    let mut tls = connect(port, trusted, None).expect("handshake");
    assert!(get(&mut tls, "/nope").starts_with(b"HTTP/1.1 404"));
}

fn audit_records(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn the_audit_file_ignores_rust_log_and_is_reopened_on_sighup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.json"), r#"{"version":1}"#).unwrap();
    let (log, rotated) = (
        dir.path().join("audit.jsonl"),
        dir.path().join("audit.jsonl.1"),
    );
    let (port, first, second) = (free_port(), issue(), issue());
    let mut command = serve_command(dir.path(), port, &first);
    command
        .arg("--allow-anonymous-feeds")
        .arg("--audit-log-file")
        .arg(&log)
        .env("RUST_LOG", "off");
    let server = Server::spawn(command);
    wait_for_listener(port, &first);
    let trusted = [&first, &second];

    missing_page(port, &trusted);
    let records = audit_records(&log);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["target"], "audit");
    assert_eq!(records[0]["fields"]["status"], 404);
    assert_eq!(records[0]["fields"]["reason"], "not-found");
    let mode = std::fs::metadata(&log).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");

    std::fs::rename(&log, &rotated).unwrap();
    let old = std::fs::read(&rotated).unwrap();
    write_pair(dir.path(), &second, &second);
    server.hangup();
    // RUST_LOG=off silences the reload message, so wait for its effect.
    let deadline = Instant::now() + DEADLINE;
    while &served_certificate(port, &trusted) != second.cert.der() {
        assert!(Instant::now() < deadline, "TLS was not reloaded");
        std::thread::sleep(Duration::from_millis(20));
    }
    missing_page(port, &trusted);
    assert_eq!(audit_records(&log).len(), 1);
    assert_eq!(std::fs::read(&rotated).unwrap(), old);
}

#[test]
fn a_failed_audit_reopen_keeps_the_old_file_and_still_reloads_tls() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.json"), r#"{"version":1}"#).unwrap();
    let (logs, moved) = (dir.path().join("logs"), dir.path().join("moved"));
    std::fs::create_dir(&logs).unwrap();
    let (port, first, second) = (free_port(), issue(), issue());
    let mut command = serve_command(dir.path(), port, &first);
    command
        .arg("--allow-anonymous-feeds")
        .arg("--audit-log-file")
        .arg(logs.join("audit.jsonl"));
    let server = Server::spawn(command);
    wait_for_listener(port, &first);

    std::fs::rename(&logs, &moved).unwrap();
    write_pair(dir.path(), &second, &second);
    server.hangup();
    server.wait_for_log("audit log reopen failed");
    server.wait_for_log(RELOADED);
    missing_page(port, &[&second]);
    assert_eq!(audit_records(&moved.join("audit.jsonl")).len(), 1);
}

#[test]
fn an_audit_file_that_cannot_be_opened_stops_startup() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.json"), r#"{"version":1}"#).unwrap();
    let log = dir.path().join("no-such-dir/audit.jsonl");
    let mut command = serve_command(dir.path(), free_port(), &issue());
    command
        .arg("--allow-anonymous-feeds")
        .arg("--audit-log-file")
        .arg(&log);
    let mut server = Server::spawn(command);
    let deadline = Instant::now() + DEADLINE;
    let status = loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "server started anyway");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    server.wait_for_log(log.to_str().unwrap());
}
