//! The real binary on a store signed by the previous snapshot key. Unix-only.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use mecfeedmcp::{FeedPublisher, SnapshotKeys, init_key_file};
use mecfeedmcp_core::{IndicatorKind, Limits, Policy, Proposal, ProposedEntry};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const NOW: i64 = 1_700_000_000;

/// Kills the server on drop, so a failed assertion leaks no process.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Publish one version signed by the key at `key`.
async fn publish_one(dir: &Path, key: &Path) {
    let policy = Policy::try_new(vec![], vec![], Vec::<&str>::new(), Limits::default()).unwrap();
    let signing = mecmcp_audit::signing::load_signing_key(key).unwrap();
    let publisher = FeedPublisher::open(
        &dir.join("snapshots"),
        &dir.join("state.json"),
        policy,
        "lab",
        true,
        Duration::from_secs(900),
        SnapshotKeys::new(signing, Vec::new()).unwrap(),
    )
    .unwrap();
    let proposal = Proposal {
        entries: vec![ProposedEntry {
            kind: IndicatorKind::Ip,
            value: "1.0.0.1".to_string(),
            source: "lab".to_string(),
            confidence: 50,
            first_seen: NOW,
            last_seen: NOW,
            expires_at: Some(NOW + 86_400),
            allow_broad_prefix: false,
        }],
    };
    let plan = publisher.plan("alice", proposal, NOW).await.unwrap();
    publisher
        .apply(
            "alice",
            &mecmcp_audit::Attribution::stdio(),
            &plan.change_set_id,
            &plan.digest,
            NOW,
        )
        .await
        .unwrap();
}

/// Start the server in `dir` with `extra` arguments. `None` once it listens,
/// or its exit status and stderr when it stops first.
fn start(dir: &Path, extra: &[&Path]) -> Option<(ExitStatus, String)> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let log = dir.join("stderr.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_mecfeedmcp"));
    command
        .arg("--device-mapping")
        .arg(dir.join("feed.json"))
        .arg("--snapshot-signing-key-file")
        .arg(dir.join("new.key"))
        .args(["--transport", "streamable-http", "--allow-no-auth"])
        .args(["--host", "127.0.0.1", "--port", &port.to_string()]);
    for path in extra {
        command.arg("--trusted-snapshot-key").arg(path);
    }
    let mut server = Server(
        command
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            return Some((status, std::fs::read_to_string(&log).unwrap()));
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return None;
        }
        assert!(Instant::now() < deadline, "neither listening nor exited");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn a_rotated_key_starts_only_with_the_previous_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (old_public, _) = init_key_file(&root.join("old.key")).unwrap();
    init_key_file(&root.join("new.key")).unwrap();
    publish_one(root, &root.join("old.key")).await;
    let feed = root.join("feed.json");
    std::fs::write(
        &feed,
        format!(
            r#"{{"version":1,"tenant":"lab","snapshot_dir":"{0}/snapshots","changeset_state_file":"{0}/state.json"}}"#,
            root.display()
        ),
    )
    .unwrap();
    set_mode(&feed, 0o600);
    let old_pub = root.join("old.pub");
    std::fs::write(&old_pub, format!("{old_public}\n")).unwrap();
    set_mode(&old_pub, 0o640);

    let (status, stderr) = start(root, &[]).expect("started without the old public key");
    assert!(!status.success());
    assert!(stderr.contains("--trusted-snapshot-key"), "{stderr}");

    if let Some((status, stderr)) = start(root, &[&old_pub]) {
        panic!("exited {status} with the old public key: {stderr}");
    }

    set_mode(&old_pub, 0o660);
    let (status, stderr) = start(root, &[&old_pub]).expect("started with a group-writable key");
    assert!(!status.success());
    assert!(stderr.contains(old_pub.to_str().unwrap()), "{stderr}");
}
