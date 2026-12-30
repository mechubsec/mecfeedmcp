//! Reader tests that need `mkfifo`; the file name keeps it out of the packaging ban on spawning processes.

use super::{current_number, read_bounded, read_signature, read_snapshot};
use mecfeedmcp_core::{CURRENT_FILE_MAX_BYTES, SNAPSHOT_FILE_MAX_BYTES};
use std::path::Path;

/// Run `reader` on a thread so an `open(2)` that blocks on a FIFO fails the test instead of hanging it.
fn error_text<T: Send + 'static>(
    reader: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> String {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(reader().map(|_| ()).map_err(|error| format!("{error:#}")));
    });
    receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("reader blocked on the FIFO")
        .expect_err("a FIFO must be rejected")
}

fn make_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo");
    assert!(status.success());
}

#[test]
fn fifo_signature_is_rejected_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    make_fifo(&dir.path().join("snapshot.sig"));
    let root = dir.path().to_path_buf();
    assert!(error_text(move || read_signature(&root)).contains("not a regular file"));
}

#[test]
fn fifo_snapshot_is_rejected_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    make_fifo(&dir.path().join("snapshot.json"));
    let root = dir.path().to_path_buf();
    assert!(error_text(move || read_snapshot(&root)).contains("not a regular file"));
}

#[test]
fn fifo_current_is_rejected_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    make_fifo(&dir.path().join("current"));
    let root = dir.path().to_path_buf();
    assert!(error_text(move || current_number(&root)).contains("not a regular file"));
}

#[test]
fn a_snapshot_over_the_size_cap_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = std::fs::File::create(dir.path().join("snapshot.json")).expect("create");
    file.set_len(SNAPSHOT_FILE_MAX_BYTES as u64 + 1)
        .expect("sparse file");
    let root = dir.path().to_path_buf();
    assert!(error_text(move || read_snapshot(&root)).contains("snapshot.json is too large"));
}

#[test]
fn a_current_file_over_the_size_cap_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let text = format!("1{}", " ".repeat(CURRENT_FILE_MAX_BYTES));
    std::fs::write(dir.path().join("current"), text).expect("write");
    let root = dir.path().to_path_buf();
    assert!(error_text(move || current_number(&root)).contains("current is too large"));
}

#[test]
fn reading_stops_one_byte_past_the_cap() {
    let mut source = std::io::Read::take(std::io::repeat(b' '), 1000);
    assert!(read_bounded(&mut source, 10).is_err());
    assert_eq!(source.limit(), 1000 - 11);
}
