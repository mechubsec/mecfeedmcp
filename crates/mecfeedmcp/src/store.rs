//! Snapshot directory. Writes stay under the directory the caller opened.
//! A snapshot is current only after its file and signature are re-read and the pointer moves.
//! Opening the directory verifies the latest version's signature.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use mecfeedmcp_core::{
    CURRENT_FILE_MAX_BYTES, FeedVersions, Limits, Policy, SIGNATURE_FILE_MAX_BYTES,
    SIGNATURE_FILE_NAME, SNAPSHOT_FILE_MAX_BYTES, SignatureError, SnapshotDocument, TrustedKeys,
    VersionError, parse_signature_file,
};
use rustix::fs::{Mode, OFlags};
use thiserror::Error;

/// Why a snapshot directory operation failed.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The directory is missing, relative, or not a real directory.
    #[error("snapshot directory is not acceptable")]
    Directory,
    /// A snapshot file could not be read or written.
    #[error("snapshot could not be stored")]
    File,
    /// The bytes on disk do not match the digest just written.
    #[error("snapshot digest does not match")]
    Digest,
    /// The documents on disk do not form one feed log.
    #[error("snapshot log is not acceptable")]
    Log,
    /// A stored version is refused.
    #[error("stored version {version}: {reason}")]
    StoredVersion {
        /// Number of the refused version.
        version: u64,
        /// Why it is refused.
        reason: &'static str,
    },
}

/// Why the version just past `current` is refused.
pub const UNFINISHED_REASON: &str =
    "its publish did not finish; see \"A publish that did not finish\" in docs/operations.md";

/// Open `dir`, creating it when absent, and load a checked log whose latest
/// version carries a signature by one of the `trusted` keys.
///
/// # Errors
///
/// Returns [`StoreError`] when the directory, the log or that signature is not
/// acceptable.
pub fn open_dir(
    dir: &Path,
    policy: Policy,
    trusted: &TrustedKeys,
) -> Result<(PathBuf, FeedVersions), StoreError> {
    if !dir.is_absolute() {
        return Err(StoreError::Directory);
    }
    if dir
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Err(StoreError::Directory);
    }
    fs::create_dir_all(dir).map_err(|_| StoreError::Directory)?;
    let canonical = dir.canonicalize().map_err(|_| StoreError::Directory)?;
    if !canonical.is_dir() {
        return Err(StoreError::Directory);
    }
    let versions = load_versions(&canonical, policy)?;
    // Only the latest signature is read: its digest covers the whole history.
    if let Some(latest) = versions.latest() {
        let manifest = latest.manifest();
        verify_signature(&canonical, manifest.number(), manifest.digest(), trusted)?;
    }
    Ok((canonical, versions))
}

/// Require the log stored under `dir` to be `versions`.
///
/// The latest digest covers the whole history, so comparing it is enough.
/// Signatures are not read: `versions` was verified when it was loaded.
///
/// # Errors
///
/// Returns [`StoreError`] when the stored log does not load or is another one.
pub fn check_unchanged(dir: &Path, versions: &FeedVersions) -> Result<(), StoreError> {
    let stored = load_versions(dir, versions.policy().clone())?;
    if stored.state_fingerprint() != versions.state_fingerprint() {
        return Err(StoreError::Log);
    }
    Ok(())
}

/// Write version `document.number` and its detached `signature`, re-reading both.
///
/// # Errors
///
/// Returns [`StoreError`] when a file cannot be written and re-read, or the
/// signature does not parse. A failure removes the version directory.
pub fn write_snapshot_file(
    dir: &Path,
    document: &SnapshotDocument,
    signature: &[u8],
) -> Result<(), StoreError> {
    let version_dir = version_dir(dir, document.number)?;
    if version_dir.symlink_metadata().is_ok() {
        return Err(StoreError::File);
    }
    fs::create_dir_all(&version_dir).map_err(|_| StoreError::File)?;
    // The new directory entries are synced too, so the version is durable before `current` moves.
    let published = write_snapshot(&version_dir, document, SNAPSHOT_FILE_MAX_BYTES)
        .and_then(|()| write_signature(&version_dir, signature))
        .and_then(|()| sync_dir(&dir.join("versions")))
        .and_then(|()| sync_dir(dir));
    if published.is_err() {
        let _ = fs::remove_dir_all(&version_dir);
    }
    published
}

/// Make `number` the current snapshot.
///
/// # Errors
///
/// Returns [`StoreError`] when the pointer does not name `number` afterwards.
pub fn set_current(dir: &Path, number: u64) -> Result<(), StoreError> {
    match write_current(dir, number) {
        Ok(()) => Ok(()),
        Err(error) => {
            if current_number(dir)? == Some(number) {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

/// Remove version `number` when it is not the current pointer.
///
/// # Errors
///
/// Returns [`StoreError`] when the directory cannot be removed.
pub fn remove_version(dir: &Path, number: u64) -> Result<(), StoreError> {
    if current_number(dir)? == Some(number) {
        return Err(StoreError::File);
    }
    let version_dir = version_dir(dir, number)?;
    if version_dir.exists() {
        fs::remove_dir_all(version_dir).map_err(|_| StoreError::File)?;
    }
    Ok(())
}

/// Largest record of the last published version that is read.
const PUBLISHED_FILE_MAX_BYTES: usize = 128;

/// The number and digest in the record at `path`. `None` when there is no record.
///
/// # Errors
///
/// Returns [`StoreError`] when the record is not a readable regular file holding
/// one `N <digest>` line.
pub fn read_published(path: &Path) -> Result<Option<(u64, String)>, StoreError> {
    let bytes = match read_capped(path, PUBLISHED_FILE_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::File),
    };
    let (number, digest) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .and_then(|line| line.split_once(' '))
        .ok_or(StoreError::File)?;
    let well_formed = digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    match number.parse::<u64>() {
        Ok(number) if number > 0 && well_formed => Ok(Some((number, digest.to_string()))),
        _ => Err(StoreError::File),
    }
}

/// Replace the record at `path`, durably and readable by its owner only.
///
/// # Errors
///
/// Returns [`StoreError`] when the record cannot be written.
pub fn write_published(path: &Path, number: u64, digest: &str) -> Result<(), StoreError> {
    let parent = path.parent().ok_or(StoreError::File)?;
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    // Left behind when a write stopped part way; `write_new` needs the name free.
    let _ = fs::remove_file(&partial);
    write_new(&partial, format!("{number} {digest}\n").as_bytes(), 0o600)?;
    fs::rename(&partial, path).map_err(|_| StoreError::File)?;
    sync_dir(parent)
}

fn load_versions(dir: &Path, policy: Policy) -> Result<FeedVersions, StoreError> {
    let numbers = version_numbers(dir)?;
    if !numbers.iter().enumerate().all(|(index, number)| {
        *number
            == u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .unwrap_or(0)
    }) {
        return Err(StoreError::Log);
    }
    let current = current_number(dir)?;
    // Before the documents are read: a stop part way can leave this one incomplete.
    if let Some(latest) = numbers.last().copied()
        && current.unwrap_or(0).checked_add(1) == Some(latest)
    {
        return Err(StoreError::StoredVersion {
            version: latest,
            reason: UNFINISHED_REASON,
        });
    }
    // History is verified under the baseline (chain + hard floors) so a new
    // allowlist entry cannot reject old versions; the operator policy then
    // applies to new plans and to render. A recorded broad exception stays
    // valid; the hard prefix floors still apply.
    let baseline = Policy::try_new(
        Vec::new(),
        Vec::new(),
        std::iter::empty::<&str>(),
        Limits {
            permit_explicit_broad: true,
            ..Limits::default()
        },
    )
    .map_err(|_| StoreError::Log)?;
    let mut versions = FeedVersions::open(baseline);
    for number in &numbers {
        let document =
            read_snapshot(&version_dir(dir, *number)?).map_err(|_| StoreError::StoredVersion {
                version: *number,
                reason: "snapshot.json is not readable, too large or not valid",
            })?;
        if document.number != *number {
            return Err(StoreError::Log);
        }
        versions
            .import_document(document, 0)
            .map_err(|error| map_version(error, *number))?;
    }
    versions.update_policy(policy);
    match (current, numbers.last().copied()) {
        (None, None) => Ok(versions),
        (Some(current), Some(latest)) if current == latest => Ok(versions),
        _ => Err(StoreError::Log),
    }
}

fn verify_signature(
    dir: &Path,
    number: u64,
    digest: &str,
    trusted: &TrustedKeys,
) -> Result<(), StoreError> {
    let refused = |reason| StoreError::StoredVersion {
        version: number,
        reason,
    };
    let path = version_dir(dir, number)?.join(SIGNATURE_FILE_NAME);
    let bytes = read_capped(&path, SIGNATURE_FILE_MAX_BYTES).map_err(|error| {
        refused(match error.kind() {
            ErrorKind::NotFound => "the signature is missing",
            ErrorKind::FileTooLarge => "the signature is malformed",
            _ => "the signature is not a readable regular file",
        })
    })?;
    let signature =
        parse_signature_file(&bytes).map_err(|_| refused("the signature is malformed"))?;
    trusted.verify(digest, &signature).map_err(|error| {
        refused(match error {
            SignatureError::UnknownKey => {
                "the signature names a key that is not trusted; pass its public key with \
                 --trusted-snapshot-key"
            }
            _ => "the signature does not verify",
        })
    })
}

/// The bytes of a regular file of at most `cap` bytes. A symlink is refused and
/// a FIFO is not waited on.
fn read_capped(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    // NONBLOCK keeps the open of a FIFO from waiting for a writer.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    // One byte past the cap tells an oversized file from a full one.
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

fn map_version(error: VersionError, number: u64) -> StoreError {
    let reason = match error {
        VersionError::Digest => {
            "the digest does not match; for a store written by an earlier build see \
             \"Upgrading from an earlier build\" in docs/operations.md"
        }
        VersionError::Row => "a row is not accepted",
        _ => return StoreError::Log,
    };
    StoreError::StoredVersion {
        version: number,
        reason,
    }
}

fn version_numbers(dir: &Path) -> Result<Vec<u64>, StoreError> {
    let versions = dir.join("versions");
    if !versions.exists() {
        return Ok(Vec::new());
    }
    if !versions.is_dir() || is_symlink(&versions) {
        return Err(StoreError::Log);
    }
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&versions).map_err(|_| StoreError::Log)? {
        let entry = entry.map_err(|_| StoreError::Log)?;
        if entry.file_type().map_err(|_| StoreError::Log)?.is_symlink() {
            return Err(StoreError::Log);
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(StoreError::Log);
        };
        if name.starts_with('0') || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(StoreError::Log);
        }
        let number: u64 = name.parse().map_err(|_| StoreError::Log)?;
        if !entry.file_type().map_err(|_| StoreError::Log)?.is_dir() {
            return Err(StoreError::Log);
        }
        numbers.push(number);
    }
    numbers.sort_unstable();
    Ok(numbers)
}

fn version_dir(dir: &Path, number: u64) -> Result<PathBuf, StoreError> {
    if number == 0 {
        return Err(StoreError::File);
    }
    let versions = dir.join("versions");
    if versions.exists() && is_symlink(&versions) {
        return Err(StoreError::File);
    }
    Ok(versions.join(number.to_string()))
}

fn write_snapshot(
    version_dir: &Path,
    document: &SnapshotDocument,
    cap: usize,
) -> Result<(), StoreError> {
    let partial = version_dir.join("snapshot.json.partial");
    let final_path = version_dir.join("snapshot.json");
    if is_symlink(&partial) || is_symlink(&final_path) {
        return Err(StoreError::File);
    }
    let bytes = encode(document, cap)?;
    write_new(&partial, &bytes, 0o640)?;
    fs::rename(&partial, &final_path).map_err(|_| StoreError::File)?;
    let read_back = read_snapshot(version_dir)?;
    if read_back.digest != document.digest || read_back.content_digest != document.content_digest {
        return Err(StoreError::Digest);
    }
    Ok(())
}

/// `document` as stored, refused when it is larger than `cap` bytes.
fn encode(document: &SnapshotDocument, cap: usize) -> Result<Vec<u8>, StoreError> {
    let bytes = serde_json::to_vec(document).map_err(|_| StoreError::File)?;
    if bytes.len() > cap {
        return Err(StoreError::File);
    }
    Ok(bytes)
}

fn read_snapshot(version_dir: &Path) -> Result<SnapshotDocument, StoreError> {
    let bytes = read_capped(&version_dir.join("snapshot.json"), SNAPSHOT_FILE_MAX_BYTES)
        .map_err(|_| StoreError::File)?;
    serde_json::from_slice(&bytes).map_err(|_| StoreError::File)
}

fn write_current(dir: &Path, number: u64) -> Result<(), StoreError> {
    let partial = dir.join("current.next");
    let final_path = dir.join("current");
    if is_symlink(&final_path) {
        return Err(StoreError::File);
    }
    // Left behind when a write stopped part way; `write_new` needs the name free.
    let _ = fs::remove_file(&partial);
    write_new(&partial, format!("{number}\n").as_bytes(), 0o640)?;
    fs::rename(&partial, &final_path).map_err(|_| StoreError::File)?;
    sync_dir(dir)?;
    Ok(())
}

fn current_number(dir: &Path) -> Result<Option<u64>, StoreError> {
    let bytes = match read_capped(&dir.join("current"), CURRENT_FILE_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::File),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| StoreError::File)?
        .trim();
    if text.is_empty() {
        return Err(StoreError::Log);
    }
    let number: u64 = text.parse().map_err(|_| StoreError::Log)?;
    if number == 0 {
        return Err(StoreError::Log);
    }
    Ok(Some(number))
}

fn write_signature(version_dir: &Path, signature: &[u8]) -> Result<(), StoreError> {
    let partial = version_dir.join(format!("{SIGNATURE_FILE_NAME}.partial"));
    let final_path = version_dir.join(SIGNATURE_FILE_NAME);
    if is_symlink(&partial) || is_symlink(&final_path) {
        return Err(StoreError::File);
    }
    write_new(&partial, signature, 0o640)?;
    fs::rename(&partial, &final_path).map_err(|_| StoreError::File)?;
    let read_back =
        read_capped(&final_path, SIGNATURE_FILE_MAX_BYTES).map_err(|_| StoreError::File)?;
    if read_back != signature || parse_signature_file(&read_back).is_err() {
        return Err(StoreError::File);
    }
    // current must never name a version whose signature is not durable.
    sync_dir(version_dir)
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| StoreError::File)?;
    file.write_all(bytes).map_err(|_| StoreError::File)?;
    file.sync_all().map_err(|_| StoreError::File)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| StoreError::File)
}

fn is_symlink(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorKind, SnapshotDocument, encode, read_capped, read_published, write_published,
        write_snapshot,
    };

    fn empty_document() -> SnapshotDocument {
        SnapshotDocument {
            number: 1,
            parent: None,
            content_digest: String::new(),
            digest: String::new(),
            entries: Vec::new(),
        }
    }

    #[test]
    fn a_snapshot_over_the_size_cap_is_not_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(write_snapshot(dir.path(), &empty_document(), 1).is_err());
        let mut written = std::fs::read_dir(dir.path()).expect("list");
        assert!(written.next().is_none());
    }

    #[test]
    fn a_leftover_record_file_does_not_block_the_next_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.published");
        std::fs::write(dir.path().join("state.published.partial"), "part").expect("write");
        let digest = "a".repeat(64);
        write_published(&path, 1, &digest).expect("written");
        assert_eq!(
            read_published(&path).expect("read"),
            Some((1, digest.clone()))
        );
    }

    #[test]
    fn a_document_over_the_size_cap_is_not_encoded() {
        let document = empty_document();
        let size = encode(&document, usize::MAX).expect("no cap").len();
        assert!(encode(&document, size).is_ok());
        assert!(encode(&document, size - 1).is_err());
    }

    #[test]
    fn a_file_over_the_size_cap_is_not_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("file");
        std::fs::write(&path, "four").expect("write");
        assert_eq!(read_capped(&path, 4).expect("at the cap"), b"four");
        let error = read_capped(&path, 3).expect_err("over the cap");
        assert_eq!(error.kind(), ErrorKind::FileTooLarge);
    }
}
