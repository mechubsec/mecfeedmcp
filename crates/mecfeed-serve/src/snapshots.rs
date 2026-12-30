//! Read-only loader for the snapshot directory.
//!
//! The on-disk layout is owned by `crates/mecfeedmcp/src/store.rs`; this is a
//! read-only reimplementation of its read path, and both must change together:
//!
//! ```text
//! <dir>/current                     "N\n", N >= 1, no leading zero
//! <dir>/versions/<N>/snapshot.json  serde_json of SnapshotDocument
//! <dir>/versions/<N>/snapshot.sig   detached signature; only the current version's is read
//! ```

use anyhow::{Context, Result, bail};
use mecfeedmcp_core::{
    CURRENT_FILE_MAX_BYTES, FeedVersions, Limits, Policy, SIGNATURE_FILE_MAX_BYTES,
    SIGNATURE_FILE_NAME, SNAPSHOT_FILE_MAX_BYTES, SignatureFile, SnapshotDocument, TrustedKeys,
    parse_signature_file,
};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

/// A fully verified snapshot set and the `current` number it was loaded for.
pub struct Loaded {
    /// The `current` pointer this set was loaded for; `None` when nothing is published.
    pub current: Option<u64>,
    /// The verified log.
    pub versions: FeedVersions,
}

/// Whether `path` exists as itself. Only `NotFound` means absent; any other
/// error (for example permission denied) propagates so the caller fails closed.
fn exists_no_follow(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("inspecting snapshot path"),
    }
}

fn is_symlink(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Open `path` read-only as a regular file. `O_NOFOLLOW` refuses a symlink and
/// `O_NONBLOCK` keeps `open(2)` on a FIFO from blocking; the type check then rejects it.
pub(crate) fn open_regular(path: &Path, name: &str) -> Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {name}"))?;
    if !file
        .metadata()
        .with_context(|| format!("inspecting {name}"))?
        .is_file()
    {
        bail!("{name} is not a regular file");
    }
    Ok(file)
}

/// Read the `current` pointer. `None` when the file does not exist.
///
/// # Errors
///
/// Returns an error when the pointer is not a regular file or is not a positive integer.
pub fn current_number(dir: &Path) -> Result<Option<u64>> {
    let path = dir.join("current");
    if !exists_no_follow(&path)? {
        return Ok(None);
    }
    let mut text = String::new();
    open_regular(&path, "current")?
        .take(CURRENT_FILE_MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .context("reading current")?;
    if text.len() > CURRENT_FILE_MAX_BYTES {
        bail!("current is too large");
    }
    let number: u64 = text.trim().parse().context("parsing current")?;
    if number == 0 {
        bail!("current is zero");
    }
    Ok(Some(number))
}

fn version_numbers(dir: &Path) -> Result<Vec<u64>> {
    let versions = dir.join("versions");
    if !exists_no_follow(&versions)? {
        return Ok(Vec::new());
    }
    if is_symlink(&versions) || !versions.is_dir() {
        bail!("versions is not a real directory");
    }
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&versions).context("listing versions")? {
        let entry = entry.context("listing versions")?;
        let file_type = entry.file_type().context("reading version entry type")?;
        if file_type.is_symlink() || !file_type.is_dir() {
            bail!("version entry is not a real directory");
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            bail!("version name is not UTF-8");
        };
        if name.starts_with('0') || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("version name is not a canonical number");
        }
        numbers.push(name.parse().context("parsing version name")?);
    }
    numbers.sort_unstable();
    Ok(numbers)
}

/// The bytes of a `snapshot.json` of at most `cap` bytes.
fn read_bounded(source: impl Read, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .context("reading snapshot.json")?;
    if bytes.len() > cap {
        bail!("snapshot.json is too large");
    }
    Ok(bytes)
}

fn read_snapshot(version_dir: &Path) -> Result<SnapshotDocument> {
    let path = version_dir.join("snapshot.json");
    let file = open_regular(&path, "snapshot.json")?;
    let bytes = read_bounded(file, SNAPSHOT_FILE_MAX_BYTES)?;
    serde_json::from_slice(&bytes).context("parsing snapshot.json")
}

fn read_signature(version_dir: &Path) -> Result<SignatureFile> {
    let path = version_dir.join(SIGNATURE_FILE_NAME);
    let file = open_regular(&path, "snapshot.sig")?;
    let mut bytes = Vec::new();
    // One byte past the cap, so an oversized file fails the parse instead of being truncated into one that passes.
    file.take(SIGNATURE_FILE_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("reading snapshot.sig")?;
    parse_signature_file(&bytes).context("parsing snapshot.sig")
}

/// Load and verify every snapshot under `dir`, then apply the operator `policy`.
///
/// Every document is imported in order, so the digest chain and every row are
/// checked by core. Any failure means the set does not verify.
///
/// # Errors
///
/// Returns an error when the layout, the `current` pointer, or the log is not acceptable,
/// or the current version's signature does not verify.
pub fn load(dir: &Path, policy: Policy, trusted: &TrustedKeys) -> Result<Loaded> {
    let numbers = version_numbers(dir)?;
    if !numbers
        .iter()
        .zip(1u64..)
        .all(|(number, want)| *number == want)
    {
        bail!("version numbers are not contiguous from 1");
    }
    let current = current_number(dir)?;
    // History is verified under the baseline (chain + hard floors) so a new
    // allowlist entry cannot reject old versions; the operator policy is then
    // applied to the current snapshot at render. A recorded broad exception
    // stays valid; the hard prefix floors still apply.
    let limits = Limits {
        permit_explicit_broad: true,
        ..Limits::default()
    };
    let baseline = Policy::try_new(vec![], vec![], Vec::<&str>::new(), limits)
        .context("building baseline policy")?;
    let mut versions = FeedVersions::open(baseline);
    let mut latest_digest: Option<String> = None;
    for number in &numbers {
        let document = read_snapshot(&dir.join("versions").join(number.to_string()))?;
        if document.number != *number {
            bail!("document number does not match its directory");
        }
        latest_digest = Some(document.digest.clone());
        versions
            .import_document(document, 0)
            .with_context(|| format!("version {number} does not verify"))?;
    }
    if current != numbers.last().copied() {
        bail!("current does not name the latest version");
    }
    if let (Some(number), Some(digest)) = (current, latest_digest.as_deref()) {
        let signature = read_signature(&dir.join("versions").join(number.to_string()))?;
        trusted
            .verify(digest, &signature)
            .with_context(|| format!("version {number} signature does not verify"))?;
    }
    versions.update_policy(policy);
    Ok(Loaded { current, versions })
}

#[cfg(test)]
#[path = "snapshots_test.rs"]
mod snapshots_test;
