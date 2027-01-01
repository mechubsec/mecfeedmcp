//! Feed publication gate. A snapshot is written only after the shared
//! change-set coordinator accepts the digest and the planned snapshot still
//! matches.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use mecfeedmcp_core::{
    AdmitError, EntryError, FeedVersions, IndicatorKind, PlannedSnapshot, Policy, Proposal,
    ProposedEntry, SnapshotDocument, SnapshotRow, ValidationError,
};
use mecmcp_audit::signing::SigningKey;
use mecmcp_audit::{ActorType, Attribution};
use mecmcp_changeset::{
    ApproverIdentity, ChangeSetState, ChangesetCoordinator, CommitOptions, CommitOutcome,
    CoordinatorError, DeviceTransaction, OperationLimits, RollbackOutcome, RollbackRef,
    mutation_policy_signature,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::snapshot_key::SnapshotKeys;
use crate::store::{self, StoreError};

const ENDPOINT: &str = "https://feed.invalid/mecfeed";
const POLICY_ID: &str = "mecfeed-admission-v1";

/// Why a feed change did not publish.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GateError {
    /// The caller is not a principal the gate can record.
    #[error("principal is not acceptable")]
    Principal,
    /// The change was not admitted.
    #[error("feed change was not admitted")]
    Admission,
    /// A plan was refused. The text names the entry and rule, never a value.
    #[error("feed change was not admitted: {0}")]
    Refused(String),
    /// No second principal has approved this digest.
    #[error("feed change is not approved")]
    NotApproved,
    /// The change is already approved, published, cancelled or expired.
    #[error("feed change is not awaiting approval; an approved change can be applied")]
    NotAwaitingApproval,
    /// The approving principal is the one that planned the change.
    #[error("feed change owner cannot approve it")]
    SamePrincipal,
    /// The approver is not a human principal.
    #[error("feed change approver must be a human principal")]
    NotHuman,
    /// The digest does not match the stored plan.
    #[error("feed change digest does not match")]
    Digest,
    /// The feed log moved, or there is nothing to republish.
    #[error("feed change does not match the current feed")]
    Conflict,
    /// The caller is not the principal that planned the change.
    #[error("only the change-set owner can publish it")]
    NotOwner,
    /// The snapshot was not stored.
    #[error("snapshot was not stored")]
    Store,
    /// A stored version is refused. Only [`FeedPublisher::open`] returns this.
    #[error("stored version {version}: {reason}")]
    StoredVersion {
        /// Number of the refused version.
        version: u64,
        /// Why it is refused.
        reason: &'static str,
    },
    /// The stored log does not hold the version recorded as last published.
    /// Only [`FeedPublisher::open`] returns this.
    #[error(
        "the stored snapshots do not include version {version}, the last one this server \
         published; to start over on purpose, remove {}",
        path.display()
    )]
    PublishedMissing {
        /// Number of the recorded version.
        version: u64,
        /// The record file.
        path: PathBuf,
    },
    /// The record of the last published version could not be read or is malformed.
    /// Only [`FeedPublisher::open`] returns this.
    #[error("the record of the last published version is not usable: {}", path.display())]
    PublishedRecord {
        /// The record file.
        path: PathBuf,
    },
    /// The stored snapshots are not the ones this publisher loaded or wrote.
    #[error(
        "the stored snapshots changed outside this server; nothing was published. See \
         \"Stored snapshots changed\" in docs/operations.md"
    )]
    StoreChanged,
    /// Feed state could not be locked.
    #[error("feed state is unavailable")]
    State,
}

/// An admitted plan that has not been published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanReceipt {
    /// Change-set id.
    pub change_set_id: String,
    /// Digest the approval must name.
    pub digest: String,
    /// Digest the published snapshot must have.
    pub snapshot_digest: String,
    /// Version number the plan would publish.
    pub version: u64,
    /// How approval was waived, when lab mode waived it.
    pub approval_waiver: Option<String>,
}

/// A published snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSnapshot {
    /// Version number.
    pub version: u64,
    /// Snapshot digest.
    pub digest: String,
}

/// One stored snapshot, for a read tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedView {
    /// Version number.
    pub version: u64,
    /// Snapshot digest.
    pub digest: String,
    /// Rows.
    pub entries: Vec<SnapshotRow>,
}

/// A stored change set, shown to the approver before approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeInspection {
    /// `publish` or `rollback`.
    pub op: &'static str,
    /// Principal that planned the change.
    pub owner: String,
    /// Lifecycle state, as the coordinator names it.
    pub state: String,
    /// Change-set digest an approval must name.
    pub digest: String,
    /// Digest the published snapshot will have.
    pub snapshot_digest: String,
    /// Version the change would publish.
    pub version: u64,
    /// Rollback target, for a rollback.
    pub rollback_target: Option<u64>,
    /// Approval expiry, as Unix seconds.
    pub expires_at_unix: u64,
    /// Rows the snapshot would hold.
    pub entries: Vec<SnapshotRow>,
    /// Rows in the planned snapshot and not in the current one.
    pub added: Vec<SnapshotRow>,
    /// Rows in the current snapshot and not in the planned one.
    pub removed: Vec<SnapshotRow>,
}

/// Plans, approves, and publishes feed snapshots.
pub struct FeedPublisher {
    coordinator: ChangesetCoordinator,
    inner: Arc<Mutex<Inner>>,
    device: String,
    policy_signature: String,
}

struct Inner {
    versions: FeedVersions,
    snapshot_dir: std::path::PathBuf,
    signing_key: SigningKey,
    /// Record of the last published version, beside the change-set state file.
    published: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AddEntry {
    kind: String,
    value: String,
    source: String,
    confidence: u8,
    first_seen: i64,
    last_seen: i64,
    expires_at: Option<i64>,
    allow_broad_prefix: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FeedAction {
    Publish {
        snapshot_digest: String,
        entries: Vec<AddEntry>,
    },
    Rollback {
        snapshot_digest: String,
        target: u64,
        expected_latest: u64,
    },
}

struct StagedFeed {
    action: FeedAction,
    document: SnapshotDocument,
}

struct FeedTransaction {
    inner: Arc<Mutex<Inner>>,
    now: i64,
}

impl FeedPublisher {
    /// Open the snapshot directory and the change-set state file.
    ///
    /// # Errors
    ///
    /// Returns an error when a path, the stored log, the latest version's
    /// signature or the record of the last published version is not acceptable.
    /// Every snapshot this publisher writes is signed with the signing key in
    /// `keys`.
    pub fn open(
        snapshot_dir: &Path,
        state_file: &Path,
        policy: Policy,
        device: &str,
        lab_mode: bool,
        approval_ttl: Duration,
        keys: SnapshotKeys,
    ) -> Result<Self, GateError> {
        check_principal(device)?;
        if !state_file.is_absolute() {
            return Err(GateError::Store);
        }
        let mut published = state_file.as_os_str().to_owned();
        published.push(".published");
        let published = PathBuf::from(published);
        let (snapshot_dir, versions) = store::open_dir(snapshot_dir, policy, &keys.trusted)
            .map_err(|error| map_open(error, &published))?;
        let limits = OperationLimits {
            max_actions_per_set: 100,
            ..OperationLimits::default()
        };
        let coordinator =
            ChangesetCoordinator::load(Some(state_file), limits, approval_ttl, lab_mode)
                .map_err(|_| GateError::Store)?;
        check_published(&published, &versions)?;
        Ok(Self {
            coordinator,
            inner: Arc::new(Mutex::new(Inner {
                versions,
                snapshot_dir,
                signing_key: keys.signing,
                published,
            })),
            device: device.to_string(),
            policy_signature: mutation_policy_signature(POLICY_ID),
        })
    }

    /// Tenant name this publisher records on each change set.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// Per-change entry cap from the loaded policy.
    ///
    /// # Errors
    ///
    /// Returns an error when the feed lock is unavailable.
    pub fn max_entries(&self) -> Result<usize, GateError> {
        Ok(self.lock()?.versions.policy().max_entries())
    }

    /// Validate `proposal` and store it. Nothing is published.
    ///
    /// # Errors
    ///
    /// Returns an error when the principal or the proposal is not acceptable.
    pub async fn plan(
        &self,
        owner: &str,
        mut proposal: Proposal,
        now: i64,
    ) -> Result<PlanReceipt, GateError> {
        check_principal(owner)?;
        let (fingerprint, planned, action) = {
            let inner = self.lock()?;
            // Inspect and apply plan again at a later time and must get this digest.
            let default_expiry = inner.versions.policy().default_expiry(now);
            for entry in &mut proposal.entries {
                entry.expires_at = entry.expires_at.or(default_expiry);
            }
            let planned = inner.versions.plan(&proposal, now).map_err(map_version)?;
            let action = FeedAction::Publish {
                snapshot_digest: planned.digest().to_string(),
                entries: proposal.entries.iter().map(add_entry).collect(),
            };
            (inner.versions.state_fingerprint(), planned, action)
        };
        self.store_plan(owner, vec![action], fingerprint, planned)
            .await
    }

    /// Store a rollback plan. Nothing is published.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is not an earlier snapshot.
    pub async fn stage_rollback(
        &self,
        owner: &str,
        target: u64,
        expected_latest: u64,
        now: i64,
    ) -> Result<PlanReceipt, GateError> {
        check_principal(owner)?;
        let (fingerprint, planned, action) = {
            let inner = self.lock()?;
            let planned = inner
                .versions
                .plan_rollback(target, expected_latest, now)
                .map_err(map_version)?;
            let action = FeedAction::Rollback {
                snapshot_digest: planned.digest().to_string(),
                target,
                expected_latest,
            };
            (inner.versions.state_fingerprint(), planned, action)
        };
        self.store_plan(owner, vec![action], fingerprint, planned)
            .await
    }

    /// Record a human approval of `digest`.
    ///
    /// # Errors
    ///
    /// Returns an error when the principal, digest, or actor is not acceptable.
    pub async fn approve(
        &self,
        approver: &str,
        human: bool,
        change_set_id: &str,
        digest: &str,
    ) -> Result<(), GateError> {
        check_principal(approver)?;
        if !human {
            return Err(GateError::NotHuman);
        }
        let identity = ApproverIdentity::TokenAsserted {
            principal: approver.to_string(),
            actor_type: ActorType::Human,
        };
        self.coordinator
            .approve_change_set(
                change_set_id.to_string(),
                self.device.clone(),
                &identity,
                digest.to_string(),
            )
            .await
            .map_err(map_coordinator)?;
        Ok(())
    }

    /// Publish an approved change when the snapshot digest still matches.
    ///
    /// # Errors
    ///
    /// Returns an error and writes nothing when approval or the digest fails, or
    /// when the stored snapshots are not the ones this publisher holds.
    pub async fn apply(
        &self,
        owner: &str,
        attribution: &Attribution,
        change_set_id: &str,
        digest: &str,
        now: i64,
    ) -> Result<PublishedSnapshot, GateError> {
        check_principal(owner)?;
        let fingerprint = {
            let inner = self.lock()?;
            // Before the coordinator starts: a refusal here leaves the change approved.
            store::check_unchanged(&inner.snapshot_dir, &inner.versions).map_err(|error| {
                tracing::error!(reason = %error, "the stored snapshots changed; not publishing");
                GateError::StoreChanged
            })?;
            inner.versions.state_fingerprint()
        };
        let transaction = FeedTransaction {
            inner: Arc::clone(&self.inner),
            now,
        };
        let cancel = CancellationToken::new();
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id.to_string(),
                self.device.clone(),
                ENDPOINT.to_string(),
                owner.to_string(),
                digest.to_string(),
                fingerprint.clone(),
                &transaction,
                "publish",
                Some("snapshot"),
                Some("local".to_string()),
                attribution,
                &cancel,
            )
            .await
            .map_err(map_coordinator)?;
        if applied.recorded_state != ChangeSetState::Applied {
            return Err(GateError::Store);
        }
        self.coordinator
            .validate_operation(
                &applied.operation_id,
                &self.device,
                owner,
                &applied.after_fingerprint,
                &transaction,
                &applied.staged,
                &cancel,
            )
            .await
            .map_err(map_coordinator)?;
        let outcome = self
            .coordinator
            .commit_operation(
                &applied.operation_id,
                &self.device,
                owner,
                &applied.after_fingerprint,
                &self.policy_signature,
                &transaction,
                &applied.staged,
                attribution,
                &CommitOptions::default(),
                &cancel,
            )
            .await
            .map_err(map_coordinator)?;
        match outcome {
            CommitOutcome::Reconciled {
                succeeded: true, ..
            } => Ok(PublishedSnapshot {
                version: applied.staged.document.number,
                digest: applied.staged.document.digest,
            }),
            CommitOutcome::Indeterminate { .. } => Err(GateError::Store),
            _ => Err(GateError::Store),
        }
    }

    /// Latest published snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the feed lock is unavailable.
    pub fn latest(&self) -> Result<Option<FeedView>, GateError> {
        let inner = self.lock()?;
        Ok(inner.versions.latest().map(|snapshot| FeedView {
            version: snapshot.manifest().number(),
            digest: snapshot.manifest().digest().to_string(),
            entries: inner
                .versions
                .document(snapshot.manifest().number())
                .map(|document| document.entries)
                .unwrap_or_default(),
        }))
    }

    /// Published versions, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error when the feed lock is unavailable.
    pub fn history(&self) -> Result<Vec<FeedView>, GateError> {
        let inner = self.lock()?;
        let mut views = Vec::new();
        let mut number = 1_u64;
        while let Some(document) = inner.versions.document(number) {
            views.push(FeedView {
                version: document.number,
                digest: document.digest,
                entries: document.entries,
            });
            number = number.saturating_add(1);
        }
        Ok(views)
    }

    /// Read a stored change set and the snapshot it would publish, with a
    /// diff against the current snapshot. Writes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error when the change set is unknown, belongs to another
    /// feed, no longer admits, or would publish a different snapshot than the
    /// one stored on the change set.
    pub async fn inspect(
        &self,
        change_set_id: &str,
        now: i64,
    ) -> Result<ChangeInspection, GateError> {
        let record = self
            .coordinator
            .change_set(change_set_id, &self.device)
            .await
            .map_err(map_coordinator)?;
        let [stored] = record.actions.as_slice() else {
            return Err(GateError::Admission);
        };
        let action: FeedAction =
            serde_json::from_value(stored.clone()).map_err(|_| GateError::Admission)?;
        let state = record.state.as_str().to_string();
        let (planned, current) = {
            let inner = self.lock()?;
            let planned =
                plan_action(&inner.versions, &action, now).map_err(|_| GateError::Conflict)?;
            let current = inner
                .versions
                .latest()
                .and_then(|snapshot| inner.versions.document(snapshot.manifest().number()))
                .map(|document| document.entries)
                .unwrap_or_default();
            (planned, current)
        };
        if planned.digest() != action_digest(&action) {
            return Err(GateError::Digest);
        }
        let document = planned.document();
        let (added, removed) = row_diff(&current, &document.entries);
        let (op, rollback_target) = match &action {
            FeedAction::Publish { .. } => ("publish", None),
            FeedAction::Rollback { target, .. } => ("rollback", Some(*target)),
        };
        Ok(ChangeInspection {
            op,
            owner: record.owner,
            state,
            digest: record.digest,
            snapshot_digest: document.digest,
            version: document.number,
            rollback_target,
            expires_at_unix: record.expires_at_unix,
            entries: document.entries,
            added,
            removed,
        })
    }

    async fn store_plan(
        &self,
        owner: &str,
        actions: Vec<FeedAction>,
        fingerprint: String,
        planned: PlannedSnapshot,
    ) -> Result<PlanReceipt, GateError> {
        let output = self
            .coordinator
            .create_change_set(
                self.device.clone(),
                actions,
                owner.to_string(),
                fingerprint,
                self.policy_signature.clone(),
                None,
            )
            .await
            .map_err(map_coordinator)?;
        // Lab mode approves on creation; otherwise this leaves the set Planned.
        let output = self
            .coordinator
            .waive_if_lab_mode(
                output.change_set_id,
                self.device.clone(),
                owner.to_string(),
                output.digest,
            )
            .await
            .map_err(map_coordinator)?;
        Ok(PlanReceipt {
            change_set_id: output.change_set_id,
            digest: output.digest,
            snapshot_digest: planned.digest().to_string(),
            version: planned.number(),
            approval_waiver: output.approval_waiver,
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, GateError> {
        self.inner.lock().map_err(|_| GateError::State)
    }
}

#[async_trait]
impl DeviceTransaction for FeedTransaction {
    type Action = FeedAction;
    type Staged = StagedFeed;
    type Diff = String;
    type Validation = bool;
    type Error = TxError;

    async fn fingerprint(&self) -> Result<String, Self::Error> {
        let inner = self.inner.lock().map_err(|_| TxError::State)?;
        Ok(inner.versions.state_fingerprint())
    }

    async fn stage(&self, actions: &[Self::Action]) -> Result<Self::Staged, Self::Error> {
        let action = one_action(actions)?;
        let inner = self.inner.lock().map_err(|_| TxError::State)?;
        let planned = plan_action(&inner.versions, action, self.now)?;
        if planned.digest() != action_digest(action) {
            return Err(TxError::Digest);
        }
        Ok(StagedFeed {
            action: action.clone(),
            document: planned.document(),
        })
    }

    async fn diff(&self, _staged: &Self::Staged) -> Result<Self::Diff, Self::Error> {
        Ok(String::new())
    }

    async fn validate(&self, staged: &Self::Staged) -> Result<Self::Validation, Self::Error> {
        let inner = self.inner.lock().map_err(|_| TxError::State)?;
        let planned = plan_action(&inner.versions, &staged.action, self.now)?;
        if planned.digest() != staged.document.digest {
            return Err(TxError::Digest);
        }
        Ok(true)
    }

    async fn commit(
        &self,
        staged: &Self::Staged,
        _attribution: &Attribution,
        _options: &CommitOptions,
    ) -> Result<CommitOutcome, Self::Error> {
        let mut inner = self.inner.lock().map_err(|_| TxError::State)?;
        let planned = plan_action(&inner.versions, &staged.action, self.now)?;
        if planned.digest() != staged.document.digest {
            return Err(TxError::Digest);
        }
        let document = planned.document();
        let signature = crate::snapshot_key::signature_file(&document.digest, &inner.signing_key)
            .map_err(|_| TxError::Store)?;
        store::write_snapshot_file(&inner.snapshot_dir, &document, &signature)
            .map_err(|_| TxError::Store)?;
        if let Err(error) = inner.versions.commit_planned(&planned, self.now) {
            let _ = store::remove_version(&inner.snapshot_dir, document.number);
            return Err(match error {
                mecfeedmcp_core::VersionError::Digest => TxError::Digest,
                _ => TxError::Store,
            });
        }
        if store::set_current(&inner.snapshot_dir, document.number).is_err() {
            let _ = inner.versions.discard_latest_if_digest(&document.digest);
            let _ = store::remove_version(&inner.snapshot_dir, document.number);
            return Err(TxError::Store);
        }
        record_published(&inner.published, document.number, &document.digest);
        Ok(CommitOutcome::Reconciled {
            succeeded: true,
            job_id: None,
            details: None,
        })
    }

    async fn rollback(&self, _to: RollbackRef) -> Result<RollbackOutcome, Self::Error> {
        Err(TxError::Unsupported)
    }

    async fn confirm_commit(
        &self,
        _operation_id: &str,
        _attribution: &Attribution,
    ) -> Result<CommitOutcome, Self::Error> {
        Err(TxError::Unsupported)
    }
}

#[derive(Debug, Error)]
enum TxError {
    #[error("feed change was not admitted")]
    Admission,
    #[error("snapshot digest does not match")]
    Digest,
    #[error("feed state is unavailable")]
    State,
    #[error("snapshot was not stored")]
    Store,
    #[error("this rollback path is not used")]
    Unsupported,
}

fn one_action(actions: &[FeedAction]) -> Result<&FeedAction, TxError> {
    match actions {
        [action] => Ok(action),
        _ => Err(TxError::Admission),
    }
}

fn action_digest(action: &FeedAction) -> &str {
    match action {
        FeedAction::Publish {
            snapshot_digest, ..
        }
        | FeedAction::Rollback {
            snapshot_digest, ..
        } => snapshot_digest,
    }
}

/// Rows present on only one side. Equality is the whole row, so a metadata
/// change is both a removal and an addition.
fn row_diff(
    current: &[SnapshotRow],
    planned: &[SnapshotRow],
) -> (Vec<SnapshotRow>, Vec<SnapshotRow>) {
    let mut removed = current.to_vec();
    let mut added = Vec::new();
    for row in planned {
        if let Some(index) = removed.iter().position(|existing| existing == row) {
            removed.remove(index);
        } else {
            added.push(row.clone());
        }
    }
    (added, removed)
}

fn plan_action(
    versions: &FeedVersions,
    action: &FeedAction,
    now: i64,
) -> Result<PlannedSnapshot, TxError> {
    match action {
        FeedAction::Publish { entries, .. } => {
            let proposal = Proposal {
                entries: proposed_entries(entries)?,
            };
            versions
                .plan(&proposal, now)
                .map_err(|_| TxError::Admission)
        }
        FeedAction::Rollback {
            target,
            expected_latest,
            ..
        } => versions
            .plan_rollback(*target, *expected_latest, now)
            .map_err(|_| TxError::Admission),
    }
}

fn kind_name(kind: IndicatorKind) -> &'static str {
    match kind {
        IndicatorKind::Ip => "ip",
        IndicatorKind::Cidr => "cidr",
        IndicatorKind::Domain => "domain",
    }
}

fn add_entry(entry: &ProposedEntry) -> AddEntry {
    AddEntry {
        kind: kind_name(entry.kind).to_string(),
        value: entry.value.clone(),
        source: entry.source.clone(),
        confidence: entry.confidence,
        first_seen: entry.first_seen,
        last_seen: entry.last_seen,
        expires_at: entry.expires_at,
        allow_broad_prefix: entry.allow_broad_prefix,
    }
}

fn proposed_entries(entries: &[AddEntry]) -> Result<Vec<ProposedEntry>, TxError> {
    let mut proposed = Vec::with_capacity(entries.len());
    for entry in entries {
        let kind = parse_kind(&entry.kind).ok_or(TxError::Admission)?;
        proposed.push(ProposedEntry {
            kind,
            value: entry.value.clone(),
            source: entry.source.clone(),
            confidence: entry.confidence,
            first_seen: entry.first_seen,
            last_seen: entry.last_seen,
            expires_at: entry.expires_at,
            allow_broad_prefix: entry.allow_broad_prefix,
        });
    }
    Ok(proposed)
}

fn check_principal(value: &str) -> Result<(), GateError> {
    if value.is_empty() || value.contains('|') || value.len() > 128 {
        return Err(GateError::Principal);
    }
    Ok(())
}

/// Require the log to hold the recorded version, and bring the record up to the
/// latest one.
fn check_published(record: &Path, versions: &FeedVersions) -> Result<(), GateError> {
    let published = store::read_published(record).map_err(|_| GateError::PublishedRecord {
        path: record.to_path_buf(),
    })?;
    if let Some((number, digest)) = &published
        && versions
            .document(*number)
            .is_none_or(|document| document.digest != *digest)
    {
        return Err(GateError::PublishedMissing {
            version: *number,
            path: record.to_path_buf(),
        });
    }
    let Some(latest) = versions.latest() else {
        return Ok(());
    };
    let manifest = latest.manifest();
    if published.is_none_or(|(number, _)| number != manifest.number()) {
        record_published(record, manifest.number(), manifest.digest());
    }
    Ok(())
}

/// Record `number` as the last published version. A failure is logged only: the
/// version is published, and the next start writes the record.
fn record_published(record: &Path, number: u64, digest: &str) {
    if store::write_published(record, number, digest).is_err() {
        tracing::error!(
            version = number,
            path = %record.display(),
            "the published version was not recorded"
        );
    }
}

/// [`map_store`] for opening. A version past `current` that the record names was
/// published, so it must not be reported as unfinished.
fn map_open(error: StoreError, record: &Path) -> GateError {
    let StoreError::StoredVersion {
        version,
        reason: store::UNFINISHED_REASON,
    } = error
    else {
        return map_store(error);
    };
    match store::read_published(record) {
        Ok(Some((number, _))) if number >= version => GateError::StoredVersion {
            version,
            reason: "the record of the last published version names it, but current does not; \
                     restore current",
        },
        Ok(_) => map_store(error),
        Err(_) => GateError::PublishedRecord {
            path: record.to_path_buf(),
        },
    }
}

fn map_store(error: StoreError) -> GateError {
    match error {
        StoreError::StoredVersion { version, reason } => {
            GateError::StoredVersion { version, reason }
        }
        _ => GateError::Store,
    }
}

/// Name the refused entry. Indicator errors echo the value, which must not reach
/// the response or the audit log, so only their rule is kept.
fn refused(place: &str, index: usize, reason: &EntryError) -> GateError {
    let rule = match reason {
        EntryError::Indicator(error) => match error {
            ValidationError::Unparseable { .. } => {
                "indicator cannot be parsed as its kind".to_string()
            }
            ValidationError::Reserved(_) => "indicator is in a reserved range".to_string(),
            ValidationError::Empty => error.to_string(),
        },
        other => other.to_string(),
    };
    GateError::Refused(format!("{place} {index}: {rule}"))
}

fn map_version(error: mecfeedmcp_core::VersionError) -> GateError {
    match error {
        mecfeedmcp_core::VersionError::Admit(AdmitError::Entry { index, reason }) => {
            refused("entry", index, &reason)
        }
        mecfeedmcp_core::VersionError::Admit(AdmitError::Live { index, reason }) => {
            refused("live entry", index, &reason)
        }
        mecfeedmcp_core::VersionError::Restored { index, reason } => {
            refused("restored entry", index, &reason)
        }
        // The remaining admission errors hold only counts.
        mecfeedmcp_core::VersionError::Admit(error) => GateError::Refused(error.to_string()),
        mecfeedmcp_core::VersionError::Digest => GateError::Digest,
        mecfeedmcp_core::VersionError::Stale { .. }
        | mecfeedmcp_core::VersionError::NothingToRollBack
        | mecfeedmcp_core::VersionError::Empty
        | mecfeedmcp_core::VersionError::Chain => GateError::Conflict,
        _ => GateError::Admission,
    }
}

fn map_coordinator(error: CoordinatorError) -> GateError {
    let message = error.message();
    if message.contains("cannot approve their own plan")
        || message.contains("approved by its own owner")
    {
        return GateError::SamePrincipal;
    }
    if message.contains("must be a human") {
        return GateError::NotHuman;
    }
    if message.contains("only the change-set owner")
        || message.contains("only the principal that created")
    {
        return GateError::NotOwner;
    }
    if message.contains("requires approval") || message.contains("waiver requires lab mode") {
        return GateError::NotApproved;
    }
    if message.contains("not awaiting approval") {
        return GateError::NotAwaitingApproval;
    }
    if error.field() == "expected_digest" || message.contains("digest") {
        return GateError::Digest;
    }
    if message.contains("fingerprint")
        || message.contains("no such")
        || message.contains("unknown change set")
        || message.contains("another device")
    {
        return GateError::Conflict;
    }
    GateError::Store
}

/// Parse a tool's indicator kind. Unknown kinds are refused.
pub(crate) fn parse_kind(kind: &str) -> Option<IndicatorKind> {
    match kind {
        "ip" => Some(IndicatorKind::Ip),
        "cidr" => Some(IndicatorKind::Cidr),
        "domain" => Some(IndicatorKind::Domain),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use mecfeedmcp_core::{IndicatorKind, Limits, Proposal, ProposedEntry};

    use super::{FeedPublisher, GateError, Policy};
    use crate::SnapshotKeys;

    const NOW: i64 = 1_700_000_000;
    const WEEK: i64 = 7 * 24 * 60 * 60;

    struct Fixture {
        _dir: tempfile::TempDir,
        snapshots: std::path::PathBuf,
        state: std::path::PathBuf,
        key: std::path::PathBuf,
        public: String,
    }

    fn policy() -> Policy {
        Policy::try_new(
            Vec::new(),
            Vec::new(),
            std::iter::empty::<&str>(),
            Limits::default(),
        )
        .expect("policy")
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("snapshot-signing.key");
        let (public, _) = crate::init_key_file(&key).expect("signing key");
        Fixture {
            snapshots: dir.path().join("snapshots"),
            state: dir.path().join("changeset-state.json"),
            key,
            public,
            _dir: dir,
        }
    }

    fn signing_key(fix: &Fixture) -> mecmcp_audit::signing::SigningKey {
        mecmcp_audit::signing::load_signing_key(&fix.key).expect("load signing key")
    }

    fn assert_signed(fix: &Fixture, version: u64, digest: &str) {
        let path = fix.snapshots.join(format!(
            "versions/{version}/{}",
            mecfeedmcp_core::SIGNATURE_FILE_NAME
        ));
        let file = mecfeedmcp_core::parse_signature_file(&fs::read(path).expect("sig"))
            .expect("parse sig");
        let trusted = mecfeedmcp_core::TrustedKeys::new(vec![
            mecfeedmcp_core::PublicKey::from_base64(&fix.public).expect("public key"),
        ])
        .expect("trusted");
        assert_eq!(trusted.verify(digest, &file), Ok(()));
    }

    fn keys(fix: &Fixture) -> SnapshotKeys {
        SnapshotKeys::new(signing_key(fix), Vec::new()).expect("keys")
    }

    fn try_open(fix: &Fixture, keys: SnapshotKeys) -> Result<FeedPublisher, GateError> {
        FeedPublisher::open(
            &fix.snapshots,
            &fix.state,
            policy(),
            "lab",
            true,
            Duration::from_secs(900),
            keys,
        )
    }

    fn open_error(fix: &Fixture) -> GateError {
        match try_open(fix, keys(fix)) {
            Err(error) => error,
            Ok(_) => panic!("open accepted the store"),
        }
    }

    fn refused(version: u64, reason: &'static str) -> GateError {
        GateError::StoredVersion { version, reason }
    }

    /// Publish one version per value through a lab-mode publisher.
    async fn publish_values(publisher: &FeedPublisher, values: &[&str]) {
        for value in values {
            let plan = publisher
                .plan("alice", one(value), NOW)
                .await
                .expect("plan");
            publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply");
        }
    }

    /// The text goes to the caller and the audit log, so it must not echo input.
    #[tokio::test]
    async fn a_refused_plan_names_the_entry_and_rule_but_never_the_value() {
        let fix = fixture();
        let publisher = try_open(&fix, keys(&fix)).expect("open");
        publish_values(&publisher, &["1.1.1.1", "9.9.9.9"]).await;

        for (value, rule) in [
            ("10.9.8.7", "indicator is in a reserved range"),
            ("not-an-address", "indicator cannot be parsed as its kind"),
            ("9.9.9.9", "indicator is already in the feed"),
        ] {
            let mut proposal = one("8.8.8.8");
            proposal.entries.extend(one(value).entries);
            let refusal = publisher
                .plan("alice", proposal, NOW)
                .await
                .expect_err(value)
                .to_string();
            assert_eq!(
                refusal,
                format!("feed change was not admitted: entry 1: {rule}")
            );
        }

        let empty = publisher
            .plan(
                "alice",
                Proposal {
                    entries: Vec::new(),
                },
                NOW,
            )
            .await
            .expect_err("empty");
        assert_eq!(
            empty.to_string(),
            "feed change was not admitted: change is empty"
        );

        let expired = publisher
            .stage_rollback("alice", 1, 2, NOW + WEEK + 1)
            .await
            .expect_err("expired target");
        assert_eq!(
            expired.to_string(),
            "feed change was not admitted: restored entry 0: expiry is not acceptable"
        );

        drop(publisher);
        let own = Policy::try_new(
            vec!["9.9.9.0/24".parse().expect("net")],
            Vec::new(),
            std::iter::empty::<&str>(),
            Limits::default(),
        )
        .expect("policy");
        let publisher = FeedPublisher::open(
            &fix.snapshots,
            &fix.state,
            own,
            "lab",
            true,
            Duration::from_secs(900),
            keys(&fix),
        )
        .expect("reopen");
        let live = publisher
            .plan("alice", one("8.8.8.8"), NOW)
            .await
            .expect_err("live row");
        assert_eq!(
            live.to_string(),
            "feed change was not admitted: live entry 1: indicator overlaps an operator prefix"
        );
    }

    fn sig_path(fix: &Fixture, version: u64) -> std::path::PathBuf {
        fix.snapshots.join(format!(
            "versions/{version}/{}",
            mecfeedmcp_core::SIGNATURE_FILE_NAME
        ))
    }

    /// Replace version 1 with another valid version 1, digests recomputed.
    fn replace_version_one(fix: &Fixture) {
        let mut other = mecfeedmcp_core::FeedVersions::open(policy());
        other.publish(&one("1.0.0.9"), NOW).expect("publish");
        fs::write(
            fix.snapshots.join("versions/1/snapshot.json"),
            serde_json::to_vec(&other.document(1).expect("document")).expect("serialize"),
        )
        .expect("write");
    }

    #[tokio::test]
    async fn a_changed_latest_version_with_matching_digests_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        replace_version_one(&fix);
        assert_eq!(
            open_error(&fix),
            refused(1, "the signature does not verify")
        );
    }

    #[tokio::test]
    async fn a_changed_older_version_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1", "1.0.0.2"]).await;
        replace_version_one(&fix);
        assert_eq!(
            open_error(&fix).to_string(),
            "stored version 2: the digest does not match; for a store written by an earlier \
             build see \"Upgrading from an earlier build\" in docs/operations.md"
        );
    }

    #[tokio::test]
    async fn a_stored_row_that_is_not_accepted_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let path = fix.snapshots.join("versions/1/snapshot.json");
        let mut document: mecfeedmcp_core::SnapshotDocument =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("document");
        document.entries[0].source = "two words".to_string();
        fs::write(&path, serde_json::to_vec(&document).expect("serialize")).expect("write");
        assert_eq!(open_error(&fix), refused(1, "a row is not accepted"));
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
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1", "1.0.0.2"]).await;
        let path = fix.snapshots.join("versions/2/snapshot.json");
        let document = serde_json::from_slice(&fs::read(&path).expect("read")).expect("document");
        let folded = fold_second_row(document);
        fs::write(&path, serde_json::to_vec(&folded).expect("serialize")).expect("write");
        assert_eq!(open_error(&fix), refused(2, "a row is not accepted"));
    }

    #[tokio::test]
    async fn a_missing_signature_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        fs::remove_file(sig_path(&fix, 1)).expect("remove");
        assert_eq!(open_error(&fix), refused(1, "the signature is missing"));
    }

    #[tokio::test]
    async fn a_malformed_or_oversized_signature_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let mut oversized = fs::read(sig_path(&fix, 1)).expect("read");
        oversized.resize(mecfeedmcp_core::SIGNATURE_FILE_MAX_BYTES + 1, b' ');
        for bytes in [b"not json".to_vec(), oversized] {
            fs::write(sig_path(&fix, 1), bytes).expect("write");
            assert_eq!(open_error(&fix), refused(1, "the signature is malformed"));
        }
    }

    #[tokio::test]
    async fn a_signature_by_an_unknown_key_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let digest = open(&fix, true)
            .latest()
            .expect("lock")
            .expect("latest")
            .digest;
        let (other, _) = mecmcp_audit::signing::generate_keypair();
        let signature = crate::snapshot_key::signature_file(&digest, &other).expect("sign");
        fs::write(sig_path(&fix, 1), signature).expect("write");
        let error = open_error(&fix);
        assert_eq!(
            error.to_string(),
            "stored version 1: the signature names a key that is not trusted; \
             pass its public key with --trusted-snapshot-key"
        );
    }

    #[tokio::test]
    async fn a_signature_of_another_version_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1", "1.0.0.2"]).await;
        fs::copy(sig_path(&fix, 1), sig_path(&fix, 2)).expect("copy");
        assert_eq!(
            open_error(&fix),
            refused(2, "the signature does not verify")
        );
    }

    #[tokio::test]
    async fn a_symlinked_signature_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let real = fix.snapshots.join("real.sig");
        fs::rename(sig_path(&fix, 1), &real).expect("move");
        std::os::unix::fs::symlink(&real, sig_path(&fix, 1)).expect("symlink");
        assert_eq!(
            open_error(&fix),
            refused(1, "the signature is not a readable regular file")
        );
    }

    #[tokio::test]
    async fn a_fifo_signature_is_refused_without_blocking() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        fs::remove_file(sig_path(&fix, 1)).expect("remove");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            sig_path(&fix, 1),
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .expect("mkfifo");
        // On a thread, so an open that waits for a writer fails instead of hanging.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(open_error(&fix));
        });
        let error = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("open blocked on the FIFO");
        assert_eq!(
            error,
            refused(1, "the signature is not a readable regular file")
        );
    }

    const UNUSABLE: &str = "snapshot.json is not readable, too large or not valid";

    fn open_error_within_five_seconds(fix: Fixture) -> GateError {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(open_error(&fix));
        });
        receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("open blocked")
    }

    #[tokio::test]
    async fn an_unusable_snapshot_file_names_its_version() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let path = fix.snapshots.join("versions/1/snapshot.json");
        fs::write(&path, "not json").expect("write");
        assert_eq!(open_error(&fix), refused(1, UNUSABLE));
        fs::File::create(&path)
            .and_then(|file| file.set_len(mecfeedmcp_core::SNAPSHOT_FILE_MAX_BYTES as u64 + 1))
            .expect("sparse file");
        assert_eq!(open_error(&fix), refused(1, UNUSABLE));
    }

    #[tokio::test]
    async fn a_current_file_over_the_size_cap_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let text = format!("1{}", " ".repeat(mecfeedmcp_core::CURRENT_FILE_MAX_BYTES));
        fs::write(fix.snapshots.join("current"), text).expect("write");
        assert_eq!(open_error(&fix), GateError::Store);
    }

    #[tokio::test]
    async fn a_symlinked_snapshot_file_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let path = fix.snapshots.join("versions/1/snapshot.json");
        let moved = fix.snapshots.join("moved.json");
        fs::rename(&path, &moved).expect("move");
        std::os::unix::fs::symlink(&moved, &path).expect("symlink");
        assert_eq!(open_error(&fix), refused(1, UNUSABLE));
    }

    #[tokio::test]
    async fn a_fifo_snapshot_file_is_refused_without_blocking() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let path = fix.snapshots.join("versions/1/snapshot.json");
        fs::remove_file(&path).expect("remove");
        make_fifo(&path);
        assert_eq!(open_error_within_five_seconds(fix), refused(1, UNUSABLE));
    }

    fn make_fifo(path: &std::path::Path) {
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            path,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .expect("mkfifo");
    }

    fn open(fix: &Fixture, lab: bool) -> FeedPublisher {
        FeedPublisher::open(
            &fix.snapshots,
            &fix.state,
            policy(),
            "lab",
            lab,
            Duration::from_secs(900),
            keys(fix),
        )
        .expect("open")
    }

    fn one(value: &str) -> Proposal {
        Proposal {
            entries: vec![ProposedEntry {
                kind: IndicatorKind::Ip,
                value: value.to_string(),
                source: "lab".to_string(),
                confidence: 50,
                first_seen: NOW,
                last_seen: NOW,
                expires_at: Some(NOW + WEEK),
                allow_broad_prefix: false,
            }],
        }
    }

    fn attr() -> mecmcp_audit::Attribution {
        mecmcp_audit::Attribution::stdio()
    }

    fn other_digest() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    #[tokio::test]
    async fn approved_apply_reloads_the_same_digest() {
        let fix = fixture();
        let digest = {
            let publisher = open(&fix, false);
            let plan = publisher
                .plan("alice", one("1.0.0.1"), NOW)
                .await
                .expect("plan");
            publisher
                .approve("bob", true, &plan.change_set_id, &plan.digest)
                .await
                .expect("approve");
            let published = publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply");
            assert_eq!(published.digest, plan.snapshot_digest);
            let latest = publisher.latest().expect("lock").expect("latest");
            assert_eq!(latest.digest, published.digest);
            assert_eq!(latest.entries[0].value, "1.0.0.1");
            published.digest
        };
        let publisher = open(&fix, false);
        let latest = publisher.latest().expect("lock").expect("reloaded");
        assert_eq!(latest.digest, digest);
    }

    #[tokio::test]
    async fn allowlisting_a_historical_entry_does_not_block_reopen() {
        let fix = fixture();
        {
            let publisher = open(&fix, false);
            let plan = publisher
                .plan("alice", one("1.0.0.1"), NOW)
                .await
                .expect("plan");
            publisher
                .approve("bob", true, &plan.change_set_id, &plan.digest)
                .await
                .expect("approve");
            publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply");
        }
        let allowlisting = Policy::try_new(
            Vec::new(),
            vec!["1.0.0.0/24".parse().expect("cidr")],
            std::iter::empty::<&str>(),
            Limits::default(),
        )
        .expect("policy");
        let publisher = FeedPublisher::open(
            &fix.snapshots,
            &fix.state,
            allowlisting,
            "lab",
            false,
            Duration::from_secs(900),
            keys(&fix),
        )
        .expect("reopen");
        assert!(publisher.latest().expect("lock").is_some());
        publisher
            .plan("alice", one("1.0.0.2"), NOW)
            .await
            .expect_err("operator allowlist still applies to new plans");
    }

    #[tokio::test]
    async fn a_recorded_broad_exception_reopens_under_default_limits() {
        let fix = fixture();
        let permitting = Policy::try_new(
            Vec::new(),
            Vec::new(),
            std::iter::empty::<&str>(),
            Limits {
                permit_explicit_broad: true,
                ..Limits::default()
            },
        )
        .expect("policy");
        {
            let publisher = FeedPublisher::open(
                &fix.snapshots,
                &fix.state,
                permitting,
                "lab",
                false,
                Duration::from_secs(900),
                keys(&fix),
            )
            .expect("open");
            let mut proposal = one("1.0.0.0/16");
            proposal.entries[0].kind = IndicatorKind::Cidr;
            proposal.entries[0].allow_broad_prefix = true;
            let plan = publisher.plan("alice", proposal, NOW).await.expect("plan");
            publisher
                .approve("bob", true, &plan.change_set_id, &plan.digest)
                .await
                .expect("approve");
            publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply");
        }
        let publisher = open(&fix, false);
        assert!(publisher.latest().expect("lock").is_some());
    }

    #[tokio::test]
    async fn apply_without_approval_writes_nothing() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan");
        let err = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect_err("apply");
        assert_eq!(err, GateError::NotApproved);
        assert!(publisher.latest().expect("lock").is_none());
        assert!(!fix.snapshots.join("current").exists());
    }

    #[tokio::test]
    async fn wrong_digest_writes_nothing() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan");
        publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect("approve");
        let err = publisher
            .apply("alice", &attr(), &plan.change_set_id, &other_digest(), NOW)
            .await
            .expect_err("apply");
        assert_eq!(err, GateError::Digest);
        assert!(publisher.latest().expect("lock").is_none());
        assert!(!fix.snapshots.join("current").exists());
    }

    #[tokio::test]
    async fn self_approve_is_refused() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan");
        let err = publisher
            .approve("alice", true, &plan.change_set_id, &plan.digest)
            .await
            .expect_err("approve");
        assert_eq!(err, GateError::SamePrincipal);
        assert!(publisher.latest().expect("lock").is_none());
    }

    #[tokio::test]
    async fn lab_mode_plan_is_approved_and_publishes_without_approve() {
        let fix = fixture();
        let publisher = open(&fix, true);
        let plan = planned(&publisher).await;
        let record = publisher
            .coordinator
            .change_set(&plan.change_set_id, &publisher.device)
            .await
            .expect("record");
        assert_eq!(record.state, mecmcp_changeset::ChangeSetState::Approved);
        assert_eq!(record.approver, None);
        let waiver = record.approval.and_then(|a| a.waived).expect("waiver");
        assert_eq!(waiver.kind, mecmcp_changeset::WaiverKind::LabMode);
        let err = publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect_err("already approved");
        assert_eq!(err, GateError::NotAwaitingApproval);
        let published = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect("apply");
        assert_eq!(published.digest, plan.snapshot_digest);
        assert!(fix.snapshots.join("current").is_file());
    }

    #[tokio::test]
    async fn tampered_snapshot_fails_open() {
        let fix = fixture();
        let digest = {
            let publisher = open(&fix, true);
            let plan = publisher
                .plan("alice", one("1.0.0.1"), NOW)
                .await
                .expect("plan");
            publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply")
                .digest
        };
        let path = fix.snapshots.join("versions/1/snapshot.json");
        let text = fs::read_to_string(&path).expect("snapshot");
        let tampered = text.replacen(&digest, &other_digest(), 1);
        assert_ne!(tampered, text);
        fs::write(&path, tampered).expect("write");
        match FeedPublisher::open(
            &fix.snapshots,
            &fix.state,
            policy(),
            "lab",
            false,
            Duration::from_secs(900),
            keys(&fix),
        ) {
            Err(err) => assert!(matches!(err, GateError::StoredVersion { version: 1, .. })),
            Ok(_) => panic!("open accepted a tampered snapshot"),
        }
    }

    #[tokio::test]
    async fn apply_writes_a_signature_that_verifies() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan");
        publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect("approve");
        let published = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect("apply");
        assert_signed(&fix, 1, &published.digest);
    }

    #[tokio::test]
    async fn reopen_with_a_rotated_key_keeps_the_log() {
        let fix = fixture();
        {
            let publisher = open(&fix, true);
            let plan = publisher
                .plan("alice", one("1.0.0.1"), NOW)
                .await
                .expect("plan");
            publisher
                .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
                .await
                .expect("apply");
        }
        let (rotated, _) = mecmcp_audit::signing::generate_keypair();
        let encoded = mecmcp_audit::signing::encode_signing_key(&rotated);
        let rotated_path = fix.snapshots.with_file_name("rotated.key");
        fs::write(&rotated_path, encoded.as_bytes()).expect("write key");
        fs::set_permissions(&rotated_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let rotated = || mecmcp_audit::signing::load_signing_key(&rotated_path).expect("rotated");
        let alone = || SnapshotKeys::new(rotated(), Vec::new()).expect("keys");
        let with_old = SnapshotKeys::new(
            rotated(),
            vec![mecfeedmcp_core::PublicKey::from_base64(&fix.public).expect("old key")],
        )
        .expect("keys");

        assert!(matches!(
            try_open(&fix, alone()),
            Err(GateError::StoredVersion { version: 1, .. })
        ));
        publish_values(
            &try_open(&fix, with_old).expect("old key trusted"),
            &["1.0.0.2"],
        )
        .await;
        let publisher = try_open(&fix, alone()).expect("old key no longer needed");
        assert_eq!(publisher.history().expect("lock").len(), 2);
    }

    #[test]
    fn a_signature_that_does_not_parse_removes_the_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut versions = mecfeedmcp_core::FeedVersions::open(policy());
        versions.publish(&one("1.0.0.1"), NOW).expect("publish");
        let document = versions.document(1).expect("document");
        assert!(crate::store::write_snapshot_file(dir.path(), &document, b"not json").is_err());
        assert!(!dir.path().join("versions/1").exists());
    }

    #[tokio::test]
    async fn rollback_publishes_the_earlier_rows() {
        let fix = fixture();
        let publisher = open(&fix, true);
        let first = publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan 1");
        publisher
            .apply("alice", &attr(), &first.change_set_id, &first.digest, NOW)
            .await
            .expect("apply 1");
        let second = publisher
            .plan("alice", one("1.0.0.2"), NOW)
            .await
            .expect("plan 2");
        publisher
            .apply("alice", &attr(), &second.change_set_id, &second.digest, NOW)
            .await
            .expect("apply 2");
        let rollback = publisher
            .stage_rollback("alice", 1, 2, NOW)
            .await
            .expect("rollback");
        let published = publisher
            .apply(
                "alice",
                &attr(),
                &rollback.change_set_id,
                &rollback.digest,
                NOW,
            )
            .await
            .expect("apply rollback");
        assert_eq!(published.version, 3);
        assert_signed(&fix, 3, &published.digest);
        let latest = publisher.latest().expect("lock").expect("latest");
        assert_eq!(latest.version, 3);
        assert_eq!(latest.entries.len(), 1);
        assert_eq!(latest.entries[0].value, "1.0.0.1");
        assert_eq!(
            fs::read_to_string(fix.snapshots.join("current"))
                .expect("current")
                .trim(),
            "3"
        );
        drop(publisher);
        let reopened = open(&fix, true);
        assert_eq!(reopened.history().expect("lock").len(), 3);
    }

    async fn planned(publisher: &FeedPublisher) -> super::PlanReceipt {
        publisher
            .plan("alice", one("1.0.0.1"), NOW)
            .await
            .expect("plan")
    }

    #[tokio::test]
    async fn non_human_approve_is_refused_and_writes_nothing() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = planned(&publisher).await;
        let err = publisher
            .approve("bob", false, &plan.change_set_id, &plan.digest)
            .await
            .expect_err("approve");
        assert_eq!(err, GateError::NotHuman);
        let err = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect_err("apply");
        assert_eq!(err, GateError::NotApproved);
        assert!(publisher.latest().expect("lock").is_none());
    }

    #[tokio::test]
    async fn plan_with_lab_mode_off_stays_planned_and_apply_is_refused() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = planned(&publisher).await;
        let record = publisher
            .coordinator
            .change_set(&plan.change_set_id, &publisher.device)
            .await
            .expect("record");
        assert_eq!(record.state, mecmcp_changeset::ChangeSetState::Planned);
        assert!(record.approval.is_none());
        let err = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect_err("apply");
        assert_eq!(err, GateError::NotApproved);
        assert!(publisher.latest().expect("lock").is_none());
    }

    #[tokio::test]
    async fn apply_by_a_non_owner_is_refused() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = planned(&publisher).await;
        publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect("approve");
        let err = publisher
            .apply("mallory", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect_err("apply");
        assert_eq!(err, GateError::NotOwner);
        assert!(publisher.latest().expect("lock").is_none());
    }

    #[tokio::test]
    async fn replayed_apply_is_refused() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let plan = planned(&publisher).await;
        publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect("approve");
        publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect("apply");
        let err = publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect_err("replay");
        assert_eq!(err, GateError::NotApproved);
        assert_eq!(publisher.history().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn inspect_shows_rows_and_diff_without_writing() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let first = planned(&publisher).await;
        publisher
            .approve("bob", true, &first.change_set_id, &first.digest)
            .await
            .expect("approve");
        publisher
            .apply("alice", &attr(), &first.change_set_id, &first.digest, NOW)
            .await
            .expect("apply");
        let second = publisher
            .plan("alice", one("1.0.0.2"), NOW)
            .await
            .expect("plan");
        let view = publisher
            .inspect(&second.change_set_id, NOW)
            .await
            .expect("inspect");
        assert_eq!(view.op, "publish");
        assert_eq!(view.owner, "alice");
        assert_eq!(view.digest, second.digest);
        assert_eq!(view.snapshot_digest, second.snapshot_digest);
        assert_eq!(view.version, 2);
        assert!(view.added.iter().any(|row| row.value == "1.0.0.2"));
        assert!(view.entries.iter().any(|row| row.value == "1.0.0.2"));
        assert_eq!(publisher.history().expect("lock").len(), 1);
        let err = publisher
            .inspect(&"0".repeat(64), NOW)
            .await
            .expect_err("unknown");
        assert_eq!(err, GateError::Conflict);
    }

    #[tokio::test]
    async fn a_default_expiry_is_fixed_when_the_change_is_planned() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let mut proposal = one("1.0.0.1");
        proposal.entries[0].expires_at = None;
        let plan = publisher.plan("alice", proposal, NOW).await.expect("plan");
        let view = publisher
            .inspect(&plan.change_set_id, NOW + 1)
            .await
            .expect("inspect one second later");
        assert_eq!(view.snapshot_digest, plan.snapshot_digest);
        publisher
            .approve("bob", true, &plan.change_set_id, &plan.digest)
            .await
            .expect("approve");
        let published = publisher
            .apply(
                "alice",
                &attr(),
                &plan.change_set_id,
                &plan.digest,
                NOW + 60,
            )
            .await
            .expect("apply one minute later");
        assert_eq!(published.digest, plan.snapshot_digest);
        let latest = publisher.latest().expect("lock").expect("latest");
        assert_eq!(latest.entries[0].expires_at, NOW + WEEK);
    }

    #[tokio::test]
    async fn inspect_refuses_a_plan_whose_snapshot_changed() {
        let fix = fixture();
        let publisher = open(&fix, false);
        let short = Proposal {
            entries: vec![ProposedEntry {
                kind: IndicatorKind::Ip,
                value: "1.0.0.1".to_string(),
                source: "lab".to_string(),
                confidence: 50,
                first_seen: NOW,
                last_seen: NOW,
                expires_at: Some(NOW + 100),
                allow_broad_prefix: false,
            }],
        };
        let first = publisher.plan("alice", short, NOW).await.expect("plan 1");
        publisher
            .approve("bob", true, &first.change_set_id, &first.digest)
            .await
            .expect("approve");
        publisher
            .apply("alice", &attr(), &first.change_set_id, &first.digest, NOW)
            .await
            .expect("apply");
        let second = publisher
            .plan("alice", one("1.0.0.2"), NOW)
            .await
            .expect("plan 2");
        let err = publisher
            .inspect(&second.change_set_id, NOW + 100)
            .await
            .expect_err("stale");
        assert_eq!(err, GateError::Digest);
        assert_eq!(publisher.history().expect("lock").len(), 1);
    }

    fn record_path(fix: &Fixture) -> std::path::PathBuf {
        fix.state.with_file_name("changeset-state.json.published")
    }

    fn record(fix: &Fixture) -> String {
        fs::read_to_string(record_path(fix)).expect("record")
    }

    fn record_line(publisher: &FeedPublisher) -> String {
        let latest = publisher.latest().expect("lock").expect("latest");
        format!("{} {}\n", latest.version, latest.digest)
    }

    fn missing(fix: &Fixture, version: u64) -> String {
        format!(
            "the stored snapshots do not include version {version}, the last one this server \
             published; to start over on purpose, remove {}",
            record_path(fix).display()
        )
    }

    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir_all(to).expect("dir");
        for entry in fs::read_dir(from).expect("list") {
            let entry = entry.expect("entry");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    #[tokio::test]
    async fn each_publish_is_recorded_with_mode_0600() {
        let fix = fixture();
        let publisher = open(&fix, true);
        assert!(!record_path(&fix).exists(), "nothing published yet");
        for value in ["1.0.0.1", "1.0.0.2"] {
            publish_values(&publisher, &[value]).await;
            assert_eq!(record(&fix), record_line(&publisher));
        }
        let mode = fs::metadata(record_path(&fix))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_publish_is_refused_while_the_stored_set_differs() {
        type Change = fn(&Fixture);
        let changes: [(&str, Change); 7] = [
            ("an older version replaced", replace_version_one),
            ("a version unreadable", |fix| {
                fs::write(fix.snapshots.join("versions/2/snapshot.json"), "{").expect("write");
            }),
            ("the newest version gone", |fix| {
                fs::remove_dir_all(fix.snapshots.join("versions/2")).expect("remove");
            }),
            ("an earlier complete set", |fix| {
                fs::remove_dir_all(fix.snapshots.join("versions/2")).expect("remove");
                fs::write(fix.snapshots.join("current"), "1\n").expect("write");
            }),
            ("another version added", |fix| {
                fs::create_dir(fix.snapshots.join("versions/3")).expect("create");
            }),
            ("current gone", |fix| {
                fs::remove_file(fix.snapshots.join("current")).expect("remove");
            }),
            ("everything gone", |fix| {
                fs::remove_dir_all(&fix.snapshots).expect("remove");
            }),
        ];
        for (name, change) in changes {
            let fix = fixture();
            let publisher = open(&fix, true);
            publish_values(&publisher, &["1.0.0.1", "1.0.0.2"]).await;
            let good = fix.snapshots.with_file_name("good");
            copy_dir(&fix.snapshots, &good);
            let plan = publisher
                .plan("alice", one("1.0.0.3"), NOW)
                .await
                .expect("plan");
            let attribution = attr();
            let apply = || {
                publisher.apply(
                    "alice",
                    &attribution,
                    &plan.change_set_id,
                    &plan.digest,
                    NOW,
                )
            };

            change(&fix);
            assert_eq!(apply().await, Err(GateError::StoreChanged), "{name}");
            assert!(
                !fix.snapshots.join("versions/3/snapshot.json").exists(),
                "{name}"
            );
            assert!(record(&fix).starts_with("2 "), "{name}");

            // The change is still approved and publishes once the files are back.
            let _ = fs::remove_dir_all(&fix.snapshots);
            copy_dir(&good, &fix.snapshots);
            assert_eq!(apply().await.expect(name).version, 3, "{name}");
            drop(publisher);
            assert_eq!(open(&fix, true).history().expect("lock").len(), 3, "{name}");
        }
    }

    #[tokio::test]
    async fn a_set_older_than_the_record_is_refused() {
        let fix = fixture();
        let publisher = open(&fix, true);
        publish_values(&publisher, &["1.0.0.1"]).await;
        let older = fix.snapshots.with_file_name("older");
        copy_dir(&fix.snapshots, &older);
        publish_values(&publisher, &["1.0.0.2"]).await;
        drop(publisher);
        fs::remove_dir_all(&fix.snapshots).expect("remove");
        copy_dir(&older, &fix.snapshots);
        assert_eq!(open_error(&fix).to_string(), missing(&fix, 2));
        fs::remove_file(record_path(&fix)).expect("remove");
        let publisher = open(&fix, true);
        assert_eq!(record(&fix), record_line(&publisher));
    }

    #[tokio::test]
    async fn an_emptied_directory_is_refused_while_the_record_remains() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        fs::remove_dir_all(&fix.snapshots).expect("remove");
        assert_eq!(open_error(&fix).to_string(), missing(&fix, 1));
    }

    #[tokio::test]
    async fn a_set_with_another_history_is_refused() {
        for length in [1, 2] {
            let fix = fixture();
            publish_values(&open(&fix, true), &["1.0.0.1"]).await;
            let kept = record(&fix);
            fs::remove_dir_all(&fix.snapshots).expect("remove");
            fs::remove_file(record_path(&fix)).expect("remove");
            publish_values(&open(&fix, true), &["1.0.0.8", "1.0.0.9"][..length]).await;
            fs::write(record_path(&fix), kept).expect("write");
            assert_eq!(open_error(&fix).to_string(), missing(&fix, 1), "{length}");
        }
    }

    #[tokio::test]
    async fn a_first_start_and_an_older_record_are_brought_up_to_date() {
        let fix = fixture();
        let publisher = open(&fix, true);
        publish_values(&publisher, &["1.0.0.1"]).await;
        let first = record(&fix);
        publish_values(&publisher, &["1.0.0.2"]).await;
        let second = record_line(&publisher);
        drop(publisher);
        fs::remove_file(record_path(&fix)).expect("remove");
        drop(open(&fix, true));
        assert_eq!(record(&fix), second);
        fs::write(record_path(&fix), first).expect("write");
        drop(open(&fix, true));
        assert_eq!(record(&fix), second);
    }

    #[tokio::test]
    async fn a_rollback_restarts() {
        let fix = fixture();
        let publisher = open(&fix, true);
        publish_values(&publisher, &["1.0.0.1", "1.0.0.2"]).await;
        let plan = publisher
            .stage_rollback("alice", 1, 2, NOW)
            .await
            .expect("plan");
        publisher
            .apply("alice", &attr(), &plan.change_set_id, &plan.digest, NOW)
            .await
            .expect("apply");
        let line = record_line(&publisher);
        assert!(line.starts_with("3 "), "{line}");
        drop(publisher);
        drop(open(&fix, true));
        assert_eq!(record(&fix), line);
    }

    #[tokio::test]
    async fn an_unusable_record_is_refused() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        let good = record(&fix);
        let path = record_path(&fix);
        let expected = format!(
            "the record of the last published version is not usable: {}",
            path.display()
        );
        for text in [
            "",
            "1\n",
            "1 short\n",
            good.trim_end(),
            &good.replacen('1', "0", 1),
            &format!("{good}{good}"),
        ] {
            fs::write(&path, text).expect("write");
            assert_eq!(open_error(&fix).to_string(), expected, "{text:?}");
        }
        let moved = fix.state.with_file_name("moved");
        fs::write(&moved, &good).expect("write");
        fs::remove_file(&path).expect("remove");
        std::os::unix::fs::symlink(&moved, &path).expect("symlink");
        assert_eq!(open_error(&fix).to_string(), expected);
        fs::remove_file(&path).expect("remove");
        make_fifo(&path);
        assert_eq!(open_error_within_five_seconds(fix).to_string(), expected);
    }

    #[test]
    fn a_publish_stands_when_the_record_cannot_be_written() {
        let logs = mecmcp_audit::testutil::run_with_capture(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let fix = fixture();
                let publisher = open(&fix, true);
                fs::create_dir_all(record_path(&fix).join("occupied")).expect("dir");
                publish_values(&publisher, &["1.0.0.1"]).await;
                assert_eq!(
                    publisher.latest().expect("lock").expect("latest").version,
                    1
                );
            });
        });
        assert!(
            logs.contains("the published version was not recorded"),
            "{logs}"
        );
    }

    const UNFINISHED: &str =
        "its publish did not finish; see \"A publish that did not finish\" in docs/operations.md";

    #[tokio::test]
    async fn a_leftover_current_pointer_does_not_block_a_publish() {
        let fix = fixture();
        let publisher = open(&fix, true);
        fs::write(fix.snapshots.join("current.next"), "7\n").expect("write");
        publish_values(&publisher, &["1.0.0.1"]).await;
        let current = fs::read_to_string(fix.snapshots.join("current")).expect("current");
        assert_eq!(current, "1\n");
    }

    #[tokio::test]
    async fn an_unfinished_publish_is_named_and_can_be_moved_away() {
        for published in [0, 1] {
            let fix = fixture();
            let publisher = open(&fix, true);
            let current = fix.snapshots.join("current");
            let mut kept = None;
            if published == 1 {
                publish_values(&publisher, &["1.0.0.1"]).await;
                kept = Some(record(&fix));
            }
            publish_values(&publisher, &["1.0.0.2"]).await;
            drop(publisher);
            // As left by a stop before the pointer moved.
            match kept {
                Some(line) => {
                    fs::write(&current, "1\n").expect("write");
                    fs::write(record_path(&fix), line).expect("write");
                }
                None => {
                    fs::remove_file(&current).expect("remove");
                    fs::remove_file(record_path(&fix)).expect("remove");
                }
            }
            let version = published + 1;
            let directory = fix.snapshots.join(format!("versions/{version}"));
            assert_eq!(open_error(&fix), refused(version, UNFINISHED));
            fs::remove_file(directory.join("snapshot.json")).expect("remove");
            assert_eq!(open_error(&fix), refused(version, UNFINISHED));
            fs::rename(&directory, fix.snapshots.join("aside")).expect("move");
            drop(open(&fix, true));
        }
    }

    #[tokio::test]
    async fn a_recorded_version_ahead_of_current_is_not_called_unfinished() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1", "1.0.0.2"]).await;
        fs::write(fix.snapshots.join("current"), "1\n").expect("write");
        assert_eq!(
            open_error(&fix),
            refused(
                2,
                "the record of the last published version names it, but current does not; \
                 restore current"
            )
        );
        fs::write(record_path(&fix), "not a record").expect("write");
        assert!(matches!(
            open_error(&fix),
            GateError::PublishedRecord { .. }
        ));
    }

    #[tokio::test]
    async fn a_start_goes_on_when_the_record_cannot_be_written() {
        let fix = fixture();
        publish_values(&open(&fix, true), &["1.0.0.1"]).await;
        fs::remove_file(record_path(&fix)).expect("remove");
        let mut partial = record_path(&fix).into_os_string();
        partial.push(".partial");
        fs::create_dir(&partial).expect("dir");
        drop(open(&fix, true));
        assert!(!record_path(&fix).exists());
    }
}
