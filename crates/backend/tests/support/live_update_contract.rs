use serde::{Deserialize, Serialize};

const SCHEMA: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RootIdentity {
    pub(super) filesystem_uuid: String,
    pub(super) subvolume_uuid: String,
    pub(super) subvolume_id: u64,
    pub(super) subvolume_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootArtifact {
    pub(super) entry_id: String,
    pub(super) entry_sha256: String,
    pub(super) kernel_release: String,
    pub(super) payload_sha256: String,
    pub(super) inputs_sha256: String,
    pub(super) owner_key_sha256: Option<String>,
    pub(super) pcr_policy_key_sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootPair {
    pub(super) boot_volume_partuuid: String,
    pub(super) regular: BootArtifact,
    pub(super) lts: BootArtifact,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum CaptureTime {
    Captured { unix_seconds: i64 },
    ImportedSnapshot { unix_seconds: i64 },
    LegacyRootCreated { unix_seconds: i64 },
    Unavailable {},
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreRecord {
    pub(super) id: String,
    pub(super) sequence: u64,
    pub(super) time: CaptureTime,
    pub(super) source: RootIdentity,
    pub(super) snapshot: RootIdentity,
    pub(super) inventory_sha256: String,
    pub(super) boot: BootPair,
    pub(super) job: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewBinding {
    pub(super) plan_sha256: String,
    pub(super) inventory_sha256: String,
    pub(super) repositories_sha256: String,
    pub(super) pacman_config_sha256: String,
    pub(super) release_epoch: u64,
    pub(super) trust_manifest_sha256: String,
    pub(super) archive_and_removal_set_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootSelection {
    pub(super) default_entry: String,
    pub(super) one_shot_entry: Option<String>,
    pub(super) configuration_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SnapshotReady {
    pub(super) point: RestoreRecord,
    pub(super) safe_selection: BootSelection,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackagesObserved {
    pub(super) inventory_sha256: String,
    pub(super) transaction_log_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Checkpoint {
    Intent {},
    SnapshotVerified {
        saved: Box<SnapshotReady>,
    },
    CommitEntered {
        saved: Box<SnapshotReady>,
    },
    PackagesObserved {
        saved: Box<SnapshotReady>,
        observed: PackagesObserved,
    },
    BootReady {
        saved: Box<SnapshotReady>,
        observed: PackagesObserved,
        boot: Box<BootPair>,
    },
    Published {
        saved: Box<SnapshotReady>,
        observed: PackagesObserved,
        boot: Box<BootPair>,
        selection: BootSelection,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Transaction {
    pub(super) id: String,
    pub(super) origin_boot_id: String,
    pub(super) root: RootIdentity,
    pub(super) review: ReviewBinding,
    pub(super) before: BootSelection,
    pub(super) checkpoint: Checkpoint,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ledger {
    pub(super) schema: u32,
    pub(super) transaction: Transaction,
}

impl Ledger {
    pub(super) fn validates_successor(&self, next: &Self) -> bool {
        if self.schema != SCHEMA || next.schema != SCHEMA {
            return false;
        }
        let Transaction {
            id,
            origin_boot_id,
            root,
            review,
            before,
            checkpoint,
        } = &self.transaction;
        let new = &next.transaction;
        if (
            &new.id,
            &new.origin_boot_id,
            &new.root,
            &new.review,
            &new.before,
        ) != (id, origin_boot_id, root, review, before)
        {
            return false;
        }
        use Checkpoint::*;
        match (checkpoint, &new.checkpoint) {
            (Intent {}, SnapshotVerified { saved }) => {
                &saved.point.source == root
                    && saved.point.snapshot.filesystem_uuid == root.filesystem_uuid
                    && saved.point.snapshot.subvolume_id != root.subvolume_id
                    && saved.point.snapshot.subvolume_uuid != root.subvolume_uuid
                    && &saved.point.job == id
                    && saved.point.inventory_sha256 == review.inventory_sha256
                    && [
                        &saved.point.boot.regular.entry_id,
                        &saved.point.boot.lts.entry_id,
                    ]
                    .contains(&&saved.safe_selection.default_entry)
                    && saved.safe_selection.one_shot_entry.is_none()
            }
            (SnapshotVerified { saved }, CommitEntered { saved: entered })
            | (CommitEntered { saved }, PackagesObserved { saved: entered, .. }) => {
                saved == entered
            }
            (
                PackagesObserved { saved, observed },
                BootReady {
                    saved: next_saved,
                    observed: next_observed,
                    ..
                },
            ) => saved == next_saved && observed == next_observed,
            (
                BootReady {
                    saved,
                    observed,
                    boot,
                },
                Published {
                    saved: next_saved,
                    observed: next_observed,
                    boot: next_boot,
                    selection,
                },
            ) => {
                saved == next_saved
                    && observed == next_observed
                    && boot == next_boot
                    && boot.boot_volume_partuuid == saved.point.boot.boot_volume_partuuid
                    && [&boot.regular.entry_id, &boot.lts.entry_id]
                        .contains(&&selection.default_entry)
                    && selection.one_shot_entry.is_none()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum ActivationScope {
    ApplicationOrService,
    DesktopSession,
    System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum ActivationReason {
    AppProcess,
    ServiceProcess,
    DesktopRuntime,
    SessionLibraries,
    Kernel,
    EarlyBootInputs,
    BootChain,
    BootCriticalProcess,
    HostRestartRecommended,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "boundary", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum ActivationIdentity {
    Process {
        boot_id: String,
        process_start_id: String,
    },
    Session {
        boot_id: String,
        session_id: String,
    },
    Boot {
        boot_id: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Activation {
    pub(super) identity: ActivationIdentity,
    pub(super) reason: ActivationReason,
    pub(super) component: String,
}

impl Activation {
    pub(super) fn scope(&self) -> ActivationScope {
        match self.identity {
            ActivationIdentity::Process { .. } => ActivationScope::ApplicationOrService,
            ActivationIdentity::Session { .. } => ActivationScope::DesktopSession,
            ActivationIdentity::Boot { .. } => ActivationScope::System,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Refusal {
    Busy,
    Network,
    Mirror,
    Signature,
    TrustExpired,
    Incompatible,
    Space,
    NoSafeRestorePoint,
    Unauthorized,
    UserBootOverride,
    ManualIntervention,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Progress {
    Downloading,
    Verifying,
    SavingRestorePoint,
    Installing,
    Finishing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Bootability {
    Verified,
    NeedsRepair,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Unlock {
    NotEncrypted,
    TpmEligible,
    PassphraseRequired,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackageChange {
    pub(super) name: String,
    pub(super) installed: Option<String>,
    pub(super) candidate: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum UpdateState {
    Idle {},
    Checking {},
    UpToDate {},
    Available {
        review_id: String,
        changes: Vec<PackageChange>,
        download_bytes: u64,
        approval_required: bool,
        predicted_action: Option<ActivationScope>,
    },
    ReviewStale {},
    InProgress {
        job: String,
        progress: Progress,
        external: bool,
        cancel_safe: bool,
    },
    Applied {},
    FailedBeforeWrites {
        reason: Refusal,
        diagnostic_id: String,
        removable_restore_points: Vec<String>,
    },
    Interrupted {
        restore_point: Option<String>,
        diagnostic_id: String,
    },
    BootRepairRequired {
        restore_point: String,
        diagnostic_id: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum AssociatedUpdate {
    Pending,
    Applied,
    Interrupted,
    Imported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestorePoint {
    pub(super) id: String,
    pub(super) sequence: u64,
    pub(super) time: CaptureTime,
    pub(super) reason: RestoreReason,
    pub(super) update: AssociatedUpdate,
    pub(super) changes: Option<Vec<PackageChange>>,
    pub(super) preview: Option<PreviewSelection>,
    pub(super) bootability: Bootability,
    pub(super) regular_unlock: Unlock,
    pub(super) lts_unlock: Unlock,
    pub(super) pinned: bool,
    pub(super) removable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RestoreReason {
    BeforePackageUpdate,
    ImportedLegacy,
    BeforeRestore,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "selection", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum PreviewSelection {
    OneShot {},
    Manual { menu_entry: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Provider {
    Managed {
        restore_points: Vec<RestorePoint>,
        recovery: Bootability,
        previewing: Option<String>,
    },
    PlainPacman {},
    Unavailable {
        reason: Refusal,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Status {
    pub(super) schema: u32,
    pub(super) provider: Provider,
    pub(super) update: UpdateState,
    pub(super) pending_activation: Vec<Activation>,
    pub(super) last_check_unix_seconds: Option<i64>,
    pub(super) last_success_unix_seconds: Option<i64>,
}

impl Status {
    pub(super) fn strongest_action(&self) -> Option<ActivationScope> {
        match self.update {
            UpdateState::BootRepairRequired { .. } | UpdateState::Interrupted { .. } => None,
            _ => self.pending_activation.iter().map(Activation::scope).max(),
        }
    }
}
