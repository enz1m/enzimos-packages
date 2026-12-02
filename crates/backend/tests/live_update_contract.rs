//! Wire and transition checks for the live update contract.

#[path = "support/live_update_contract.rs"]
mod contract;

use contract::*;
use serde_json::json;

fn root(id: u64) -> RootIdentity {
    RootIdentity {
        filesystem_uuid: "filesystem".into(),
        subvolume_uuid: format!("uuid-{id}"),
        subvolume_id: id,
        subvolume_path: format!("root-{id}"),
    }
}

fn artifact(entry_id: &str) -> BootArtifact {
    BootArtifact {
        entry_id: entry_id.into(),
        entry_sha256: "entry".into(),
        kernel_release: "kernel".into(),
        payload_sha256: "payload".into(),
        inputs_sha256: "inputs".into(),
        owner_key_sha256: Some("owner".into()),
        pcr_policy_key_sha256: Some("pcr".into()),
    }
}

fn boot_pair(prefix: &str) -> BootPair {
    BootPair {
        boot_volume_partuuid: "esp".into(),
        regular: artifact(&format!("{prefix}-regular")),
        lts: artifact(&format!("{prefix}-lts")),
    }
}

fn selection(entry: &str) -> BootSelection {
    BootSelection {
        default_entry: entry.into(),
        one_shot_entry: None,
        configuration_sha256: "configuration".into(),
    }
}

fn intent() -> Ledger {
    Ledger {
        schema: 1,
        transaction: Transaction {
            id: "job".into(),
            origin_boot_id: "boot".into(),
            root: root(256),
            review: ReviewBinding {
                plan_sha256: "plan".into(),
                inventory_sha256: "inventory".into(),
                repositories_sha256: "repositories".into(),
                pacman_config_sha256: "conf".into(),
                release_epoch: 7,
                trust_manifest_sha256: "trust".into(),
                archive_and_removal_set_sha256: "operations".into(),
            },
            before: selection("current-regular"),
            checkpoint: Checkpoint::Intent {},
        },
    }
}

fn ready() -> Box<SnapshotReady> {
    Box::new(SnapshotReady {
        point: RestoreRecord {
            id: "point".into(),
            sequence: 10,
            time: CaptureTime::Unavailable {},
            source: root(256),
            snapshot: root(257),
            inventory_sha256: "inventory".into(),
            boot: boot_pair("safe"),
            job: "job".into(),
        },
        safe_selection: selection("safe-regular"),
    })
}

fn with_checkpoint(ledger: &Ledger, checkpoint: Checkpoint) -> Ledger {
    let mut result = ledger.clone();
    result.transaction.checkpoint = checkpoint;
    result
}

#[test]
fn commit_requires_a_verified_restore_point_and_read_back_default() {
    let intent = intent();
    let mut saved = ready();
    saved.safe_selection.one_shot_entry = Some("foreign".into());
    let refused = with_checkpoint(&intent, Checkpoint::SnapshotVerified { saved });
    assert!(!intent.validates_successor(&refused));

    let saved = ready();
    let entered = with_checkpoint(
        &intent,
        Checkpoint::CommitEntered {
            saved: saved.clone(),
        },
    );
    assert!(!intent.validates_successor(&entered));

    let snapshot = with_checkpoint(&intent, Checkpoint::SnapshotVerified { saved });
    assert!(intent.validates_successor(&snapshot));
    assert!(snapshot.validates_successor(&entered));
    assert!(!entered.validates_successor(&snapshot));
}

#[test]
fn completion_keeps_the_authorized_job_and_verified_boot_material() {
    let intent = intent();
    let saved = ready();
    let observed = PackagesObserved {
        inventory_sha256: "after".into(),
        transaction_log_sha256: "log".into(),
    };
    let observed_step = with_checkpoint(
        &intent,
        Checkpoint::PackagesObserved {
            saved: saved.clone(),
            observed: observed.clone(),
        },
    );
    let boot = Box::new(boot_pair("current"));
    let boot_step = with_checkpoint(
        &intent,
        Checkpoint::BootReady {
            saved: saved.clone(),
            observed: observed.clone(),
            boot: boot.clone(),
        },
    );
    assert!(observed_step.validates_successor(&boot_step));
    let published = with_checkpoint(
        &intent,
        Checkpoint::Published {
            saved,
            observed,
            boot,
            selection: selection("current-lts"),
        },
    );
    assert!(boot_step.validates_successor(&published));
    let mut changed = published.clone();
    changed.transaction.origin_boot_id = "another-boot".into();
    assert!(!boot_step.validates_successor(&changed));
    let mut changed = published.clone();
    if let Checkpoint::Published { boot, .. } = &mut changed.transaction.checkpoint {
        boot.regular.payload_sha256 = "different".into();
    }
    assert!(!boot_step.validates_successor(&changed));
    let serialized = serde_json::to_string(&published).expect("serialize ledger");
    assert_eq!(
        serde_json::from_str::<Ledger>(&serialized).expect("recover ledger"),
        published
    );
}

#[test]
fn dates_and_provider_capabilities_have_distinct_wire_representations() {
    assert!(
        serde_json::from_value::<CaptureTime>(json!({"source": "unavailable", "unix_seconds": 10}))
            .is_err()
    );

    assert_eq!(
        serde_json::to_value(CaptureTime::Unavailable {}).expect("encode time"),
        json!({"source": "unavailable"})
    );
    assert_eq!(
        serde_json::to_value(CaptureTime::LegacyRootCreated { unix_seconds: 10 })
            .expect("encode time"),
        json!({"source": "legacy-root-created", "unix_seconds": 10}),
    );
    assert!(
        serde_json::from_value::<Provider>(json!({"provider":"plain-pacman","restore_points":[]}))
            .is_err()
    );
    assert_eq!(
        serde_json::to_value(Provider::PlainPacman {}).expect("encode provider"),
        json!({"provider":"plain-pacman"})
    );
}

#[test]
fn repair_takes_precedence_without_discarding_activation_evidence() {
    let mut status = Status {
        schema: 1,
        provider: Provider::Managed {
            restore_points: vec![],
            recovery: Bootability::Verified,
            previewing: None,
        },
        update: UpdateState::Applied {},
        pending_activation: vec![
            Activation {
                identity: ActivationIdentity::Boot {
                    boot_id: "current".into(),
                },
                reason: ActivationReason::Kernel,
                component: "linux".into(),
            },
            Activation {
                identity: ActivationIdentity::Session {
                    boot_id: "current".into(),
                    session_id: "session".into(),
                },
                reason: ActivationReason::DesktopRuntime,
                component: "desktop".into(),
            },
        ],
        last_check_unix_seconds: None,
        last_success_unix_seconds: Some(20),
    };
    assert_eq!(status.strongest_action(), Some(ActivationScope::System));
    status.update = UpdateState::BootRepairRequired {
        restore_point: "safe".into(),
        diagnostic_id: "job".into(),
    };
    assert_eq!(status.strongest_action(), None);
    assert_eq!(status.pending_activation.len(), 2);
}
