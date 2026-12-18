use super::*;
fn work() -> PathBuf {
    PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    )
}
fn protected_temp() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(work())
        .unwrap()
}
const ID: &str = "11111111111111111111111111111111";
#[test]
fn persists_recovery_retry_plan_and_completion() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    let plan = store
        .plan(ID, owner, "recovery-preparation-retry", || {
            Ok(value!({"selection":null,"observation":{"phase":"artifacts"}}))
        })
        .unwrap();
    let sha = plan["plan_sha256"].as_str().unwrap();
    for (state, progress, result) in [
        ("queued", "queued", Value::Null),
        ("running", "validating", Value::Null),
        (
            "completed",
            "completed",
            value!({"status":"recovery-preparation-completed"}),
        ),
    ] {
        store
            .advance(ID, owner, sha, state, progress, result)
            .unwrap();
    }
    assert_eq!(store.status(ID, owner).unwrap()["state"], "completed");
}

#[test]
fn restart_preserves_uncertainty_and_never_queues_the_original_plan_again() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    let planned = store
        .plan(ID, owner, "backup-create", || Ok(value!({"server":"made"})))
        .unwrap();
    let sha = planned["plan_sha256"].as_str().unwrap();
    store
        .advance(ID, owner, sha, "queued", "queued", Value::Null)
        .unwrap();
    drop(store);
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    assert_eq!(store.status(ID, owner).unwrap()["state"], "uncertain");
    assert!(
        store
            .advance(ID, owner, sha, "queued", "queued", Value::Null)
            .is_err()
    );
    assert!(store.status(ID, owner + 1).is_err());
    assert_eq!(
        store
            .plan(ID, owner, "backup-create", || panic!("never replay plan"))
            .unwrap()["state"],
        "uncertain"
    );
}

#[cfg(feature = "update-worker")]
#[test]
fn reconciles_only_the_matching_legacy_tuf_refusal_once() {
    use enzimos_policy::update_apply_record;
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    let boot = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let filesystem = value!("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
    let sha = "c".repeat(64);
    let observed = value!({
        "schema":2, "operation":"update-apply", "boot_id":boot,
        "storage":{"filesystem_uuid":filesystem,"root_subvol":"root","home_subvol":"home",
                   "authority_subvol":"authority","control_subvol":"control"},
        "inventory_sha256":sha,"current_kernels":{"linux":"one","linux-lts":"lts"},
        "target_kernels":{"linux":"two","linux-lts":"lts"},
        "options":"rootflags=subvol=root",
        "authority":{"ownertrust":sha,"pubring.gpg":sha,"gpg.conf":sha,"approved.trust":sha},
        "cohort_sha256":sha,"implementation_sha256":sha,
        "implementation_image":"/usr/lib/enzimos-backend/enzimos-system-backend"
    });
    let planned = store
        .plan(ID, owner, "update-apply", || {
            Ok(value!({
                "schema":1, "operation":"update-apply", "selection":null, "request_id":ID,
                "boot_id":boot,"implementation_sha256":sha,
                "record_sha256":json::fingerprint(&observed)?, "observation":observed
            }))
        })
        .unwrap();
    let digest = planned["plan_sha256"].as_str().unwrap();
    for (state, progress) in [
        ("queued", "queued"),
        ("running", "capturing"),
        ("uncertain", "capturing"),
    ] {
        store
            .advance(ID, owner, digest, state, progress, Value::Null)
            .unwrap();
    }
    let id = format!("api-{ID}");
    let initial = update_apply_record::initial(
        &id,
        &observed,
        &value!({"pid":42,"start_ticks":1,"executable_sha256":sha}),
    )
    .unwrap();
    let resolved = update_apply_record::advance(&initial, "resolved", &Value::Null, None).unwrap();
    let refusal = |reason| {
        update_apply_record::advance(
            &resolved,
            "failed-before-change",
            &value!({"reason":reason}),
            Some("failed-no-change"),
        )
        .unwrap()
    };
    let receipt = refusal("last update source differs from live root");
    let uncertain = store.status(ID, owner).unwrap();
    let mut other = receipt.clone();
    other["id"] = value!("api-99999999999999999999999999999999");
    let mut wrong_plan = receipt.clone();
    wrong_plan["plan"]["inventory_sha256"] = value!("d".repeat(64));
    for unmatched in [
        initial,
        resolved.clone(),
        other,
        wrong_plan,
        refusal("different failure"),
    ] {
        store
            .reconcile_legacy_tuf_receipt(ID, &unmatched, &filesystem)
            .unwrap();
        assert_eq!(store.status(ID, owner).unwrap(), uncertain);
    }
    store
        .reconcile_legacy_tuf_receipt(ID, &receipt, &value!("another filesystem"))
        .unwrap();
    assert_eq!(store.status(ID, owner).unwrap(), uncertain);
    let mut damaged = receipt.clone();
    damaged["journal_sha256"] = value!("d".repeat(64));
    assert!(
        store
            .reconcile_legacy_tuf_receipt(ID, &damaged, &filesystem)
            .is_err()
    );
    assert_eq!(store.status(ID, owner).unwrap(), uncertain);

    let next = legacy_tuf::resolved(&uncertain, &receipt, &filesystem)
        .unwrap()
        .unwrap();
    assert!(store.publish(ID, next.clone()).is_err());
    store
        .reconcile_legacy_tuf_receipt(ID, &receipt, &filesystem)
        .unwrap();
    assert_eq!(store.status(ID, owner).unwrap(), next);
    assert_eq!(next["result"]["status"], "failed-no-change");
    let identity = store.epochs[ID].identity;
    store
        .reconcile_legacy_tuf_receipt(ID, &receipt, &filesystem)
        .unwrap();
    assert_eq!(store.epochs[ID].identity, identity);
    assert!(
        store
            .advance(ID, owner, digest, "queued", "queued", Value::Null)
            .is_err()
    );
}

#[test]
fn settles_an_interrupted_rolling_update_once_with_its_known_outcome() {
    use enzimos_policy::update_interruption::Settled;
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    let observation = value!({
        "schema":1,"source":"rolling","boot_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "rolling_review":{"status":"available","sha256":"c".repeat(64)},
        "storage":{"root_subvol":"enzimos-root"}
    });
    let plan = |observation: Value| {
        move || {
            Ok(
                value!({"schema":1,"operation":"update-apply","selection":null,
            "request_id":ID,"observation":observation}),
            )
        }
    };
    let planned = store
        .plan(ID, owner, "update-apply", plan(observation))
        .unwrap();
    let digest = planned["plan_sha256"].as_str().unwrap().to_owned();
    assert!(!store.update_in_progress().unwrap());
    // A planned or running job is not settled: only one that stopped is.
    store
        .settle_interrupted_update(ID, Settled::Stopped)
        .unwrap();
    assert_eq!(store.status(ID, owner).unwrap(), planned);
    for (state, progress) in [
        ("queued", "queued"),
        ("running", "finishing"),
        ("uncertain", "finishing"),
    ] {
        store
            .advance(ID, owner, &digest, state, progress, Value::Null)
            .unwrap();
        assert_eq!(
            store.update_in_progress().unwrap(),
            matches!(state, "queued" | "running")
        );
    }
    let uncertain = store.status(ID, owner).unwrap();
    assert!(interrupted_update::candidate(&uncertain));
    // The ordinary transition never leaves uncertainty.
    let stopped = interrupted_update::resolved(&uncertain, Settled::Stopped)
        .unwrap()
        .unwrap();
    assert!(store.publish(ID, stopped.clone()).is_err());

    store
        .settle_interrupted_update(ID, Settled::Stopped)
        .unwrap();
    let settled = store.status(ID, owner).unwrap();
    assert_eq!(settled, stopped);
    assert_eq!(settled["state"], "completed");
    assert_eq!(settled["result"]["status"], "failed-no-change");
    assert_eq!(settled["result"]["generation"], format!("api-{ID}"));
    // A completed row is history: settling again changes nothing.
    let identity = store.epochs[ID].identity;
    store
        .settle_interrupted_update(ID, Settled::Prepared("prepared-not-rebooted"))
        .unwrap();
    assert_eq!(store.epochs[ID].identity, identity);
    drop(store);
    let store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    assert_eq!(store.status(ID, owner).unwrap(), stopped);

    for status in ["prepared-not-rebooted", "prepared-manual-boot"] {
        let prepared = interrupted_update::resolved(&uncertain, Settled::Prepared(status))
            .unwrap()
            .unwrap();
        assert_eq!(prepared["result"]["status"], status);
        assert_eq!(prepared["result"]["reboot_requested"], false);
    }
    // Other operations and the TUF source keep their own reconciliation.
    let mut tuf = uncertain.clone();
    tuf["plan"]["observation"]["source"] = value!("tuf-cohort");
    let mut backup = uncertain;
    backup["operation"] = value!("backup-create");
    for other in [tuf, backup] {
        assert!(!interrupted_update::candidate(&other));
    }
}

#[test]
fn settles_a_depthcharge_settings_job_with_the_live_restart_result() {
    use enzimos_policy::update_interruption::Settled;
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(temp.path(), owner, || Ok(())).unwrap();
    let planned = store
        .plan(ID, owner, "live-update-apply", || {
            Ok(
                value!({"schema":1,"operation":"live-update-apply","request_id":ID,
            "selection":{"review_sha256":"c".repeat(64)},
            "observation":{"schema":1,"source":"rolling",
                "boot_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "boot_management":"depthcharge-android-v4",
                "rolling_review":{"status":"available","sha256":"c".repeat(64)},
                "storage":{"root_subvol":"enzimos-root"}}}),
            )
        })
        .unwrap();
    let digest = planned["plan_sha256"].as_str().unwrap();
    store
        .advance(ID, owner, digest, "queued", "queued", Value::Null)
        .unwrap();
    assert!(store.update_in_progress().unwrap());
    store
        .advance(ID, owner, digest, "running", "finishing", Value::Null)
        .unwrap();
    store
        .advance(ID, owner, digest, "uncertain", "finishing", Value::Null)
        .unwrap();
    assert!(interrupted_update::candidate(
        &store.status(ID, owner).unwrap()
    ));
    store
        .settle_interrupted_update(ID, Settled::Prepared("prepared-not-rebooted"))
        .unwrap();
    assert_eq!(
        store.status(ID, owner).unwrap()["result"],
        value!({"status":"applied-restart","id":format!("api-{ID}")})
    );
}

fn plant(ledger: &Path, name: &str, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(ledger.join(name));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(ledger.join(name))
        .unwrap()
        .write_all(bytes)
        .unwrap();
}
fn plant_row(ledger: &Path, name: &str, row: &Value) {
    plant(ledger, name, &record::canonical(row).unwrap());
}
fn notes(temp: &tempfile::TempDir) -> Vec<String> {
    let mut names = std::fs::read_dir(temp.path().join(quarantine::FOLDER))
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    names.sort();
    names
}
fn ending(temp: &tempfile::TempDir, suffix: &str) -> usize {
    notes(temp).iter().filter(|n| n.ends_with(suffix)).count()
}
/// A row the retirement reader accepts but this service rejects: a sealed
/// update check whose selection the service no longer reads.
fn foreign_check(owner: u32, id: &str, mention: &str) -> Value {
    let plan = value!({"operation":"live-update-check","selection":{"allow_metered":"yes"},
        "observation":{"boot_id":mention}});
    value!({"schema":3,"request_id":id,"owner_uid":owner,"operation":"live-update-check",
        "state":"completed","progress":"completed","plan_sha256":record::seal(&plan).unwrap(),
        "plan":plan,"result":{"status":"up-to-date"}})
}
const OLD: &str = "22222222222222222222222222222222";
const NEXT: &str = "33333333333333333333333333333333";
const ALIAS: &str = "55555555555555555555555555555555";
/// An ordinary desktop account, as the bus reports the caller.
const USER: u32 = 1000;

#[test]
fn an_invalid_operation_record_is_held_without_stopping_the_ledger() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    let mut old = record::initial(OLD, owner, "backup-create", value!({"server":"made"})).unwrap();
    old["schema"] = value!(2);
    plant_row(&ledger, &format!("{OLD}.json"), &old);

    let mut store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert!(
        store
            .plan(OLD, owner, "backup-create", || panic!("never replay"))
            .is_err()
    );
    store
        .plan(NEXT, owner, "backup-create", || {
            Ok(value!({"server":"made"}))
        })
        .unwrap();
    // The row stays where retirement reads it, with one note beside the ledger.
    assert!(ledger.join(format!("{OLD}.json")).exists());
    assert_eq!(notes(&temp), [format!("operations.{OLD}.held.json")]);
    let report = store.set_aside_records(USER).unwrap();
    assert_eq!(report["records"], value!([]));
    assert_eq!(report["other_records"], 1);
    let report = store.set_aside_records(0).unwrap();
    assert_eq!(report["records"][0]["request_id"], OLD);
    assert_eq!(report["records"][0]["held_in_place"], true);
    assert_eq!(report["records"][0]["reason"], "invalid");
    // An older schema is a shape retirement cannot judge: it refuses.
    let references = store.reference_snapshot(None).unwrap();
    assert!(
        references
            .require_unmentioned(&store, "gen-unrelated")
            .is_err()
    );
    assert!(references.records(&store).is_err());
    drop(references);
    drop(store);

    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert_eq!(store.status(NEXT, owner).unwrap()["state"], "planned");
    assert_eq!(notes(&temp).len(), 1);
    drop(store);

    // A release that reads the row again serves it and drops the note.
    let readable = record::initial(OLD, owner, "backup-create", value!({"server":"made"})).unwrap();
    plant_row(&ledger, &format!("{OLD}.json"), &readable);
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(store.status(OLD, owner).unwrap(), readable);
    assert!(notes(&temp).is_empty());
    // Callers see the refusal by name rather than as an unknown result.
    assert_eq!(
        crate::system_wire::public_failure(&Error("job-record-quarantined".into())),
        "job-record-quarantined"
    );
}

#[test]
fn an_unreadable_in_flight_operation_refuses_only_retirement() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    let mut running =
        record::initial(OLD, owner, "update-apply", value!({"server":"made"})).unwrap();
    running["state"] = value!("running");
    running["progress"] = value!("validating");
    running["worker"] = value!("a field from a later release");
    plant_row(&ledger, &format!("{OLD}.json"), &running);

    let mut store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    // The in-flight row is not turned into another state; it keeps refusing
    // the retirements that read it, while other requests are served.
    assert_eq!(
        std::fs::read(ledger.join(format!("{OLD}.json"))).unwrap(),
        record::canonical(&running).unwrap()
    );
    store
        .plan(NEXT, owner, "backup-create", || {
            Ok(value!({"server":"made"}))
        })
        .unwrap();
    let references = store.reference_snapshot(None).unwrap();
    assert!(
        references
            .require_unmentioned(&store, "gen-unrelated")
            .is_err()
    );
    assert!(references.records(&store).is_err());
    drop(references);

    // Bytes that do not decode protect everything until reviewed.
    drop(store);
    plant(
        &ledger,
        &format!("{OLD}.json"),
        b"{\"schema\":3,\"state\":\"runn",
    );
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    let references = store.reference_snapshot(None).unwrap();
    assert!(
        references
            .require_unmentioned(&store, "gen-unrelated")
            .is_err()
    );
    assert!(references.records(&store).is_err());
    assert_eq!(store.status(NEXT, owner).unwrap()["state"], "planned");
}

#[test]
fn retirement_refuses_held_rows_the_retirement_reader_rejects() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());

    // A row the retirement reader accepts is judged like any other row.
    plant_row(
        &ledger,
        &format!("{OLD}.json"),
        &foreign_check(owner, OLD, "gen-other"),
    );
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert!(store.status(OLD, owner).is_err());
    let references = store.reference_snapshot(None).unwrap();
    references
        .require_unmentioned(&store, "gen-target")
        .unwrap();
    assert!(references.require_unmentioned(&store, "gen-other").is_err());
    assert_eq!(
        references.records(&store).unwrap()[OLD]["state"],
        "completed"
    );
    drop(references);
    drop(store);

    // A cancelled row with a broken seal that names the target, a row stored
    // under another request's name, and an unsafe mode all refuse retirement.
    let mut cancelled = foreign_check(owner, OLD, "gen-target");
    cancelled["state"] = value!("cancelled");
    cancelled["progress"] = value!("validating");
    cancelled["result"] = Value::Null;
    cancelled["plan_sha256"] = value!("0".repeat(64));
    let mismatched = foreign_check(owner, ALIAS, "gen-other");
    for (name, row, mode) in [
        (format!("{OLD}.json"), cancelled, 0o600),
        (format!("{OLD}.json"), mismatched, 0o600),
        (
            format!("{OLD}.json"),
            foreign_check(owner, OLD, "gen-other"),
            0o644,
        ),
    ] {
        use std::os::unix::fs::PermissionsExt;
        plant_row(&ledger, &name, &row);
        std::fs::set_permissions(ledger.join(&name), std::fs::Permissions::from_mode(mode))
            .unwrap();
        let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
        let references = store.reference_snapshot(None).unwrap();
        assert!(
            references
                .require_unmentioned(&store, "gen-target")
                .is_err(),
            "{row}"
        );
        assert!(references.records(&store).is_err(), "{row}");
    }
}

#[test]
fn a_passing_read_error_never_sets_a_valid_job_aside() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    let completed = value!({"schema":1,"request_id":NEXT,"owner_uid":owner,
        "operation":"home-history-create","state":"completed","snapshot":3});
    plant_row(&ledger, &format!("{NEXT}.json"), &completed);

    // One failed read is retried.
    READ_FAULTS.with(|n| n.set(1));
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(store.status(NEXT, owner).unwrap(), completed);
    drop(store);
    // A read that keeps failing holds the row in place for this run only.
    READ_FAULTS.with(|n| n.set(100));
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    READ_FAULTS.with(|n| n.set(0));
    assert!(store.status(NEXT, owner).is_err());
    assert!(ledger.join(format!("{NEXT}.json")).exists());
    assert_eq!(ending(&temp, ".record") + ending(&temp, ".fence"), 0);
    drop(store);
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(store.status(NEXT, owner).unwrap(), completed);
}

#[test]
fn an_invalid_record_replaced_before_the_move_stays_in_place() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    plant(&ledger, &format!("{OLD}.json"), b"\x00not json");
    let replacement = value!({"schema":1,"request_id":OLD,"owner_uid":owner,
        "operation":"home-history-create","state":"completed","snapshot":3});
    let target = ledger.join(format!("{OLD}.json"));
    let bytes = record::canonical(&replacement).unwrap();
    let staged = temp.path().join("staged");
    quarantine::BEFORE_MOVE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&staged)
                    .unwrap()
                    .write_all(&bytes)
                    .unwrap();
            }
            std::fs::rename(&staged, &target).unwrap();
        }));
    });
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert!(ledger.join(format!("{OLD}.json")).exists());
    assert_eq!(ending(&temp, ".record"), 0);
    drop(store);
    // The fence written before the move check still refuses the request.
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
}

#[test]
fn renamed_records_fence_the_request_they_name() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    let receipt = |id: &str| {
        value!({"schema":1,"request_id":id,"owner_uid":owner,
            "operation":"home-history-create","state":"completed","snapshot":3})
    };
    // A's receipt saved under a noncanonical name, and under B's name.
    plant_row(&ledger, &format!("{OLD}.json.old"), &receipt(OLD));
    plant_row(&ledger, &format!("{ALIAS}.json"), &receipt(NEXT));
    let prepared = |id: &str| {
        value!({"schema":1,"request_id":id,"owner_uid":owner,
            "operation":"home-history-create","state":"prepared","snapshot":null})
    };
    for restart in [false, true] {
        let mut store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
        for id in [OLD, NEXT, ALIAS] {
            assert_eq!(
                store.publish(id, prepared(id)).unwrap_err().0,
                "job-record-quarantined",
                "{id} after restart {restart}"
            );
        }
    }

    // Backup setup admission is fenced the same way.
    let setup = temp.path().join("backend-backup-setup");
    drop(Store::open_backup(&setup, owner, || Ok(())).unwrap());
    plant(
        &setup,
        &format!("{ALIAS}.json"),
        format!("{{\"request_id\":\"{OLD}\"}}").as_bytes(),
    );
    for _ in 0..2 {
        let store = Store::open_backup(&setup, owner, || Ok(())).unwrap();
        for id in [OLD, ALIAS] {
            assert_eq!(
                store.optional_status(id, owner).unwrap_err().0,
                "job-record-quarantined"
            );
        }
    }
}

#[test]
fn set_aside_records_are_detailed_only_to_root() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    let row = |id: &str, uid: u32| {
        value!({"schema":1,"request_id":id,"owner_uid":uid,"state":"completed",
            "operation":"/home/someone/private notes","snapshot":3,"extra":"x"})
    };
    plant_row(&ledger, &format!("{OLD}.json"), &row(OLD, USER));
    plant_row(&ledger, &format!("{NEXT}.json"), &row(NEXT, USER + 1));
    plant(
        &ledger,
        &format!("{ID}.json"),
        b"/home/someone/private notes",
    );
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    for caller in [USER, USER + 1] {
        let report = store.set_aside_records(caller).unwrap();
        assert_eq!(report["records"], value!([]), "{report}");
        assert_eq!(report["other_records"], 3, "{report}");
    }
    let report = store.set_aside_records(0).unwrap();
    let records = report["records"].as_array().unwrap();
    assert_eq!(records.len(), 3, "{report}");
    for record in records {
        assert_eq!(record["operation"], Value::Null);
        let mut keys = record
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        assert_eq!(
            keys,
            [
                "held_in_place",
                "ledger",
                "operation",
                "reason",
                "request_id",
                "set_aside_seconds",
                "state"
            ]
        );
    }
    assert!(!report.to_string().contains("/home/"));
}

#[test]
fn fence_lookup_does_not_list_the_quarantine_folder() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    plant(&ledger, &format!("{OLD}.json"), b"not json");
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    let folder = temp.path().join(quarantine::FOLDER);
    for n in 0..4200 {
        plant(&folder, &format!("history.unknown.{n}.json"), b"{}");
    }
    plant(&ledger, &format!("{ID}.json"), b"not json either");
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert_eq!(
        store.status(ID, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert_eq!(store.set_aside_records(owner).unwrap()["complete"], true);
}

#[test]
fn corrupt_and_future_history_records_are_set_aside() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    let completed = value!({"schema":1,"request_id":NEXT,"owner_uid":owner,
        "operation":"home-history-create","state":"completed","snapshot":3});
    let mut future = completed.clone();
    future["request_id"] = value!(OLD);
    future["retention"] = value!("a field from a later release");
    plant_row(&ledger, &format!("{NEXT}.json"), &completed);
    plant_row(&ledger, &format!("{OLD}.json"), &future);
    plant(&ledger, &format!("{ID}.json"), b"\x00not json");
    plant(&ledger, "notes.txt", b"left by hand");

    let mut store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(store.status(NEXT, owner).unwrap(), completed);
    for id in [OLD, ID] {
        assert_eq!(
            store.status(id, owner).unwrap_err().0,
            "job-record-quarantined"
        );
        assert!(!ledger.join(format!("{id}.json")).exists());
        let mut again = completed.clone();
        again["request_id"] = value!(id);
        again["state"] = value!("prepared");
        again["snapshot"] = Value::Null;
        assert_eq!(
            store.publish(id, again).unwrap_err().0,
            "job-record-quarantined"
        );
    }
    assert!(!ledger.join("notes.txt").exists());
    assert_eq!(ending(&temp, ".record"), 3);
    assert_eq!(ending(&temp, ".json"), 3);
    assert_eq!(ending(&temp, ".fence"), 2);
    // The moved bytes are kept unchanged for review.
    let moved = notes(&temp)
        .into_iter()
        .find(|n| n.starts_with(&format!("history.{OLD}.")) && n.ends_with(".record"))
        .unwrap();
    assert_eq!(
        std::fs::read(temp.path().join(quarantine::FOLDER).join(moved)).unwrap(),
        record::canonical(&future).unwrap()
    );
    let report = store.set_aside_records(USER).unwrap();
    assert_eq!(report["records"], value!([]));
    assert_eq!(report["other_records"], 3);
    let report = store.set_aside_records(0).unwrap();
    let records = report["records"].as_array().unwrap();
    assert_eq!(records.len(), 3);
    assert!(
        records
            .iter()
            .all(|note| note["held_in_place"] == false && note["ledger"] == "history")
    );
    drop(store);

    // The fence survives a restart, when the ledger no longer holds the rows.
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert_eq!(notes(&temp).len(), 8);
}

fn running_check(owner: u32, id: &str) -> Value {
    let mut row = foreign_check(owner, id, "gen-other");
    row["state"] = value!("running");
    row["progress"] = value!("validating");
    row["result"] = Value::Null;
    row
}

#[test]
fn only_the_writers_own_temporary_files_are_removed() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    let recovered = ".enzimos-write-recovered.json";
    let bytes = record::canonical(&running_check(owner, OLD)).unwrap();
    plant(&ledger, recovered, &bytes);
    let interrupted = format!(".enzimos-write-{}", "ab".repeat(16));
    plant(&ledger, &interrupted, b"{\"partial\":");

    let mut store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert!(!ledger.join(&interrupted).exists());
    assert_eq!(std::fs::read(ledger.join(recovered)).unwrap(), bytes);
    assert_eq!(
        store.status(OLD, owner).unwrap_err().0,
        "job-record-quarantined"
    );
    assert!(
        store
            .plan(OLD, owner, "live-update-check", || panic!("never replay"))
            .is_err()
    );
    let references = store.reference_snapshot(None).unwrap();
    assert!(
        references
            .require_unmentioned(&store, "gen-unrelated")
            .is_err()
    );
    assert!(references.records(&store).is_err());
}

#[test]
fn a_row_replaced_before_it_is_held_is_not_retirement_evidence() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    plant_row(
        &ledger,
        &format!("{OLD}.json"),
        &foreign_check(owner, OLD, "gen-other"),
    );
    let target = ledger.join(format!("{OLD}.json"));
    let staged = temp.path().join("staged");
    let unfinished = record::canonical(&running_check(owner, OLD)).unwrap();
    BEFORE_HOLD.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&staged)
                    .unwrap()
                    .write_all(&unfinished)
                    .unwrap();
            }
            std::fs::rename(&staged, &target).unwrap();
        }));
    });
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    BEFORE_HOLD.with(|hook| hook.borrow_mut().take());
    let references = store.reference_snapshot(None).unwrap();
    assert!(
        references
            .require_unmentioned(&store, "gen-unrelated")
            .is_err()
    );
    assert!(references.records(&store).is_err());
}

#[test]
fn a_failed_confirmation_read_keeps_the_decoded_request_fenced() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let owner = enzimos_platform::process_identity::effective_uid();
    let ledger = temp.path().join("backend-jobs");
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    plant_row(
        &ledger,
        &format!("{ALIAS}.json"),
        &value!({"schema":1,"request_id":OLD,"owner_uid":owner,
            "operation":"home-history-create","state":"completed","snapshot":3}),
    );
    READS.with(|n| n.set(0));
    FAIL_READ.with(|n| n.set(2));
    let mut store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    FAIL_READ.with(|n| n.set(0));
    let prepared = value!({"schema":1,"request_id":OLD,"owner_uid":owner,
        "operation":"home-history-create","state":"prepared","snapshot":null});
    assert_eq!(
        store.publish(OLD, prepared).unwrap_err().0,
        "job-record-quarantined"
    );
    drop(store);

    let setup = temp.path().join("backend-backup-setup");
    drop(Store::open_backup(&setup, owner, || Ok(())).unwrap());
    plant(
        &setup,
        &format!("{ALIAS}.json"),
        format!("{{\"request_id\":\"{NEXT}\"}}").as_bytes(),
    );
    READS.with(|n| n.set(0));
    FAIL_READ.with(|n| n.set(2));
    let store = Store::open_backup(&setup, owner, || Ok(())).unwrap();
    FAIL_READ.with(|n| n.set(0));
    assert_eq!(
        store.optional_status(NEXT, owner).unwrap_err().0,
        "job-record-quarantined"
    );
}

#[test]
fn a_valid_row_another_record_names_is_held_in_any_order() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-jobs");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_history(&ledger, owner, || Ok(())).unwrap());
    // Members are admitted in name order: the valid row comes first in one
    // pair and second in the other.
    let pairs = [
        (format!("{:032x}", 0x101), format!("{:032x}", 0x201)),
        (format!("{:032x}", 0x302), format!("{:032x}", 0x202)),
    ];
    for (valid, other) in &pairs {
        let row = value!({"schema":1,"request_id":valid,"owner_uid":owner,
            "operation":"home-history-create","state":"prepared","snapshot":null});
        plant_row(&ledger, &format!("{valid}.json"), &row);
        plant(
            &ledger,
            &format!("{other}.json"),
            format!("{{\"request_id\":\"{valid}\"}}").as_bytes(),
        );
    }
    let before = pairs
        .iter()
        .map(|(valid, _)| std::fs::read(ledger.join(format!("{valid}.json"))).unwrap())
        .collect::<Vec<_>>();
    let store = Store::open_history(&ledger, owner, || Ok(())).unwrap();
    for ((valid, _), bytes) in pairs.iter().zip(before) {
        assert_eq!(
            store.status(valid, owner).unwrap_err().0,
            "job-record-quarantined"
        );
        assert_eq!(
            std::fs::read(ledger.join(format!("{valid}.json"))).unwrap(),
            bytes,
            "{valid} was rewritten"
        );
    }
}

#[test]
fn a_rejected_owner_field_never_discloses_a_record() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    // Another account's restore, with only its top-level owner rewritten to
    // the caller; the sealed plan still names the real account.
    let (path, id) = ("/backup-source/home/other/notes.txt", "snap-1");
    let plan = value!({"selection":{"id":id,"snapshot":"a".repeat(64),"path":path},
        "uid":USER + 1,"account":{"uid":USER + 1},
        "filename":record::destination_name(path, id).unwrap()});
    let mut row = record::initial(OLD, USER + 1, "own-file-restore", plan).unwrap();
    row["owner_uid"] = value!(USER);
    plant_row(&ledger, &format!("{OLD}.json"), &row);
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert!(store.status(OLD, USER).is_err());
    let report = store.set_aside_records(USER).unwrap();
    assert_eq!(report["records"], value!([]), "{report}");
    assert_eq!(report["other_records"], 1, "{report}");
}
