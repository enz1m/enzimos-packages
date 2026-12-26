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
fn unused_plans_never_refuse_the_next_one() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    let mut store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    let mut plan = |id: &str, uid| {
        store
            .plan(id, uid, "live-update-check", || {
                Ok(value!({"mode":"managed"}))
            })
            .unwrap();
        store
            .epochs
            .values()
            .filter(|e| e.body["owner_uid"] == uid)
            .count()
    };
    plan(OLD, USER + 1);
    for n in 0..40 {
        assert!(plan(&format!("{n:032x}"), USER) <= PLANS_PER_OWNER);
    }
    // Another caller's plan is left alone.
    assert_eq!(store.status(OLD, USER + 1).unwrap()["state"], "planned");
}

#[test]
fn old_uncertain_jobs_make_room_for_new_ones() {
    let _fork_guard = crate::LOCK_FIXTURE_GUARD.lock().unwrap();
    let temp = protected_temp();
    let ledger = temp.path().join("backend-operations");
    let owner = enzimos_platform::process_identity::effective_uid();
    drop(Store::open_owned(&ledger, owner, || Ok(())).unwrap());
    let uncertain = |n: u32, operation| {
        let id = format!("{n:032x}");
        let mut row = record::initial(&id, USER, operation, value!({"n":n})).unwrap();
        row["state"] = value!("uncertain");
        plant_row(&ledger, &format!("{id}.json"), &row);
    };
    // The oldest row still decides a staged update.
    uncertain(0, "update-apply");
    for n in 1..CAPACITY as u32 {
        uncertain(n, "backup-create");
    }
    let mut store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    store
        .plan(ID, USER, "live-update-check", || {
            Ok(value!({"mode":"managed"}))
        })
        .unwrap();
    let kept = |n: usize| store.epochs.contains_key(&format!("{n:032x}"));
    assert!(kept(0) && !kept(1) && kept(CAPACITY - 1));
    assert_eq!(store.epochs.len(), 1 + RETAINED_UNCERTAIN + 1);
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
        "uid":USER + 1});
    let mut row = record::initial(OLD, USER + 1, "own-file-restore", plan).unwrap();
    row["owner_uid"] = value!(USER);
    plant_row(&ledger, &format!("{OLD}.json"), &row);
    let store = Store::open_owned(&ledger, owner, || Ok(())).unwrap();
    assert!(store.status(OLD, USER).is_err());
    let report = store.set_aside_records(USER).unwrap();
    assert_eq!(report["records"], value!([]), "{report}");
    assert_eq!(report["other_records"], 1, "{report}");
}
