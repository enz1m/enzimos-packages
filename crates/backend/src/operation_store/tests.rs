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
