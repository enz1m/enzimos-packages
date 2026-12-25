// SPDX-License-Identifier: MIT
//! Boot-time continuation after Pacman completed and its result was verified.
use super::{CURRENT, LIMIT, State, boot, field, inventory_digest, reconcile_locked, restore};
use crate::{operation, storage_runtime, subvolume};
use enzimos_platform::{Result, files, require};
use serde_json::{Value, json};
use std::{os::fd::AsFd, path::Path};

const ATTEMPT: &str = "boot-resume.json";

pub(super) fn prewrite(record: &Value) -> bool {
    matches!(
        record["phase"].as_str(),
        Some("intent" | "snapshot-verified" | "boot-ready" | "boot-selected")
    )
}

/// Complete an observed transaction before boot services need the package lock.
/// A safe UEFI preview may first request one boot of the verified installed entry.
///
/// # Errors
/// Refuses inconsistent transaction, root, or boot evidence.
pub fn resume_at_boot() -> Result<Value> {
    operation::root_only()?;
    if !super::enabled()? || crate::graphical_recovery::requested()? {
        return Ok(Value::Null);
    }
    let lock = operation::lock_for_live_publication()?;
    if !storage_runtime::live_preview() {
        // The last receipt may already be terminal when power was lost.
        crate::pacman_lock::PacmanLock::retire_reconcile(&lock)?;
        if super::lock_present()?
            && let Some(state) = State::optional()?
            && let Some(record) = state.read(CURRENT, LIMIT)?
            && record["phase"] == "applied"
            && record["boot_id"] != operation::boot_id()?
        {
            lock.recheck()?;
            super::release_interrupted_lock(&storage_runtime::Guard::observe()?)?;
        }
    }
    let Some(state) = State::optional()? else {
        return Ok(Value::Null);
    };
    if !storage_runtime::live_preview()
        && let Err(error) = restore::abandon_interrupted(&state, &lock)
    {
        eprintln!("restore transition retained: {error}");
    }
    // An admission cut short before Pacman wrote anything is abandoned by
    // reconcile, which checks that the inventory and Pacman log are unchanged.
    let Some(record) = state.read(CURRENT, LIMIT)?.filter(|record| {
        (prewrite(record) && !storage_runtime::live_preview())
            || matches!(
                record["phase"].as_str(),
                Some("packages-observed" | "live-boot-ready")
            )
    }) else {
        return Ok(Value::Null);
    };
    if record["boot_id"] == operation::boot_id()? {
        return Ok(Value::Null);
    }
    crate::recovery_bootstrap::protect_credentials()?;
    let guard = storage_runtime::Guard::observe()?;
    if !storage_runtime::live_preview() {
        if guard.backup_root_binding()?["root"] != record["root"] {
            return Ok(Value::Null);
        }
        return reconcile_locked(&lock);
    }
    if record["boot"]["uefi"] != true
        || state
            .read(ATTEMPT, LIMIT)?
            .is_some_and(|attempt| attempt["id"] == record["id"])
    {
        return Ok(Value::Null);
    }
    let id = crate::identity::safe_id(field(&record, "id")?)?;
    let (observed, readonly) = subvolume::observe(guard.root_descriptor()?.as_fd(), id)?;
    if !readonly || observed != record["snapshot"] {
        return Ok(Value::Null);
    }
    restore::idle(&state)?;
    let Some((volume, entry)) = boot::resumable_entry(&record)? else {
        return Ok(Value::Null);
    };

    // The preview shares control storage with the installed root. Inspect the
    // real root through the same retained Btrfs top-level view as restore.
    let mut top = storage_runtime::TopMount::open(&guard)?;
    let name = field(&record["root"], "path")?;
    let root = files::directory_relative(top.directory()?, Path::new(name), Some(0))?;
    let (observed, readonly) = subvolume::observe(root.as_fd(), name)?;
    require(
        !readonly
            && observed == record["root"]
            && inventory_digest(&root)? == record["actual_sha256"],
        "installed root inventory changed since the verified transaction",
    )?;
    if record["runtime_repair"].is_array() {
        require(
            super::runtime_repair::verify(&root)? == json!([]),
            "unverified runtime in interrupted repair",
        )?;
    }
    drop(root);
    top.close()?;
    guard.recheck()?;
    lock.recheck()?;
    // Record the attempt first, so a failed boot returns to the preview
    // without automatically retrying the same entry indefinitely.
    state.write(ATTEMPT, &json!({"id": id}))?;
    crate::rolling_boot::arm_entry(&entry, &volume)?;
    // The system bus and logind start after this unit. Queue the target
    // directly with PID 1 so the reboot does not wait for them.
    operation::update_query(
        "/usr/bin/systemctl",
        &["--no-block", "start", "reboot.target"],
        4096,
    )?;
    Ok(json!({"status":"resuming", "id":id, "entry":entry}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_admission_can_be_abandoned_after_interrupt() {
        for phase in ["intent", "snapshot-verified", "boot-ready", "boot-selected"] {
            assert!(prewrite(&json!({"phase":phase})));
        }
        for phase in [
            "commit-entered",
            "repair-required",
            "packages-observed",
            "live-boot-ready",
            "applied",
            "unknown",
        ] {
            assert!(!prewrite(&json!({"phase":phase})));
        }
        assert!(!prewrite(&Value::Null));
    }
}
