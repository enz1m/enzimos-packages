// SPDX-License-Identifier: MIT
//! Restore a dated immutable predecessor through a separately confirmed boot.
use super::{LIMIT, State, boot, field, inventory_digest};
use crate::{kernel_arguments, operation, storage_runtime, subvolume};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    fs::{self, File},
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};

pub(super) const RECEIPT: &str = "restore-transition.json";

pub(super) fn idle(state: &State) -> Result<()> {
    let Some(record) = state.read(RECEIPT, LIMIT)? else {
        return Ok(());
    };
    require(
        matches!(record["phase"].as_str(), Some("confirmed" | "abandoned"))
            || (record["phase"] == "boot-ready"
                && record["returned_boot"] == operation::boot_id()?),
        "unconfirmed restore transition requires review",
    )
}

pub(super) fn abandon_interrupted(state: &State, lock: &files::Lock) -> Result<()> {
    let Some(mut record) = state.read(RECEIPT, LIMIT)? else {
        return Ok(());
    };
    if storage_runtime::live_preview()
        || !matches!(
            record["phase"].as_str(),
            Some("intent" | "cloned" | "boot-ready")
        )
        || (record["phase"] == "boot-ready"
            && (field(&record, "created_boot")? == operation::boot_id()?
                || record["returned_boot"] == operation::boot_id()?))
        || trial_running(state)?
    {
        return Ok(());
    }
    let guard = storage_runtime::Guard::observe()?;
    let binding = guard.backup_root_binding()?;
    let running = field(&binding["root"], "path")?;
    let saved = &record["boot"];
    if running == field(&record, "id")? {
        return Ok(());
    }
    if let Some(original) = record.get("original") {
        require(original == running, "restore origin changed")?;
    } else if let Some(options) = saved["options"].as_str() {
        require(
            crate::boot_options::subvolume_from_options(options)? == running,
            "restore origin changed",
        )?;
    }
    // The selected entry and default must still boot this root. An armed
    // one-shot or a partially promoted clone must keep its confirmation gate.
    let observed = if let Some(update) = state.read(super::CURRENT, LIMIT)?.filter(super::pending) {
        require(
            binding["root"] == update["root"]
                && record["interrupted"] == json::fingerprint(&update)?,
            "interrupted update changed during restore",
        )?;
        boot::restore_from_safe_default(&update)?
    } else {
        let intent = boot::restore_intent()?;
        require(
            crate::boot_options::subvolume_from_options(field(&intent, "options")?)? == running,
            "restore boot root changed",
        )?;
        intent
    };
    require(
        observed["uuid"] == saved["uuid"] && observed["uefi"] == saved["uefi"],
        "restore boot selection changed",
    )?;
    guard.recheck()?;
    lock.recheck()?;
    // A menu entry may already refer to the clone or its source payloads.
    if record["phase"] == "boot-ready" {
        // The user can still select this trial from the menu on a later boot.
        record["returned_boot"] = value!(operation::boot_id()?);
    } else {
        record["phase"] = value!("abandoned");
    }
    state.write(RECEIPT, &record)
}

/// Whether this boot is the trial of the unconfirmed restore transition. Its
/// ordinary system services may take the policy lock; package transactions
/// and restore selection still wait for the confirmation.
pub(super) fn trial_running(state: &State) -> Result<bool> {
    let Some(record) = state.read(RECEIPT, LIMIT)? else {
        return Ok(false);
    };
    if record["phase"] != "boot-ready" {
        return Ok(false);
    }
    let id = field(&record, "id")?;
    let command = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    Ok(kernel_arguments::values(
        kernel_arguments::running(&command)?,
        "enzimos.live-restored",
    )
    .contains(&id))
}

pub(super) fn point(state: &State, id: &str) -> Result<(Value, File)> {
    crate::identity::safe_id(id)?;
    let record = state
        .read(&format!("{id}.json"), LIMIT)?
        .ok_or_else(|| Error("restore point not found".into()))?;
    require(
        record["id"] == id && record["bootable"] == true,
        "verified bootable restore point required",
    )?;
    let saved = files::directory_relative(&state.dir, Path::new(id), Some(0))?;
    let (observed, readonly) = subvolume::observe(saved.as_fd(), id)?;
    require(
        readonly
            && observed == record["snapshot"]
            && inventory_digest(&saved)? == record["old_sha256"],
        "restore point snapshot or inventory changed",
    )?;
    Ok((record, saved))
}

pub(super) fn prepare(id: &str) -> Result<Value> {
    operation::root_only()?;
    require(super::enabled()?, "managed live update mode disabled")?;
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock_for_live_update()?;
    crate::update_apply_pending::entry()?;
    crate::signed_entry::enable::pending_entry()?;
    let preview = storage_runtime::live_preview();
    let pacman_lock = if preview {
        None
    } else {
        Some(crate::pacman_lock::PacmanLock::reconcile(&lock)?)
    };
    let guard = storage_runtime::Guard::observe()?;
    let state = State::open(false)?;
    abandon_interrupted(&state, &lock)?;
    super::retention::idle(&state)?;
    let intent = if preview {
        boot::recovery_intent()?
    } else if let Some(record) = state.read(super::CURRENT, LIMIT)?.filter(super::pending) {
        require(
            record["bootable"] == true && guard.backup_root_binding()?["root"] == record["root"],
            "interrupted update has no verified predecessor for the running root",
        )?;
        boot::restore_from_safe_default(&record)?
    } else {
        boot::restore_intent()?
    };
    let mut top = storage_runtime::TopMount::open(&guard)?;
    let result = prepare_clone(
        id,
        &guard.configuration,
        top.path(),
        intent,
        &lock,
        &mut || {
            guard.recheck()?;
            top.recheck()?;
            if let Some(pacman_lock) = &pacman_lock {
                pacman_lock.recheck()?;
            }
            Ok(())
        },
    );
    top.close()?;
    if let Some(mut pacman_lock) = pacman_lock {
        pacman_lock.close()?;
    }
    result
}

/// Let a new restore replace an unconfirmed one, keeping the earlier clone's
/// receipt so that its space and boot files can be removed later.
fn replace_unconfirmed(
    state: &State,
    top: &File,
    intent: &Value,
    lock: &files::Lock,
) -> Result<()> {
    let Some(mut record) = state.read(RECEIPT, LIMIT)? else {
        return Ok(());
    };
    if record["phase"] == "confirmed" {
        return Ok(());
    }
    let id = crate::identity::safe_id(field(&record, "id")?)?.to_owned();
    require(
        id.starts_with("restored-"),
        "unknown restore transition receipt",
    )?;
    if storage_runtime::live_preview() || crate::graphical_recovery::requested()? {
        // The original root is not running here. The recovery intent already
        // refused one-shot and BootNext overrides, so check the default.
        let default = if intent["uefi"] == true {
            crate::loader_default::observed_entry(&crate::boot_volume::Volume::observe()?)?
        } else {
            let menu = crate::boot_entries::menu(field(intent, "before")?)?;
            menu.entries[menu.selected - 1].text.clone()
        };
        require(
            !default.contains(&id) && !trial_running(state)?,
            "unconfirmed restore is still selected",
        )?;
    } else {
        idle(state)?;
    }
    if !record["root"].is_object() {
        // A cut can fall between creating the clone and recording it.
        let Some(clone) = super::retention::optional_directory(top, &id)? else {
            return Ok(());
        };
        record["root"] = subvolume::observe(clone.as_fd(), &id)?.0;
    }
    let name = format!("{id}.json");
    require(
        state
            .read(&name, LIMIT)?
            .is_none_or(|saved| saved["root"] == record["root"]),
        "restore clone receipt changed",
    )?;
    lock.recheck()?;
    state.write(&name, &record)
}

pub(super) fn prepare_clone(
    id: &str,
    configuration: &Value,
    top_path: &Path,
    intent: Value,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    authorize()?;
    let state = State::open(false)?;
    let (point, source) = point(&state, id)?;
    boot::verify(&point)?;
    let top = files::directory(top_path, Some(0))?;
    require(
        crate::filesystem::observe(top.as_fd())?["filesystem_uuid"]
            == configuration["filesystem_uuid"],
        "restore destination belongs to a different filesystem",
    )?;
    replace_unconfirmed(&state, &top, &intent, lock)?;
    let interrupted = state.read(super::CURRENT, LIMIT)?.filter(super::pending);
    let clone = format!("restored-{}", files::random_hex(12)?);
    let mut receipt = value!({"schema":1,"id":clone,"source":id,"created_boot":operation::boot_id()?,
        "phase":"intent","original":configuration["root_subvol"],"boot":intent,"inventory":point["old_sha256"],"interrupted":interrupted.as_ref().map(json::fingerprint).transpose()?});
    state.write(RECEIPT, &receipt)?;
    lock.recheck()?;
    authorize()?;
    subvolume::snapshot(top.as_fd(), source.as_fd(), &clone, false)?;
    let clone_path = top_path.join(&clone);
    let directory = files::directory_relative(&top, Path::new(&clone), Some(0))?;
    let (observed, readonly) = subvolume::observe(directory.as_fd(), &clone)?;
    require(
        !readonly
            && inventory_digest(&directory)? == point["old_sha256"]
            && subvolume::containing_identity(directory.as_fd())?["parent_uuid"]
                == point["snapshot"]["uuid"],
        "restore clone differs from the original point",
    )?;
    receipt["root"] = observed;
    receipt["phase"] = value!("cloned");
    state.write(RECEIPT, &receipt)?;
    let storage = files::read(
        &clone_path.join("etc/enzimos/storage.json"),
        LIMIT,
        Some(0),
        true,
    )?;
    let config = json::decode(&storage, LIMIT)?;
    require(
        config["filesystem_uuid"] == configuration["filesystem_uuid"]
            && config["control_subvol"] == configuration["control_subvol"]
            && config.get("data_subvols") == configuration.get("data_subvols"),
        "restore snapshot storage or control identity changed",
    )?;
    let saved_lock_path = "var/lib/pacman/db.lck";
    let saved_lock = files::open_relative(&directory, Path::new(saved_lock_path))?.metadata()?;
    require(
        saved_lock.is_file()
            && saved_lock.uid() == 0
            && saved_lock.nlink() == 1
            && saved_lock.len() == 0
            && point["snapshot_lock_inode"] == saved_lock.ino(),
        "restore clone did not retain the captured package lock",
    )?;
    authorize()?;
    fs::remove_file(clone_path.join(saved_lock_path))?;
    crate::fallback::normalize(&clone_path, &clone, &config, &directory)?;
    super::flatpak::configure(&clone_path)?;
    // Roll back only the operating system: keep accounts, passwords, network
    // connections, pairings and the machine's identity from the main root.
    let main = top_path.join(json::string(&configuration["root_subvol"])?);
    authorize()?;
    receipt["carried"] = super::carry::forward(&main, &clone_path)?;
    subvolume::sync(directory.as_fd())?;
    drop(directory);
    lock.recheck()?;
    authorize()?;
    receipt["publication"] = boot::publish_clone(&receipt, &point, lock)?;
    receipt["phase"] = value!("boot-ready");
    state.write(RECEIPT, &receipt)?;
    authorize()?;
    let result = boot::try_once(&receipt, "linux", lock)?;
    Ok(value!({"restore":clone,"source":id,"trial":result}))
}

pub(super) fn confirm(id: &str) -> Result<Value> {
    operation::root_only()?;
    require(super::enabled()?, "managed live update mode disabled")?;
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock_for_live_update()?;
    let mut pacman_lock = crate::pacman_lock::PacmanLock::acquire()?;
    let state = State::open(false)?;
    let mut record = state
        .read(RECEIPT, LIMIT)?
        .ok_or_else(|| Error("no pending restore".into()))?;
    require(
        record["phase"] == "boot-ready"
            && record["id"] == id
            && record["created_boot"] != operation::boot_id()?,
        "confirmation requires the requested restored root's first boot",
    )?;
    let guard = storage_runtime::Guard::observe()?;
    let root = guard.root_descriptor()?;
    let (observed, readonly) = subvolume::observe(root.as_fd(), id)?;
    let command = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let command = kernel_arguments::running(&command)?;
    require(
        !readonly
            && observed == record["root"]
            && guard.configuration["root_subvol"] == id
            && inventory_digest(root)? == record["inventory"]
            && kernel_arguments::values(command, "enzimos.live-restored").contains(&id),
        "running root is not the verified restore clone",
    )?;
    let kernel = crate::namespaces::kernel_release()?;
    let flavor = ["linux", "linux-lts"]
        .into_iter()
        .find(|flavor| record["publication"]["kernels"][flavor] == kernel)
        .ok_or_else(|| Error("restored kernel does not match the boot publication".into()))?;
    guard.recheck()?;
    lock.recheck()?;
    pacman_lock.recheck()?;
    let transaction = state.read(super::CURRENT, LIMIT)?;
    let interrupted = transaction.as_ref().filter(|row| super::pending(row));
    let interrupted_hash = interrupted
        .map(json::fingerprint)
        .transpose()?
        .map_or(Value::Null, |v| value!(v));
    let already_recorded = transaction.as_ref().is_some_and(|row| {
        row["phase"] == "restored"
            && row["restored_as"] == id
            && row["interrupted_sha256"] == record["interrupted"]
    });
    require(
        interrupted_hash == record["interrupted"] || already_recorded,
        "interrupted package receipt changed after restore authorization",
    )?;
    boot::promote_clone(&record, flavor, &lock)?;
    if let Some(mut transaction) = interrupted.cloned() {
        transaction["phase"] = value!("restored");
        transaction["result"] = value!("failed-restored");
        transaction["restored_as"] = value!(id);
        transaction["interrupted_sha256"] = interrupted_hash;
        state.write(
            &format!("{}.json", field(&transaction, "id")?),
            &transaction,
        )?;
        state.write(super::CURRENT, &transaction)?;
    }
    record["phase"] = value!("confirmed");
    state.write(&format!("{id}.json"), &record)?;
    state.write(RECEIPT, &record)?;
    pacman_lock.close()?;
    Ok(value!({"status":"restore-confirmed","id":field(&record, "id")?,"kernel":flavor}))
}
