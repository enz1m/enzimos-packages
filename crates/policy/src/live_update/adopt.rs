// SPDX-License-Identifier: MIT
//! Switch an installation to live updates: check that it is safe, write the
//! mode marker, then save the first dated restore point of the running system.
//!
//! A fresh installation and an installation that arrived through the earlier
//! staged updater take the same path. Earlier boot entries are left untouched
//! and stay selectable from the startup menu.
use super::{
    CURRENT, LIMIT, LIVE_MARKER, MIB, MODE, Mode, RESTART_FIRST, State, boot, cleanup, clock,
    field, inventory, lock_present, log_identity, mode, pending, restore, retention,
    running_view_retained,
};
use crate::{operation, rolling_update, storage_runtime, subvolume};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{os::fd::AsFd, os::unix::fs::MetadataExt, path::Path};

/// Durable outcome of the switch, kept with the live ledger on control storage.
const ADOPTION: &str = "adoption.json";
/// Room for the restore point's boot files and the next update's, beyond the
/// publisher's own reserve.
const ESP_NEEDED: u64 = 384 * MIB;
const BTRFS_NEEDED: u64 = 2048 * MIB;
const ALPM: &str = "/usr/lib/libalpm.so.16";
/// The managed adapter's exported entry point, present only in the patched library.
const ADAPTER_SYMBOL: &[u8] = b"alpm_enzimos_live_review";

/// Why the switch has not happened yet. `Wait` reasons clear by themselves
/// later in this boot; the others need a restart or the administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Wait(&'static str),
    Hold(&'static str),
}

/// The recorded adoption state for Settings, or `null` before the first attempt.
///
/// # Errors
///
/// Refuses unreadable or invalid local state.
pub fn adoption() -> Result<Value> {
    Ok(State::optional()?
        .map(|state| state.read(ADOPTION, 65536))
        .transpose()?
        .flatten()
        .unwrap_or(Value::Null))
}

fn record(state: &State, body: &Value) -> Result<Value> {
    state.write(ADOPTION, body)?;
    Ok(body.clone())
}

fn adapter_present() -> Result<bool> {
    let path = std::fs::canonicalize(ALPM)?;
    let bytes = files::read(&path, 16 * MIB as usize, Some(0), true)?;
    Ok(bytes
        .windows(ADAPTER_SYMBOL.len())
        .any(|window| window == ADAPTER_SYMBOL))
}

fn space(guard: &storage_runtime::Guard) -> Result<Option<Value>> {
    let root = guard.root_descriptor()?;
    let btrfs = crate::update_resources::available(root)?;
    let esp = files::directory(Path::new("/boot"), Some(0))?;
    let boot = crate::update_resources::available(&esp)?;
    Ok((btrfs < BTRFS_NEEDED || boot < ESP_NEEDED).then(|| {
        value!({"boot_free_bytes":boot,"boot_needed_bytes":ESP_NEEDED,
            "system_free_bytes":btrfs,"system_needed_bytes":BTRFS_NEEDED})
    }))
}

/// Classify a refused precondition by its cause.
fn classify(error: &Error) -> Reason {
    let text = error.0.as_str();
    if text == operation::BUSY {
        Reason::Wait("busy")
    } else if text.contains("recovery image") {
        Reason::Wait("recovery-image")
    } else if text.contains("Limine") {
        Reason::Hold("boot-loader")
    } else if text == crate::rolling_boot::DEFAULT_MISMATCH {
        // A staged update's trial waits for its confirmation in this boot.
        Reason::Wait("boot-selection")
    } else if text.contains("one-time boot") || text.contains("predecessor") {
        Reason::Hold("boot-selection")
    } else {
        Reason::Hold("previous-update-unfinished")
    }
}

fn deferred(state: &State, reason: Reason, detail: Value) -> Result<Value> {
    let (state_name, code) = match reason {
        Reason::Wait(code) => ("waiting", code),
        Reason::Hold(code) => ("deferred", code),
    };
    let body = value!({"schema":1,"state":state_name,"reason":code,"detail":detail,
        "utc_seconds":clock()?,"boot_id":operation::boot_id()?});
    // Repeated waiting attempts in one boot only record the first.
    if state_name == "waiting"
        && let Some(previous) = state.read(ADOPTION, 65536)?
        && previous["state"] == "waiting"
        && previous["reason"] == code
        && previous["boot_id"] == body["boot_id"]
    {
        return Ok(previous);
    }
    record(state, &body)
}

/// Preconditions for leaving the staged updater. Each refusal leaves the
/// installation exactly as it was.
fn eligible(guard: &storage_runtime::Guard) -> Result<std::result::Result<(), (Reason, Value)>> {
    if rolling_update::source()? != rolling_update::Source::Rolling {
        return Ok(Err((Reason::Hold("update-source"), Value::Null)));
    }
    if lock_present()? {
        return Ok(Err((Reason::Wait("package-manager-busy"), Value::Null)));
    }
    let checks = (|| {
        crate::update_apply_pending::entry()?;
        crate::signed_entry::enable::pending_entry()?;
        crate::transition_idle::Snapshot::online()?;
        boot::intent()
    })();
    if let Err(error) = checks {
        return Ok(Err((
            classify(&error),
            value!(enzimos_platform::diagnostic::bounded(&error.0)),
        )));
    }
    if !adapter_present()? {
        return Ok(Err((Reason::Hold("package-manager"), Value::Null)));
    }
    if let Some(detail) = space(guard)? {
        return Ok(Err((Reason::Hold("space"), detail)));
    }
    Ok(Ok(()))
}

pub(crate) fn finish_legacy_retirements(
    guard: &storage_runtime::Guard,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let records = crate::control_registry::read(
        guard,
        "boot-retirements",
        crate::retirement_journal::MAX_RECORDS,
        crate::retirement_journal::validate,
    )?;
    for (id, row) in records.iter() {
        authorize()?;
        if row["phase"] == "complete" {
            continue;
        }
        let review = crate::boot_retirement_continuation::review_locked(guard, lock, id)?;
        crate::boot_retirement_continuation::resume_locked(
            guard,
            lock,
            id,
            json::string(&review["review_sha256"])?,
            &mut || {
                guard.recheck()?;
                lock.recheck()?;
                authorize()
            },
            &mut |_| Ok(()),
        )?;
        eprintln!("live update switch: finished interrupted boot retirement {id}");
    }
    crate::root_retirement_auto::settle_before_update(guard, lock, &mut || {
        guard.recheck()?;
        lock.recheck()?;
        authorize()
    })
}

pub(super) fn boot_retirement_pending() -> Result<bool> {
    let guard = storage_runtime::Guard::observe()?;
    let records = crate::control_registry::read(
        &guard,
        "boot-retirements",
        crate::retirement_journal::MAX_RECORDS,
        crate::retirement_journal::validate,
    )?;
    Ok(records.values().any(|row| row["phase"] != "complete"))
}

fn retain_legacy(guard: &storage_runtime::Guard, lock: &files::Lock) {
    let mut authorize = || {
        guard.recheck()?;
        lock.recheck()
    };
    match crate::generation_retention::retain_locked(guard, lock, &mut authorize) {
        Ok(result) => eprintln!(
            "live update switch: retired {} earlier generations",
            result["retired"].as_array().map_or(0, Vec::len)
        ),
        Err(error) => eprintln!("live update switch: earlier generations kept: {error}"),
    }
    if let Err(error) = crate::root_retirement_auto::retain_locked(guard, lock, &mut authorize) {
        eprintln!("live update switch: earlier roots kept: {error}");
    }
}

fn discard_interrupted(lock: &files::Lock) -> Result<()> {
    if let Some(interrupted) = crate::update_interruption::review_locked(lock)? {
        let discarded =
            crate::update_interruption::discard_locked(lock, &interrupted, &mut || lock.recheck())?;
        eprintln!(
            "live update switch: discarded interrupted update remainder {}",
            discarded.join(" ")
        );
    }
    Ok(())
}

fn write_marker() -> Result<()> {
    let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
    let name = Path::new(MODE)
        .file_name()
        .ok_or_else(|| Error("live mode marker name".into()))?;
    files::atomic_relative_retained(
        &control,
        Path::new(name),
        LIVE_MARKER,
        0o600,
        Some(0),
        false,
        64,
    )?;
    subvolume::sync(control.as_fd())?;
    require(mode()? == Mode::Live, "live mode marker readback differs")
}

/// Switch to live updates once the installation can safely leave the staged
/// updater, then save the first dated restore point. An administrator's
/// request (`authorized`) first discards the remainder of an interrupted
/// staged update, as the staged updater itself did before each update.
///
/// # Errors
///
/// Refuses outside Root or on unreadable state. A busy operation lock is
/// returned as [`operation::BUSY`] so the caller can retry.
pub fn adopt(authorized: bool) -> Result<Value> {
    adopt_inner(authorized, &mut || Ok(()))
}

/// Retry adoption as the backend job identified by `request_id`.
///
/// # Errors
/// Fails when authorization is lost, the job is invalid, or the state is unsafe.
pub fn adopt_reviewed(
    request_id: &str,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    authorize()?;
    let _job = crate::boot_backend_references::OwnUpdate::enter_adoption(request_id)?;
    adopt_inner(true, authorize)
}

fn adopt_inner(authorized: bool, authorize: &mut dyn FnMut() -> Result<()>) -> Result<Value> {
    operation::root_only()?;
    authorize()?;
    if storage_runtime::live_preview() {
        return Ok(value!({"schema":1,"state":"preview"}));
    }
    let done = adoption()?;
    if done["state"] == "complete" && super::enabled()? && !authorized {
        return Ok(done);
    }
    let _recovery = super::space::recovery_lock()?;
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock_for_live_update()?;
    let guard = storage_runtime::Guard::observe()?;
    let state = State::open(true)?;
    let fresh = !super::enabled()?;
    if authorized || fresh {
        if let Err(error) = finish_legacy_retirements(&guard, &lock, authorize) {
            if fresh {
                return deferred(
                    &state,
                    Reason::Hold("previous-update-unfinished"),
                    value!(enzimos_platform::diagnostic::bounded(&error.0)),
                );
            }
            return Err(error);
        }
    }
    if done["state"] == "complete" && !fresh {
        return Ok(done);
    }
    if fresh {
        if authorized && let Err(error) = discard_interrupted(&lock) {
            return deferred(
                &state,
                Reason::Hold("previous-update-unfinished"),
                value!(enzimos_platform::diagnostic::bounded(&error.0)),
            );
        }
        if let Err((reason, detail)) = eligible(&guard)? {
            return deferred(&state, reason, detail);
        }
        if Path::new("/sys/firmware/efi").is_dir() {
            let volume = crate::boot_volume::Volume::observe()?;
            if crate::secure_boot::configured()? {
                crate::secure_loader_refresh::refresh_authorized(&volume, &lock, authorize)?;
            } else {
                let directory = volume.directory(Path::new("EFI/enzimos"))?;
                let leaf = Path::new("select-entry.efi");
                let bytes = files::read(
                    Path::new("/usr/share/enzimos-boot/select-entry.efi"),
                    16 * MIB as usize,
                    Some(0),
                    true,
                )?;
                files::atomic_relative(
                    &directory,
                    leaf,
                    &bytes,
                    files::public_file_mode(&directory)?,
                    Some(0),
                    true,
                    16 * MIB as usize,
                )?;
            }
        }
        // Start with the staged retention rules. After the first dated point,
        // the timer and update admission can use the live rules.
        retain_legacy(&guard, &lock);
        guard.recheck()?;
        lock.recheck()?;
        authorize()?;
        write_marker()?;
    }
    // From here the installation uses live updates. A missing first point
    // only means the next update saves the first one.
    release_own_stale_lock(&state, &guard)?;
    let mut pacman_lock = match crate::pacman_lock::PacmanLock::acquire() {
        Ok(held) => held,
        Err(error) => {
            return record(
                &state,
                &value!({"schema":1,"state":"complete","point":null,"utc_seconds":clock()?,
                "boot_id":operation::boot_id()?,"switched_now":fresh,
                "point_error":enzimos_platform::diagnostic::bounded(&error.0)}),
            );
        }
    };
    // Name the lock this attempt owns before anything else can be cut short.
    let held = std::fs::symlink_metadata(super::LOCK)?;
    record(
        &state,
        &value!({"schema":1,"state":"capturing","boot_id":operation::boot_id()?,
            "utc_seconds":clock()?,"root":guard.backup_root_binding()?["root"],
            "lock":{"device":held.dev(),"inode":held.ino()}}),
    )?;
    let result = (|| {
        if let Some(previous) = state.read(CURRENT, LIMIT)?.filter(pending) {
            require(
                previous["reason"] == "before-live-updates",
                "unfinished managed live update requires review",
            )?;
            abandon(&state, previous, &guard, &lock)?;
        }
        capture(&state, &guard, &lock)
    })();
    // A capture that stopped part way changed no package or default entry.
    // Close it now so the first update does not wait for a repair.
    if result.is_err()
        && let Some(previous) = state
            .read(CURRENT, LIMIT)?
            .filter(|row| pending(row) && row["reason"] == "before-live-updates")
        && let Err(error) = abandon(&state, previous, &guard, &lock)
    {
        eprintln!("live update switch: unfinished first restore point kept: {error}");
    }
    pacman_lock.close()?;
    let body = match result {
        Ok(point) => value!({"schema":1,"state":"complete","point":point,
            "utc_seconds":clock()?,"boot_id":operation::boot_id()?,"switched_now":fresh}),
        Err(error) => value!({"schema":1,"state":"complete","point":null,
            "utc_seconds":clock()?,"boot_id":operation::boot_id()?,"switched_now":fresh,
            "point_error":enzimos_platform::diagnostic::bounded(&error.0)}),
    };
    record(&state, &body)
}

/// Early in boot, close a first capture that an earlier boot left part way:
/// release the Pacman lock it held and abandon its record. It changed no
/// package or default entry, and ordinary services would otherwise see an
/// unfinished package transaction.
///
/// # Errors
///
/// Refuses outside Root, on unreadable state, or when the record no longer
/// matches the running root.
pub fn close_interrupted_switch() -> Result<Value> {
    operation::root_only()?;
    if storage_runtime::live_preview() || crate::graphical_recovery::requested()? {
        return Ok(value!({"schema":1,"closed":false}));
    }
    if crate::boot_management::observe()? == crate::boot_management::Management::Depthcharge {
        require(
            !super::enabled()?,
            "depthcharge cannot close a legacy EFI live-update adoption",
        )?;
        return Ok(value!({"schema":1,"closed":false,"skipped":"depthcharge-android-v4"}));
    }
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock_for_live_update()?;
    crate::rolling_apply::repair_loader_config(&lock)?;
    let guard = storage_runtime::Guard::observe()?;
    super::flatpak::attach(&guard, &lock)?;
    let Some(state) = State::optional()? else {
        return Ok(value!({"schema":1,"closed":false}));
    };
    let held = lock_present()?;
    release_own_stale_lock(&state, &guard)?;
    let boot = operation::boot_id()?;
    let mut closed = held && !lock_present()?;
    if let Some(previous) = state.read(CURRENT, LIMIT)?.filter(|row| {
        pending(row) && row["reason"] == "before-live-updates" && row["boot_id"] != boot
    }) {
        let mut pacman_lock = crate::pacman_lock::PacmanLock::acquire()?;
        let result = abandon(&state, previous, &guard, &lock);
        pacman_lock.close()?;
        result?;
        closed = true;
    }
    Ok(value!({"schema":1,"closed":closed}))
}

/// A first capture cut short in an earlier boot leaves the Pacman lock it
/// created. Its recorded inode proves the owner, which cannot outlive that boot.
/// Btrfs assigns subvolume device numbers per boot, so the owner is matched by
/// the root's identity and the lock's inode within it.
fn release_own_stale_lock(state: &State, guard: &storage_runtime::Guard) -> Result<()> {
    if !lock_present()? {
        return Ok(());
    }
    let boot_id = operation::boot_id()?;
    let root = guard.backup_root_binding()?["root"]["uuid"].clone();
    let owners = [
        state
            .read(ADOPTION, 65536)?
            .filter(|row| row["state"] == "capturing"),
        state
            .read(CURRENT, LIMIT)?
            .filter(|row| pending(row) && row["reason"] == "before-live-updates"),
    ];
    let held = std::fs::symlink_metadata(super::LOCK)?;
    let ours = owners.iter().flatten().any(|owner| {
        owner["boot_id"] != boot_id
            && owner["root"]["uuid"] == root
            && owner["lock"]["inode"] == held.ino()
    });
    if ours && held.is_file() && held.uid() == 0 && held.nlink() == 1 && held.len() == 0 {
        std::fs::remove_file(super::LOCK)?;
    }
    Ok(())
}

/// Close an interrupted first capture. It never changed the default entry or
/// any package, so only its unfinished snapshot and boot files remain.
fn abandon(
    state: &State,
    mut previous: Value,
    guard: &storage_runtime::Guard,
    lock: &files::Lock,
) -> Result<()> {
    require(
        guard.backup_root_binding()?["root"] == previous["root"],
        "running root differs from the interrupted capture",
    )?;
    if previous["bootable"] == true {
        boot::restore_selector(&previous, lock, true)?;
    }
    previous["phase"] = value!("abandoned");
    previous["result"] = value!("failed-before-writes");
    state.write(&format!("{}.json", field(&previous, "id")?), &previous)?;
    state.write(CURRENT, &previous)?;
    let control = field(&guard.configuration, "control_subvol")?.to_owned();
    if previous["bootable"] != true
        && let Err(error) = retention::reclaim_orphans(state, &control, lock)
    {
        eprintln!("managed live update: unfinished restore point kept: {error}");
    }
    Ok(())
}

/// Save and publish a dated restore point of the running root without any
/// package transaction. The default entry stays on the running system.
fn capture(state: &State, guard: &storage_runtime::Guard, lock: &files::Lock) -> Result<String> {
    restore::idle(state)?;
    require(
        !running_view_retained(&storage_runtime::rows()?),
        RESTART_FIRST,
    )?;
    let control = field(&guard.configuration, "control_subvol")?.to_owned();
    retention::resume(state, &control, lock)?;
    let root = guard.root_descriptor()?;
    let binding = guard.backup_root_binding()?;
    crate::update_apply_pending::entry()?;
    crate::signed_entry::enable::pending_entry()?;
    let idle = crate::transition_idle::Snapshot::online()?;
    super::require_layout(guard, 0)?;
    let live = inventory(root)?;
    let held = std::fs::symlink_metadata(super::LOCK)?;
    let id = operation::boot_id()?;
    let timestamp = clock()?;
    let nonce = files::read_kernel(Path::new("/proc/sys/kernel/random/uuid"), 64)?;
    let nonce = std::str::from_utf8(&nonce)
        .map_err(|_| Error("restore point ID encoding".into()))?
        .trim();
    crate::identity::uuid(nonce)?;
    let point = format!("pre-update-{timestamp}-{nonce}");
    let old = json::sha256(&json::canonical(&value!(live))?);
    let mut record = value!({"schema":1,"id":point,"phase":"intent","utc_seconds":timestamp,
        "boot_id":id,"capture_time_source":"system-clock","reason":"before-live-updates",
        "root":binding["root"],"lock":{"device":held.dev(),"inode":held.ino()},
        "pid":std::process::id(),"old_sha256":old,"expected":live,"packages":[],"removals":[],
        "log":log_identity()?,
        "control":{"device":state.dir.metadata()?.dev(),"inode":state.dir.metadata()?.ino()},
        "pending_activation":0,"affected":0,"bootable":false});
    cleanup::superseded_roots(state, &control, lock)?;
    record["boot"] = boot::intent()?;
    if retention::make_room(state, &control, lock, 0)? {
        record["boot"] = boot::intent()?;
    }
    state.write(CURRENT, &record)?;
    subvolume::snapshot(state.dir.as_fd(), root.as_fd(), &point, true)?;
    subvolume::sync(state.dir.as_fd())?;
    let saved = files::directory_relative(&state.dir, Path::new(&point), Some(0))?;
    let (observed, readonly) = subvolume::observe(saved.as_fd(), &point)?;
    require(
        readonly
            && subvolume::containing_identity(saved.as_fd())?["parent_uuid"]
                == binding["root"]["uuid"]
            && inventory(&saved)? == live,
        "restore snapshot differs from the verified live root",
    )?;
    require(
        mount_identity::id(saved.as_fd(), true)? == mount_identity::id(state.dir.as_fd(), true)?,
        "restore snapshot left control storage",
    )?;
    idle.recheck()?;
    guard.recheck()?;
    let captured_lock =
        files::open_relative(&saved, Path::new("var/lib/pacman/db.lck"))?.metadata()?;
    require(
        captured_lock.is_file()
            && captured_lock.uid() == 0
            && captured_lock.nlink() == 1
            && captured_lock.len() == 0
            && captured_lock.ino() == held.ino(),
        "saved Pacman lock differs from the held lock",
    )?;
    record["snapshot_lock_inode"] = value!(captured_lock.ino());
    record["snapshot"] = observed;
    record["phase"] = value!("snapshot-verified");
    state.write(CURRENT, &record)?;
    record["publication"] = boot::publish(&record, &saved, lock)?;
    record["bootable"] = value!(true);
    record["phase"] = value!("boot-ready");
    state.write(CURRENT, &record)?;
    boot::verify(&record)?;
    // Publication only adds entries. The default still names the running system.
    boot::restore_selector(&record, lock, true)?;
    record["phase"] = value!("applied");
    record["result"] = value!("captured");
    record["applied_seconds"] = value!(clock()?);
    state.write(&format!("{point}.json"), &record)?;
    state.write(CURRENT, &record)?;
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_refusals_wait_and_others_hold() {
        assert_eq!(
            classify(&Error(operation::BUSY.into())),
            Reason::Wait("busy")
        );
        assert_eq!(
            classify(&Error("a published recovery image is required".into())),
            Reason::Wait("recovery-image")
        );
        assert_eq!(
            classify(&Error(
                "grouped restore points require Limine 12 or newer".into()
            )),
            Reason::Hold("boot-loader")
        );
        assert_eq!(
            classify(&Error(crate::rolling_boot::DEFAULT_MISMATCH.into())),
            Reason::Wait("boot-selection")
        );
        assert_eq!(
            classify(&Error("unfinished generation publication".into())),
            Reason::Hold("previous-update-unfinished")
        );
    }

    #[test]
    fn the_marker_keeps_the_token_older_recovery_images_accept() {
        assert_eq!(LIVE_MARKER, b"qualification-v1\n");
        assert_eq!(super::super::decode_mode(LIVE_MARKER).unwrap(), Mode::Live);
        assert_eq!(super::super::decode_mode(b"live-v1\n").unwrap(), Mode::Live);
        assert!(super::super::decode_mode(b"live-v1").is_err());
        assert!(super::super::decode_mode(b"").is_err());
    }
}
