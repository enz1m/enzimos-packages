// SPDX-License-Identifier: MIT
//! ESP budget shared by admission and both live boot publications.
use super::{MIB, State, boot, retention};
use crate::{
    boot_volume::Volume, generation_retention, secure_recovery, storage_runtime::Guard,
    update_resources,
};
use enzimos_platform::{Error, Result, files, require};
use std::{
    fs,
    io::ErrorKind,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};

pub(super) const ESP_SPACE: &str = "update-efi-space-insufficient";
const RECOVERY_GROWTH: u64 = 32 * MIB;
const LIVE_GROWTH: u64 = 32 * MIB;
const PUBLISHER: &str = "/usr/lib/enzimos/recovery-env-publish";
const UKI_DIRECTORY: &str = "enzimos/secure-boot";
const RECOVERY_LOCK_DIRECTORY: &str = "/var/lib/enzimos/recovery-env";

pub(super) fn republishes(package: &str) -> bool {
    // Keep in sync with the Install/Upgrade targets in 90-enzimos-recovery-env.hook.
    matches!(
        package,
        "linux"
            | "enzimos-recovery-env"
            | "enzimos-recovery-env-v2"
            | "enzimos-rust-recovery-ui"
            | "enzimos-rust-packages"
            | "enzimos-rust-packages-v2"
            | "enzimos-native-policy"
            | "enzimos-native-policy-v2"
            | "enzimos-rust-updates"
            | "enzimos-desktop-runtime"
            | "enzimos-desktop-runtime-v2"
    )
}

pub(super) fn recovery_reserve<'a>(
    esp: &Volume,
    packages: impl IntoIterator<Item = &'a str>,
) -> Result<u64> {
    let mut scheduled = false;
    let mut installs_publisher = false;
    for name in packages {
        scheduled |= republishes(name);
        installs_publisher |= matches!(name, "enzimos-recovery-env" | "enzimos-recovery-env-v2");
    }
    // The hook can install its own publisher. The service only runs with the
    // system manager present and on a volume with a loader entries directory.
    if !scheduled
        || !Path::new("/run/systemd/system").is_dir()
        || !esp.path(Path::new("loader/entries"))?.is_dir()
        || !(installs_publisher || Path::new(PUBLISHER).try_exists()?)
    {
        return Ok(0);
    }
    let (_, allocation_unit) = update_resources::capacity(&esp.directory)?;
    let mut directory = secure_recovery::ENVIRONMENT_DIRECTORIES[0];
    for entry in [
        secure_recovery::ENVIRONMENT_ENTRY,
        secure_recovery::ENVIRONMENT_BACKUP,
    ] {
        let path = Path::new("loader/entries").join(entry);
        if let Some(text) = esp.read_optional_config(&path, crate::boot_entries::MAX_TEXT)?
            && let Ok(text) = std::str::from_utf8(&text)
            && let Ok(active) = secure_recovery::environment_directory(text)
        {
            directory = active;
            break;
        }
    }
    let signed = crate::secure_boot::configured()?;
    let mut total = 0u64;
    let mut uki = 0u64;
    for name in secure_recovery::ENVIRONMENT_IMAGES {
        let relative = format!("{directory}/{name}");
        match fs::symlink_metadata(esp.path(Path::new(&relative))?) {
            Ok(metadata) if metadata.is_file() && metadata.len() > 0 => {
                let bytes = allocated(metadata.len(), allocation_unit)?;
                total = add(total, bytes)?;
                if signed && matches!(name, "vmlinuz" | "initrd.img") {
                    uki = add(uki, bytes)?;
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(1792 * MIB),
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(Error("invalid published recovery image member".into())),
        }
    }
    esp.recheck()?;
    add(add(total, uki)?, RECOVERY_GROWTH)
}

pub(super) fn preflight(
    guard: &Guard,
    lock: &files::Lock,
    state: &State,
    review: &serde_json::Value,
) -> Result<u64> {
    let esp = Volume::observe()?;
    clean_uki_staging(&esp, lock)?;
    clean_recovery_staging(&esp, lock)?;
    let packages = enzimos_platform::json::array(&review["packages"])?;
    let recovery = recovery_reserve(&esp, packages.iter().filter_map(|row| row["name"].as_str()))?;
    let stage = boot::Stage::build(guard.root_descriptor()?, true, &mut || lock.recheck())?;
    let core = required(
        stage.required_space(&esp)?,
        0,
        review["predicted"]["action"] == "restart",
    )?;
    if update_resources::available(&esp.directory)? < add(core, recovery)? {
        retire_legacy(guard, lock)?;
        if update_resources::available(&esp.directory)? < add(core, recovery)? {
            room(
                state,
                super::field(&guard.configuration, "control_subvol")?,
                lock,
                core,
                recovery,
            )?;
        }
    }
    esp.recheck()?;
    check_available(&esp, core)?;
    Ok(core)
}

/// Make room for the update itself. Restore points are never retired only to
/// fit a refreshed recovery environment: its publisher skips itself when the
/// boot volume is too small, and the update goes ahead.
fn room(
    state: &State,
    control: &str,
    lock: &files::Lock,
    core: u64,
    recovery: u64,
) -> Result<bool> {
    let retired = retention::make_room(state, control, lock, core)?;
    if recovery > 0
        && update_resources::available(&Volume::observe()?.directory)? < add(core, recovery)?
    {
        eprintln!(
            "managed live update: the recovery environment will not be updated: not enough space on the boot partition"
        );
    }
    Ok(retired)
}

pub(super) fn recheck_review(review: &serde_json::Value) -> Result<()> {
    if let Some(needed) = review["esp_required"].as_u64() {
        check_available(&Volume::observe()?, needed)?;
    }
    Ok(())
}

fn check_available(esp: &Volume, needed: u64) -> Result<()> {
    let free = update_resources::available(&esp.directory)?;
    if free < needed {
        eprintln!("live update ESP budget: available={free} required={needed}");
        explain(free, needed);
    }
    require(free >= needed, ESP_SPACE)
}

/// Say what to do in words, ahead of the stable refusal code.
pub(super) fn explain(free: u64, needed: u64) {
    eprintln!(
        "managed live update: not enough space on the boot partition: {} MiB needed, {} MiB free. \
         Remove older restore points in Settings, or free space on the boot partition, then update again.",
        needed.div_ceil(MIB),
        free / MIB
    );
}

pub(super) fn early_legacy_retention(
    guard: &Guard,
    lock: &files::Lock,
    review: &serde_json::Value,
) -> Result<()> {
    let Some(packages) = review["packages"].as_array() else {
        return Ok(());
    };
    let esp = Volume::observe()?;
    clean_uki_staging(&esp, lock)?;
    clean_recovery_staging(&esp, lock)?;
    let reserve = recovery_reserve(&esp, packages.iter().filter_map(|row| row["name"].as_str()))?;
    // The precise admission check uses freshly built images. At this point
    // only the reviewed activation and installed recovery image are known.
    let boot_estimate = if review["predicted"]["action"] == "restart" {
        384 * MIB
    } else {
        192 * MIB
    };
    if update_resources::available(&esp.directory)? >= add(reserve, boot_estimate)? {
        return Ok(());
    }
    retire_legacy(guard, lock)
}

fn retire_legacy(guard: &Guard, lock: &files::Lock) -> Result<()> {
    crate::recovery_bootstrap::protect_credentials()?;
    let result = generation_retention::retain_locked(guard, lock, &mut || {
        guard.recheck()?;
        lock.recheck()
    })?;
    require(
        result["stopped"].is_null(),
        "legacy boot retirement needs review before updating",
    )
}

fn uki_staging_name(name: &str) -> bool {
    name.strip_suffix(".efi.new")
        .or_else(|| name.strip_suffix(".efi.signed-new"))
        .is_some_and(|digest| crate::identity::sha(digest).is_ok())
}

fn clean_uki_staging(esp: &Volume, lock: &files::Lock) -> Result<()> {
    let relative = Path::new(UKI_DIRECTORY);
    match fs::symlink_metadata(esp.path(relative)?) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        result => {
            result?;
        }
    }
    let directory = esp.directory(relative)?;
    let names = files::directory_names(&directory, 256)?;
    let mut staging = names
        .iter()
        .filter_map(|name| name.to_str())
        .filter(|name| uki_staging_name(name))
        .peekable();
    if staging.peek().is_none() {
        return Ok(());
    }
    crate::signed_entry::enable::pending_entry()?;
    let texts = boot::reference_texts(esp)?;
    for name in staging {
        let path = format!("{UKI_DIRECTORY}/{name}");
        if !texts
            .values()
            .any(|body| body.to_ascii_lowercase().contains(&path))
        {
            remove_staging(esp, Path::new(&path), lock)?;
        }
    }
    Ok(())
}

/// Exclude a recovery publisher that may have started before Pacman owned
/// the database lock. Never wait here: the publisher may itself be waiting
/// for Pacman or the operation lock.
pub(super) fn recovery_lock() -> Result<Option<fs::File>> {
    let path = Path::new(RECOVERY_LOCK_DIRECTORY);
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        result => {
            result?;
        }
    }
    let directory = files::directory(path, Some(0))?;
    let Some(publisher) = files::optional_relative(&directory, Path::new("lock"))? else {
        return Ok(None);
    };
    let original = publisher.metadata()?;
    require(
        original.is_file()
            && original.uid() == 0
            && original.nlink() == 1
            && original.mode() & 0o022 == 0,
        "unsafe recovery publisher lock",
    )?;
    match publisher.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Err(Error(crate::operation::BUSY.into())),
        Err(fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    let named = files::open_relative(&directory, Path::new("lock"))?;
    require(
        files::identity(&named.metadata()?) == files::identity(&original),
        "recovery publisher lock changed",
    )?;
    Ok(Some(publisher))
}

fn clean_recovery_staging(esp: &Volume, lock: &files::Lock) -> Result<()> {
    let Some(_publisher) = recovery_lock()? else {
        return Ok(());
    };
    let texts = boot::reference_texts(esp)?;
    for path in secure_recovery::ENVIRONMENT_IMAGES
        .map(|name| format!("enzimos/recovery-env/.{name}.new"))
        .into_iter()
        .chain(["loader/entries/enzimos-recovery-env.conf.new".into()])
    {
        if texts
            .values()
            .any(|body| body.to_ascii_lowercase().contains(&path))
        {
            continue;
        }
        remove_staging(esp, Path::new(&path), lock)?;
    }
    Ok(())
}

// These are temporary names owned by idle publishers. There is no final
// entry to retire or file content to authenticate before unlinking them.
pub(super) fn remove_staging(esp: &Volume, relative: &Path, lock: &files::Lock) -> Result<()> {
    let path = esp.path(relative)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        result => {
            result?;
        }
    }
    let parent = esp.directory(
        relative
            .parent()
            .ok_or_else(|| Error("staging parent missing".into()))?,
    )?;
    let leaf = relative
        .file_name()
        .ok_or_else(|| Error("staging name missing".into()))?;
    let file = files::open_relative(&parent, Path::new(leaf))?;
    let initial = file.metadata()?;
    require(
        initial.is_file()
            && initial.uid() == 0
            && initial.nlink() == 1
            && enzimos_platform::mount_identity::id(file.as_fd(), true)? == esp.unique,
        "unsafe ESP staging file",
    )?;
    lock.recheck()?;
    esp.writable()?;
    let pinned = Path::new(&format!("/proc/self/fd/{}", parent.as_raw_fd())).join(leaf);
    let observed = fs::symlink_metadata(&pinned)?;
    require(
        files::identity(&observed) == files::identity(&initial),
        "ESP staging file changed",
    )?;
    fs::remove_file(pinned)?;
    parent.sync_all()?;
    Ok(())
}

pub(super) fn for_capture(
    state: &State,
    control: &str,
    lock: &files::Lock,
    stage: &boot::Stage,
    esp: &Volume,
    recovery: u64,
    changes_boot: bool,
) -> Result<(bool, u64)> {
    let publication = stage.required_space(esp)?;
    let core = required(publication, 0, changes_boot)?;
    let free = update_resources::available(&esp.directory)?;
    eprintln!(
        "live update ESP budget: available={free} restore={publication} recovery={recovery} total={}",
        add(core, recovery)?
    );
    let retired = room(state, control, lock, core, recovery)?;
    // Keep the recovery reserve only when it still fits beside this update.
    let kept = if update_resources::available(&esp.directory)? >= add(core, recovery)? {
        recovery
    } else {
        0
    };
    Ok((retired, kept))
}

fn required(publication: u64, recovery: u64, changes_boot: bool) -> Result<u64> {
    let live = if changes_boot {
        add(publication, LIVE_GROWTH)?
    } else {
        0
    };
    add(add(publication, live)?, recovery)
}

pub(super) fn add(first: u64, second: u64) -> Result<u64> {
    first
        .checked_add(second)
        .ok_or_else(|| Error("live update ESP space overflow".into()))
}

pub(super) fn allocated(bytes: u64, unit: u64) -> Result<u64> {
    require(unit > 0, "invalid ESP allocation unit")?;
    Ok(add(bytes, unit - 1)? / unit * unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp_space_rounds_each_file_to_its_allocation_unit() {
        assert_eq!(allocated(0, 4096).unwrap(), 0);
        assert_eq!(allocated(4096, 4096).unwrap(), 4096);
        assert_eq!(allocated(4097, 4096).unwrap(), 8192);
        assert!(allocated(4, 0).is_err());
        assert!(allocated(u64::MAX, 4096).is_err());
    }

    #[test]
    fn esp_budget_includes_recovery_and_both_boot_publications() {
        assert_eq!(required(100 * MIB, 900 * MIB, false).unwrap(), 1000 * MIB);
        assert_eq!(required(100 * MIB, 900 * MIB, true).unwrap(), 1132 * MIB);
    }

    #[test]
    fn only_content_addressed_uki_temporaries_qualify_for_cleanup() {
        let id = "a".repeat(64);
        assert!(uki_staging_name(&format!("{id}.efi.new")));
        assert!(uki_staging_name(&format!("{id}.efi.signed-new")));
        assert!(!uki_staging_name(&format!("{id}.efi")));
        assert!(!uki_staging_name("recovery.efi.signed-new"));
    }
}
