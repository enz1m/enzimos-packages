// SPDX-License-Identifier: MIT
//! ESP budget shared by admission and both live boot publications.
use super::{MIB, State, wire::Transaction};
use crate::{boot_volume::Volume, generation_retention, storage_runtime::Guard, update_resources};
use enzimos_platform::{Error, Result, files, require};
use std::{io::ErrorKind, path::Path};

const RECOVERY_IMAGES: [&str; 4] = ["vmlinuz", "initrd.img", "base.sfs", "usr.sfs"];
const MIN_RESERVE: u64 = 128 * MIB;
const RECOVERY_GROWTH: u64 = 32 * MIB;

pub(super) fn republishes(package: &str) -> bool {
    // Keep in sync with the Install/Upgrade targets in 90-enzimos-recovery-env.hook.
    matches!(
        package,
        "linux"
            | "enzimos-recovery-env"
            | "enzimos-rust-recovery-ui"
            | "enzimos-rust-packages"
            | "enzimos-native-policy"
            | "enzimos-rust-updates"
            | "enzimos-desktop-runtime"
    )
}

fn recovery_reserve(esp: &Volume, republish: bool) -> Result<u64> {
    if !republish || !Path::new("/usr/lib/enzimos/recovery-env-publish").try_exists()? {
        return Ok(MIN_RESERVE);
    }
    let mut total = 0u64;
    for name in RECOVERY_IMAGES {
        let relative = format!("enzimos/recovery-env/{name}");
        match std::fs::symlink_metadata(esp.path(Path::new(&relative))?) {
            Ok(metadata) if metadata.is_file() && metadata.len() > 0 => {
                total = add(total, metadata.len())?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(1280 * MIB),
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(Error("invalid published recovery image member".into())),
        }
    }
    esp.recheck()?;
    add(total, RECOVERY_GROWTH)
}

pub(super) fn transaction_reserve(esp: &Volume, transaction: &Transaction) -> Result<u64> {
    recovery_reserve(
        esp,
        transaction.add.iter().any(|row| republishes(&row.name)),
    )
}

pub(super) fn early_legacy_retention(
    guard: &Guard,
    lock: &files::Lock,
    review: &serde_json::Value,
) -> Result<()> {
    let Some(packages) = review["packages"].as_array() else {
        return Ok(());
    };
    if !packages
        .iter()
        .any(|row| row["name"].as_str().is_some_and(republishes))
    {
        return Ok(());
    }
    let esp = Volume::observe()?;
    if update_resources::available(&esp.directory)?
        >= add(recovery_reserve(&esp, true)?, 384 * MIB)?
    {
        return Ok(());
    }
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

pub(super) fn for_capture(
    state: &State,
    control: &str,
    lock: &files::Lock,
    stage: &super::boot::Stage,
    reserve: u64,
    replaces_kernel: bool,
) -> Result<bool> {
    let publication = stage.required_space()?;
    let needed = add(reserve, publication)?;
    let needed = if replaces_kernel {
        add(add(needed, publication)?, RECOVERY_GROWTH)?
    } else {
        needed
    };
    super::retention::make_room(state, control, lock, needed)
}

pub(super) fn add(first: u64, second: u64) -> Result<u64> {
    first
        .checked_add(second)
        .ok_or_else(|| Error("live update ESP space overflow".into()))
}
