// SPDX-License-Identifier: MIT
//! Effective systemd-boot selection and the retained on-disk fallback.
use crate::{
    boot_entries,
    boot_volume::Volume,
    live_update::install_update,
    operation,
    recovery_activation_runtime::{EFI, GUID},
    recovery_boot,
};
use enzimos_platform::{Error, Result, files, require};
use std::{path::Path, time::Duration};

pub(crate) const CONFIG: &str = "loader/loader.conf";

pub(crate) fn read(volume: &Volume) -> Result<Option<String>> {
    volume
        .read_optional_config(Path::new(CONFIG), boot_entries::MAX_TEXT)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| Error("loader configuration encoding".into()))
        })
        .transpose()
}

pub(crate) fn variable() -> Result<Option<String>> {
    optional_variable("LoaderEntryDefault")
}

pub(crate) fn optional_variable(name: &str) -> Result<Option<String>> {
    raw_variable(name)?
        .map(|id| Ok(entry_id(&id)?.to_owned()))
        .transpose()
}

/// A loader variable as it is. It can also hold a choice such as `@saved` or `auto-windows`.
pub(crate) fn raw_variable(name: &str) -> Result<Option<String>> {
    let path = Path::new(EFI).join(format!("{name}-{GUID}"));
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
        Ok(_) => crate::rolling_boot::variable(name).map(Some),
    }
}

/// Whether a loader choice names exactly one entry.
pub(crate) fn names_entry(id: &str) -> bool {
    entry_id(id).is_ok()
}

/// Remove the persistent firmware default, so `loader.conf` decides.
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
pub(crate) fn clear_variable() -> Result<()> {
    use std::os::fd::AsRawFd;
    let path = Path::new(EFI).join(format!("LoaderEntryDefault-{GUID}"));
    let file = std::fs::File::open(&path)?;
    let mutable: libc::c_long = 0;
    require(
        // SAFETY: FS_IOC_SETFLAGS reads one long from `mutable`, and `file` stays open.
        unsafe { libc::ioctl(file.as_raw_fd(), 0x4008_6602u64 as libc::c_ulong, &mutable) } == 0,
        "firmware default is protected",
    )?;
    std::fs::remove_file(&path)?;
    require(variable()?.is_none(), "firmware default was not cleared")
}

fn entry_id(id: &str) -> Result<&str> {
    crate::identity::safe_id(id)?;
    require(id.ends_with(".conf"), "literal loader entry required")?;
    Ok(id)
}

pub(crate) fn literal(config: &str) -> Result<Option<String>> {
    boot_entries::fields(config, false)?
        .remove("default")
        .map(|id| {
            entry_id(&id)?;
            Ok(id)
        })
        .transpose()
}

pub(crate) fn with_default(config: &str, id: &str) -> Result<String> {
    entry_id(id)?;
    if literal(config)?.is_some() {
        recovery_boot::replace_default(config, "default ", id)
    } else {
        Ok(format!("default {id}\n{config}"))
    }
}

pub(crate) fn effective(config: &str) -> Result<String> {
    if let Some(id) = variable()? {
        with_default(config, &id)
    } else {
        Ok(config.to_owned())
    }
}

pub(crate) fn fallback_entry(volume: &Volume) -> Result<String> {
    let bios = crate::root_rebind_boot::body(volume, "limine/limine.conf", boot_entries::MAX_TEXT)?;
    let bios =
        std::str::from_utf8(&bios).map_err(|_| Error("BIOS configuration encoding".into()))?;
    let menu = boot_entries::menu(bios)?;
    let entry = &menu.entries[menu.selected - 1];
    let flavor = if entry.title.ends_with("linux-lts") {
        "linux-lts"
    } else {
        "linux"
    };
    let fields = boot_entries::fields(&entry.text, true)?;
    let options = fields
        .get("cmdline")
        .ok_or_else(|| Error("BIOS default has no kernel options".into()))?;
    if let Ok(generation) = crate::boot_options::marker(options, "enzimos.generation") {
        return Ok(format!("enzimos-{generation}-{flavor}.conf"));
    }
    let root = crate::boot_options::subvolume_from_options(options)?;
    if root.starts_with("restored-") {
        return Ok(format!("enzimos-{root}-{flavor}.conf"));
    }
    if root == install_update::UPDATED_ROOT && !entry.title.starts_with("enzimOS linux") {
        // Its entries get the standard names when it is kept.
        return Ok(format!("{}linux.conf", install_update::ENTRY_PREFIX));
    }
    Ok(format!("{flavor}.conf"))
}

pub(crate) fn observed_entry(volume: &Volume) -> Result<String> {
    if let Some(id) = variable()? {
        return Ok(id);
    }
    if let Some(id) = literal(&read(volume)?.unwrap_or_default())? {
        return Ok(id);
    }
    fallback_entry(volume)
}

pub(crate) fn set(
    volume: &Volume,
    id: &str,
    original: Option<&str>,
    lock: &files::Lock,
) -> Result<()> {
    entry_id(id)?;
    let name = format!("loader/entries/{id}");
    let entry = volume.artifact(Path::new(&name), boot_entries::MAX_TEXT as u64)?;
    let content = files::read_file(&entry.file, boot_entries::MAX_TEXT, Some(0), true)?;
    let content =
        std::str::from_utf8(&content).map_err(|_| Error("loader entry encoding".into()))?;
    crate::signed_entry::verify(&boot_entries::fields(content, false)?)?;
    volume.recheck()?;
    lock.recheck()?;
    require(
        crate::recovery_activation_runtime::efi_guard_with_default()?
            && variable()?.as_deref() == original,
        "EFI default changed before publication",
    )?;
    entry.recheck()?;
    operation::query(
        "/usr/bin/bootctl",
        &["--esp-path=/boot", "set-default", id],
        Duration::from_secs(15),
        65536,
        &[0],
    )?;
    require(
        variable()?.as_deref() == Some(id),
        "EFI default readback differs",
    )?;
    entry.recheck()?;
    volume.recheck()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_default_can_be_reconstituted_without_accepting_ambiguous_config() {
        assert_eq!(literal("").unwrap(), None);
        assert_eq!(
            with_default("", "linux.conf").unwrap(),
            "default linux.conf\n"
        );
        assert_eq!(
            with_default("timeout menu-hidden\n", "linux.conf").unwrap(),
            "default linux.conf\ntimeout menu-hidden\n"
        );
        assert!(with_default("default linux*\n", "linux.conf").is_err());
        assert!(with_default("default linux.conf\ndefault other.conf\n", "linux.conf").is_err());
    }
}
