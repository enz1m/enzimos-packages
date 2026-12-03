// SPDX-License-Identifier: MIT
//! Recoverable publication of the BIOS boot menu on FAT.
use crate::{boot_entries, boot_volume::Volume};
use enzimos_platform::{Error, Result, files, publication, require};
use std::path::Path;

pub(crate) const MENU: &str = "limine/limine.conf";
const FALLBACK: &str = "limine.conf";
const FALLBACK_HEADER: &str = "# enzimos retained Limine menu\n";

fn read_bytes(volume: &Volume, name: &str) -> Result<Option<Vec<u8>>> {
    volume.read_optional_config(Path::new(name), boot_entries::MAX_TEXT)
}

fn read(volume: &Volume, name: &str) -> Result<Option<String>> {
    read_bytes(volume, name)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| Error("Limine configuration encoding".into()))
        })
        .transpose()
}

fn create(volume: &Volume, name: &str, body: &str, lock: &files::Lock) -> Result<()> {
    let path = volume.path(Path::new(name))?;
    publication::Prepared::write(&path, body.as_bytes(), 0)?.commit_authorized(
        false,
        &mut || {
            lock.recheck()?;
            volume.writable()
        },
    )?;
    require(
        read(volume, name)?.as_deref() == Some(body),
        "Limine configuration readback differs",
    )
}

fn unlink(volume: &Volume, name: &str, expected: &[u8], lock: &files::Lock) -> Result<()> {
    let relative = Path::new(name);
    volume.writable()?;
    lock.recheck()?;
    require(
        read_bytes(volume, name)?.as_deref() == Some(expected),
        "Limine configuration changed before removal",
    )?;
    std::fs::remove_file(volume.path(relative)?)?;
    volume
        .directory(relative.parent().unwrap_or_else(|| Path::new("")))?
        .sync_all()?;
    volume.recheck()
}

fn remove_pending(volume: &Volume, name: &str, lock: &files::Lock) -> Result<()> {
    if let Some(body) = read_bytes(volume, name)? {
        unlink(volume, name, &body, lock)?;
    }
    Ok(())
}

pub(crate) fn recover(volume: &Volume, lock: &files::Lock) -> Result<()> {
    let Some(fallback) = read(volume, FALLBACK)? else {
        if read(volume, MENU)?.is_some_and(|body| boot_entries::menu(&body).is_ok()) {
            remove_pending(volume, "limine.conf.new", lock)?;
        }
        return Ok(());
    };
    let Some(body) = fallback.strip_prefix(FALLBACK_HEADER) else {
        return Ok(());
    };
    boot_entries::menu(body)?;
    remove_pending(volume, "limine/limine.conf.new", lock)?;
    match read(volume, MENU)? {
        None => create(volume, MENU, body, lock)?,
        Some(primary) if primary.trim().is_empty() => {
            unlink(volume, MENU, primary.as_bytes(), lock)?;
            create(volume, MENU, body, lock)?;
        }
        Some(primary) => {
            boot_entries::menu(&primary)?;
        }
    }
    unlink(volume, FALLBACK, fallback.as_bytes(), lock)
}

pub(crate) fn replace(volume: &Volume, before: &str, next: &str, lock: &files::Lock) -> Result<()> {
    boot_entries::menu(before)?;
    boot_entries::menu(next)?;
    require(
        read(volume, MENU)?.as_deref() == Some(before),
        "Limine configuration changed",
    )?;
    if before == next {
        return Ok(());
    }
    // Limine searches the ESP root after limine/limine.conf. Keep the known
    // bootable menu there while installing the primary with RENAME_NOREPLACE.
    require(
        read_bytes(volume, "limine/limine.conf.new")?.is_none(),
        "pending Limine publication requires review",
    )?;
    let fallback = format!("{FALLBACK_HEADER}{before}");
    create(volume, FALLBACK, &fallback, lock)?;
    unlink(volume, MENU, before.as_bytes(), lock)?;
    create(volume, MENU, next, lock)?;
    unlink(volume, FALLBACK, fallback.as_bytes(), lock)
}
