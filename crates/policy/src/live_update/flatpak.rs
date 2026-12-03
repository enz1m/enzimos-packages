// SPDX-License-Identifier: MIT
//! Keep system Flatpak storage outside switchable and restorable system roots.
use crate::{operation, storage_runtime, subvolume};
use enzimos_platform::{Error, Result, files, require};
use std::{
    fs,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};

const SHARED: &str = "/var/lib/enzimos-control/flatpak-system";
const INSTALLATION: &str = "/var/lib/flatpak";
const FSTAB: &str = "/var/lib/enzimos-control/flatpak-system /var/lib/flatpak none bind,x-systemd.requires-mounts-for=/var/lib/enzimos-control 0 0";

fn with_mount(original: &str) -> Result<Option<String>> {
    let mut mounts = original.lines().filter(|line| {
        let line = line.trim_start();
        !line.starts_with('#') && line.split_ascii_whitespace().nth(1) == Some(INSTALLATION)
    });
    if let Some(mount) = mounts.next() {
        require(
            mount == FSTAB && mounts.next().is_none(),
            "existing system Flatpak mount requires review",
        )?;
        return Ok(None);
    }
    Ok(Some(format!(
        "{}\n{FSTAB}\n",
        original.trim_end_matches('\n')
    )))
}

pub(super) fn configure(root: &Path) -> Result<()> {
    if !Path::new(SHARED).try_exists()? {
        return Ok(());
    }
    let etc = files::directory(&root.join("etc"), Some(0))?;
    let original = files::read(&root.join("etc/fstab"), 65536, Some(0), true)?;
    let original = std::str::from_utf8(&original).map_err(|_| Error("fstab encoding".into()))?;
    let Some(updated) = with_mount(original)? else {
        return Ok(());
    };
    let target = root.join(INSTALLATION.trim_start_matches('/'));
    files::ensure_directory(&target, 0o755, 0)?;
    files::atomic_relative(
        &etc,
        Path::new("fstab"),
        updated.as_bytes(),
        0o644,
        Some(0),
        true,
        65536,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_mount_is_idempotent_and_preserves_a_custom_mount() {
        let original = "# /var/lib/flatpak mount example\nUUID=test / btrfs defaults 0 0\n";
        let installed = with_mount(original).unwrap().unwrap();
        assert!(installed.starts_with(original));
        assert!(with_mount(&installed).unwrap().is_none());
        assert!(with_mount(&format!("{installed}{FSTAB}\n")).is_err());
        assert!(with_mount("UUID=custom /var/lib/flatpak btrfs defaults 0 0\n").is_err());
    }
}

pub(super) fn attach(guard: &storage_runtime::Guard, lock: &files::Lock) -> Result<()> {
    if storage_runtime::rows()?
        .iter()
        .any(|row| row.target == INSTALLATION)
    {
        // Respect existing administrator-configured mounts.
        return Ok(());
    }
    let shared = Path::new(SHARED);
    if !shared.try_exists()? {
        let mut top = None;
        if !super::enabled()?
            && let Some(previous) = crate::rolling_apply::migration_predecessor(guard)?
        {
            let mount = storage_runtime::TopMount::open(guard)?;
            let root = mount.path().join(previous);
            files::directory(&root, Some(0))?;
            top = Some((mount, root.join(INSTALLATION.trim_start_matches('/'))));
        }
        let source = top
            .as_ref()
            .map_or(Path::new(INSTALLATION), |(_, path)| path);
        let control = Path::new(operation::CONTROL);
        let temporary = tempfile::Builder::new()
            .prefix(".flatpak-system-")
            .tempdir_in(control)?;
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
        if source.try_exists()? {
            let directory = files::directory(source, Some(0))?;
            let source = format!("{}/.", source.display());
            operation::query(
                "/usr/bin/cp",
                &[
                    "--archive",
                    "--one-file-system",
                    "--reflink=always",
                    &source,
                    temporary
                        .path()
                        .to_str()
                        .ok_or_else(|| Error("Flatpak staging path encoding".into()))?,
                ],
                Duration::from_secs(300),
                65536,
                &[0],
            )?;
            require(
                directory.metadata()?.is_dir(),
                "system Flatpak source changed",
            )?;
        }
        guard.recheck()?;
        lock.recheck()?;
        subvolume::sync(guard.control().as_fd())?;
        require(!shared.try_exists()?, "shared Flatpak destination appeared")?;
        fs::rename(temporary.path(), shared)?;
        subvolume::sync(guard.control().as_fd())?;
        if let Some((mut mount, _)) = top {
            mount.close()?;
        }
    }
    let saved = files::directory(shared, Some(0))?;
    configure(Path::new("/"))?;
    operation::query(
        "/usr/bin/mount",
        &["--bind", SHARED, INSTALLATION],
        Duration::from_secs(20),
        65536,
        &[0],
    )?;
    let actual = files::directory(Path::new(INSTALLATION), Some(0))?;
    require(
        (saved.metadata()?.dev(), saved.metadata()?.ino())
            == (actual.metadata()?.dev(), actual.metadata()?.ino()),
        "shared Flatpak mount identity differs",
    )
}
