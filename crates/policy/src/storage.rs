// SPDX-License-Identifier: MIT
//! Validated storage configuration and the storage guard.
use crate::{filesystem, identity, operation};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::Value;
use std::{
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::Duration,
};
/// Validate a storage configuration.
///
/// # Errors
///
/// Fails when a subvolume field is missing or not independent.
pub fn validate(v: &Value) -> Result<()> {
    require(v.is_object(), "storage configuration object required")?;
    let mut names = std::collections::BTreeSet::new();
    for key in [
        "root_subvol",
        "home_subvol",
        "authority_subvol",
        "control_subvol",
    ] {
        let s = v[key].as_str().ok_or_else(|| {
            Error("explicit independent storage subvolume configuration required".into())
        })?;
        identity::safe_id(s)?;
        require(
            names.insert(s),
            "control/root/home/authority must be independent",
        )?;
    }
    identity::uuid(
        v["filesystem_uuid"]
            .as_str()
            .ok_or_else(|| Error("configured filesystem UUID required".into()))?,
    )?;
    for (_, name) in data_subvolumes(v)? {
        require(
            names.insert(name),
            "data subvolumes must be independent of each other and the system",
        )?;
    }
    Ok(())
}

/// Mount points that may hold their own data subvolume. Data there is never
/// captured in restore points or system snapshots and never rolled back.
pub const DATA_MOUNTS: &[&str] = &[
    "/var/tmp",
    "/var/cache",
    "/var/log",
    "/var/lib/libvirt/images",
    "/var/lib/machines",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/containers",
];

/// System folders that must stay part of the root file system. Every other
/// mount or nested subvolume can be left out of a backup.
const SYSTEM: &[&str] = &[
    "/bin",
    "/boot",
    "/etc",
    "/lib",
    "/lib64",
    "/sbin",
    "/usr",
    "/var/lib/enzimos",
    "/var/lib/flatpak",
    "/var/lib/pacman",
];
pub(crate) fn system_folder(path: &str) -> bool {
    matches!(path, "/" | "/var" | "/var/lib")
        || SYSTEM
            .iter()
            .any(|parent| path == *parent || path.starts_with(&format!("{parent}/")))
}
/// A data folder this version does not know, set up by another installer version.
fn other_data_mount(path: &str) -> bool {
    (path == "/srv" || path.starts_with("/srv/") || path.starts_with("/var/"))
        && path.len() < 4096
        && !path.chars().any(char::is_control)
        && !path[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
        && !system_folder(path)
        && !path.starts_with(operation::CONTROL)
}

/// The configured data subvolumes as (mount point, subvolume) pairs. Older
/// installations have none.
///
/// # Errors
///
/// Fails on an unsafe mount point or an unsafe subvolume name.
pub fn data_subvolumes(v: &Value) -> Result<Vec<(&str, &str)>> {
    let Some(map) = v.get("data_subvols") else {
        return Ok(Vec::new());
    };
    let map = map
        .as_object()
        .ok_or_else(|| Error("data subvolume map required".into()))?;
    let mut rows = Vec::with_capacity(map.len());
    for (target, name) in map {
        require(
            DATA_MOUNTS.contains(&target.as_str()) || other_data_mount(target),
            "unsafe data subvolume mount point",
        )?;
        let name = name
            .as_str()
            .ok_or_else(|| Error("data subvolume name required".into()))?;
        identity::safe_id(name)?;
        rows.push((target.as_str(), name));
    }
    Ok(rows)
}
/// The validated storage configuration.
///
/// # Errors
///
/// Fails when the file is unsafe or invalid.
pub fn config() -> Result<Value> {
    let bytes = files::read(
        Path::new("/etc/enzimos/storage.json"),
        2 * 1024 * 1024,
        Some(0),
        true,
    )?;
    let v = json::decode(&bytes, 2 * 1024 * 1024)?;
    validate(&v)?;
    Ok(v)
}
/// Observe the control storage mount and filesystem.
///
/// # Errors
///
/// Fails outside the initial namespace or when the control storage is unsafe or differs.
pub fn storage_guard() -> Result<Value> {
    operation::root_only()?;
    require(
        std::fs::read_link("/proc/self/ns/mnt")? == std::fs::read_link("/proc/1/ns/mnt")?,
        "initial system mount namespace required",
    )?;
    let c = config()?;
    let directory = files::directory(Path::new(operation::CONTROL), Some(0))?;
    let before = directory.metadata()?;
    require(
        before.uid() == 0 && before.mode() & 0o077 == 0,
        "unsafe private control storage",
    )?;
    let mounted = operation::query(
        "/usr/bin/findmnt",
        &[
            "-n",
            "-o",
            "UUID,FSROOT,FSTYPE",
            "--mountpoint",
            operation::CONTROL,
        ],
        Duration::from_secs(30),
        4096,
        &[0],
    )?;
    let text = std::str::from_utf8(&mounted).map_err(|_| Error("control mount encoding".into()))?;
    let expected_root = format!("/{}", enzimos_platform::json::string(&c["control_subvol"])?);
    require(
        text.split_whitespace().collect::<Vec<_>>()
            == vec![
                enzimos_platform::json::string(&c["filesystem_uuid"])?,
                &expected_root,
                "btrfs",
            ],
        "independent control mount identity mismatch",
    )?;
    let root = operation::query(
        "/usr/bin/findmnt",
        &["-n", "-o", "UUID", "--mountpoint", "/"],
        Duration::from_secs(30),
        4096,
        &[0],
    )?;
    require(
        std::str::from_utf8(&root).map(str::trim).ok() == c["filesystem_uuid"].as_str(),
        "live root filesystem identity mismatch",
    )?;
    require(
        filesystem::observe(directory.as_fd())?["filesystem_uuid"] == c["filesystem_uuid"],
        "held control descriptor filesystem changed",
    )?;
    let after = files::directory(Path::new(operation::CONTROL), Some(0))?.metadata()?;
    require(
        (before.dev(), before.ino()) == (after.dev(), after.ino()),
        "control directory changed during observation",
    )?;
    require(
        config()? == c,
        "storage configuration changed during observation",
    )?;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base() -> Value {
        json!({"filesystem_uuid":"11111111-1111-4111-8111-111111111111","root_subvol":"enzimos-root",
            "home_subvol":"enzimos-home","authority_subvol":"enzimos-authority","control_subvol":"enzimos-control"})
    }

    #[test]
    fn restore_point_previews_mount_every_data_folder() {
        let script = include_str!(
            "../../../packaging/rust/root/usr/lib/enzimos-live-update/live-preview-initrd"
        );
        assert!(script.contains(&format!("            {})\n", DATA_MOUNTS.join("|"))));
    }

    #[test]
    fn data_subvolumes_are_optional_safe_and_independent() {
        let mut v = base();
        validate(&v).unwrap();
        assert!(data_subvolumes(&v).unwrap().is_empty());
        v["data_subvols"] = json!({"/var/tmp":"enzimos-var-tmp","/var/log":"enzimos-var-log"});
        validate(&v).unwrap();
        assert_eq!(data_subvolumes(&v).unwrap().len(), 2);
        v["data_subvols"] = json!({"/var/tmp":"enzimos-var-tmp","/var/log":"enzimos-var-tmp"});
        assert!(validate(&v).is_err());
        v["data_subvols"] = json!({"/var/tmp":"enzimos-home"});
        assert!(validate(&v).is_err());
        v["data_subvols"] = json!({"/var/lib/later":"enzimos-later"});
        validate(&v).unwrap();
        for target in ["/etc", "/var/lib", "/var/lib/pacman/local", "/var/../usr"] {
            v["data_subvols"] = json!({target:"enzimos-other"});
            assert!(validate(&v).is_err(), "{target}");
        }
        v["data_subvols"] = json!({"/var/tmp":"../escape"});
        assert!(validate(&v).is_err());
    }
}
