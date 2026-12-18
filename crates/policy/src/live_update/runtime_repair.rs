// SPDX-License-Identifier: MIT
use super::{inventory, lock_present};
use crate::operation;
use enzimos_platform::{Error, Result, files, json, require};
use flate2::read::GzDecoder;
use serde_json::{Value, json as value};
use std::collections::BTreeMap;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::{
    fs::File,
    io::Read,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
};

const PACKAGES: [&str; 2] = ["enzimos-desktop-runtime", "enzimos-native-runtime"];
const PENDING: &str = "/run/enzimos-runtime-check-pending";
const DIRECTORY: &str = "/var/lib/enzimos-runtime-check";

fn decode(name: &str) -> Result<PathBuf> {
    let mut bytes = name.bytes();
    let mut path = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'\\' {
            let mut n = 0u8;
            for _ in 0..3 {
                let Some(d @ b'0'..=b'7') = bytes.next() else {
                    return Err(Error("invalid mtree escape".into()));
                };
                n = n
                    .checked_mul(8)
                    .ok_or_else(|| Error("invalid mtree byte".into()))?
                    + (d - b'0');
            }
            path.push(n);
        } else {
            path.push(b);
        }
    }
    Ok(std::ffi::OsString::from_vec(path).into())
}

fn generated(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some(
            "usr/share/glib-2.0/schemas/gschemas.compiled"
                | "usr/share/applications/mimeinfo.cache"
        )
    ) || (path.file_name().is_some_and(|s| s == "icon-theme.cache")
        && path.parent().and_then(Path::parent) == Some(Path::new("usr/share/icons")))
}

fn matches_entry(root: &File, path: &Path, attrs: &BTreeMap<&str, &str>) -> Result<bool> {
    let get = |key| {
        attrs
            .get(key)
            .copied()
            .ok_or_else(|| Error(format!("missing mtree {key}")))
    };
    let number = |key, radix| {
        u32::from_str_radix(get(key)?, radix).map_err(|_| Error(format!("invalid mtree {key}")))
    };
    let kind = get("type")?;
    let uid = number("uid", 10)?;
    let gid = number("gid", 10)?;
    let mode = number("mode", 8)?;
    let parent = path
        .parent()
        .ok_or_else(|| Error("missing runtime parent".into()))?;
    let name = path
        .file_name()
        .ok_or_else(|| Error("missing runtime name".into()))?;
    let directory = if parent.as_os_str().is_empty() {
        root.try_clone()?
    } else {
        let Ok(dir) = files::directory_relative(root, parent, Some(root.metadata()?.uid())) else {
            return Ok(false);
        };
        dir
    };
    let member = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
    let Ok(meta) = std::fs::symlink_metadata(&member) else {
        return Ok(false);
    };
    let initial = files::identity(&meta);
    if meta.uid() != uid || meta.gid() != gid || meta.mode() & 0o7777 != mode {
        return Ok(false);
    }
    let valid = match kind {
        "dir" => meta.is_dir(),
        "link" => {
            meta.is_symlink()
                && std::fs::read_link(&member)?.as_os_str() == decode(get("link")?)?.as_os_str()
        }
        "file" if meta.is_file() => {
            let expected = get("sha256digest").or_else(|_| get("sha256"))?;
            crate::identity::sha(expected)?;
            let file = files::open_relative(&directory, Path::new(name))?;
            files::identity(&file.metadata()?) == initial
                && super::boot_inputs::hex(&super::impact::hash(&file)?) == expected
                && files::identity(&file.metadata()?) == initial
        }
        _ => false,
    };
    Ok(valid && std::fs::symlink_metadata(&member).is_ok_and(|m| files::identity(&m) == initial))
}

fn damaged(root: &File, manifest: &str) -> Result<bool> {
    let mut defaults = BTreeMap::new();
    let mut checked = false;
    for line in manifest.lines() {
        let mut words = line.split_ascii_whitespace();
        let Some(name) = words.next() else { continue };
        if name == "/unset" {
            for key in words {
                if key == "all" {
                    defaults.clear();
                } else {
                    defaults.remove(key);
                }
            }
            continue;
        }
        let mut attrs = defaults.clone();
        attrs.extend(words.filter_map(|v| v.split_once('=')));
        if name == "/set" {
            defaults = attrs;
            continue;
        }
        let Some(raw) = name.strip_prefix("./") else {
            continue;
        };
        let path = decode(raw)?;
        if !path.starts_with("usr") {
            continue;
        }
        require(
            path.components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "unsafe runtime member",
        )?;
        if attrs.get("type") == Some(&"file") {
            if generated(&path) {
                continue;
            }
            checked = true;
        }
        if !matches_entry(root, &path, &attrs)? {
            return Ok(true);
        }
    }
    require(checked, "empty runtime manifest")?;
    Ok(false)
}

fn package(root: &File, name: &str, version: &str) -> Result<bool> {
    let path = format!("var/lib/pacman/local/{name}-{version}/mtree");
    let archive = files::open_relative(root, Path::new(&path))?;
    let meta = archive.metadata()?;
    require(
        meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "unsafe runtime manifest",
    )?;
    let mut manifest = String::new();
    let max = 32 << 20;
    GzDecoder::new(archive)
        .take(max + 1)
        .read_to_string(&mut manifest)?;
    require(manifest.len() as u64 <= max, "runtime manifest too large")?;
    damaged(root, &manifest)
}

pub(crate) fn authority(root: &File) -> Result<()> {
    for path in [
        "usr/lib/enzimos-native/enzimos-live-gate",
        "usr/lib/enzimos-native/enzimos-rolling-transaction",
        "usr/lib/enzimos-native/enzimos-policy",
        "usr/lib/enzimos-backend/enzimos-system-backend",
        "usr/bin/pacman",
    ] {
        let path = Path::new(path);
        let dir = files::directory_relative(
            root,
            path.parent()
                .ok_or_else(|| Error("runtime parent".into()))?,
            Some(0),
        )?;
        let file = files::open_relative(
            &dir,
            Path::new(
                path.file_name()
                    .ok_or_else(|| Error("runtime name".into()))?,
            ),
        )?;
        let m = file.metadata()?;
        require(
            m.uid() == 0 && m.gid() == 0 && m.mode() & 0o6122 == 0o100,
            "unsafe update executable; use trusted Recovery",
        )?;
    }
    Ok(())
}

pub(crate) fn binding() -> Result<Value> {
    let root = std::fs::metadata("/")?;
    let db = std::fs::metadata("/var/lib/pacman/local")?;
    Ok(value!([
        operation::boot_id()?,
        root.dev(),
        root.ino(),
        db.ino(),
        db.mtime(),
        db.mtime_nsec()
    ]))
}

fn inspect(root: &File) -> Result<Value> {
    authority(root)?;
    let installed = inventory(root)?;
    let mut failed = Vec::new();
    let mut unknown = Vec::new();
    for name in PACKAGES {
        match installed
            .get(name)
            .map(|version| package(root, name, version))
        {
            Some(Ok(true)) => failed.push(name),
            Some(Ok(false)) => (),
            _ => unknown.push(name),
        }
    }
    Ok(
        value!({"schema":2,"damaged":failed,"unverified":unknown,"recovery":false,
        "inventory_sha256":json::sha256(&json::canonical(&value!(installed))?),"checked":super::clock()?}),
    )
}

fn complete(result: &Value) -> bool {
    result["unverified"] == value!([]) && result["recovery"] == false
}

pub(crate) fn verify(root: &File) -> Result<Value> {
    let result = inspect(root)?;
    require(complete(&result), "runtime verification incomplete")?;
    Ok(result["damaged"].clone())
}

pub(crate) fn current(review: &Value) -> bool {
    !review["runtime_repair"].is_array()
        || report().is_some_and(|r| {
            complete(&r)
                && r["damaged"] == review["runtime_repair"]
                && r["binding"] == review["runtime_binding"]
        })
}

pub(crate) fn report() -> Option<Value> {
    let bytes = files::read(
        &Path::new(DIRECTORY).join("status.json"),
        4096,
        Some(0),
        true,
    )
    .ok()?;
    let mut report = json::decode(&bytes, 4096).ok()?;
    // Even when /var is full or read-only, a failed publication must
    // invalidate a previous clean result without hiding known damage.
    if Path::new(PENDING).try_exists().unwrap_or(true) {
        report["unverified"] = value!(PACKAGES);
    }
    (report["schema"] == 2 && report["binding"] == binding().ok()?).then_some(report)
}

fn publish(mut result: Value) -> Result<Value> {
    result["binding"] = binding()?;
    if let Some(previous) = report() {
        for name in PACKAGES {
            if previous["damaged"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == name))
                && result["unverified"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == name))
                && let Some(rows) = result["damaged"].as_array_mut()
            {
                rows.push(value!(name));
            }
        }
    }
    files::ensure_directory(Path::new(DIRECTORY), 0o755, 0)?;
    files::atomic(
        &Path::new(DIRECTORY).join("status.json"),
        &json::canonical(&result)?,
        0o644,
        Some(0),
        true,
    )?;
    std::fs::remove_file(PENDING)?;
    Ok(result)
}

fn mark_pending() -> Result<()> {
    files::atomic(Path::new(PENDING), b"1\n", 0o644, Some(0), true)
}

pub(crate) fn observe() -> Result<Value> {
    mark_pending()?;
    require(!lock_present()?, operation::BUSY)?;
    let before = binding()?;
    let result = inspect(&files::directory(Path::new("/"), Some(0))?).unwrap_or_else(
        |_| value!({"schema":2,"damaged":[],"unverified":PACKAGES,"recovery":true}),
    );
    require(!lock_present()? && binding()? == before, operation::BUSY)?;
    let result = publish(result)?;
    require(
        !result["recovery"].as_bool().unwrap_or(true),
        "unsafe update authority; use trusted Recovery",
    )?;
    Ok(if complete(&result) {
        result["damaged"].clone()
    } else {
        Value::Null
    })
}

pub(super) fn verified_commit(root: &File) -> Result<()> {
    mark_pending()?;
    let result = publish(inspect(root)?)?;
    require(
        complete(&result) && result["damaged"] == value!([]),
        "committed runtime remains unverified",
    )
}

/// Verify immutable runtime files and publish the affected package names.
///
/// # Errors
/// Returns an error when the package database is busy or cannot be verified.
pub fn check_runtime() -> Result<Value> {
    operation::root_only()?;
    if lock_present()? {
        mark_pending()?;
        return Err(Error(operation::BUSY.into()));
    }
    let _lock = operation::lock().map_err(|err| {
        if lock_present().unwrap_or(false) {
            Error(operation::BUSY.into())
        } else {
            err
        }
    })?;
    let result = observe()?;
    require(result.is_array(), "incomplete runtime check")?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_repair_detects_content_and_link_damage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = File::open(dir.path())?;
        std::fs::create_dir(dir.path().join("usr"))?;
        let file = dir.path().join("usr/a b");
        let manifest = format!(
            "/set type=file uid={} gid={} mode=644\n./etc/settings\n./var/cache/generated\n./usr/share/icons/hicolor/icon-theme.cache\n./usr/a\\040b sha256digest={}\n./usr/link type=link mode=777 link=a\\040b",
            root.metadata()?.uid(),
            root.metadata()?.gid(),
            json::sha256(b"ELF")
        );
        std::fs::write(&file, b"ELF")?;
        std::fs::set_permissions(
            &file,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
        )?;
        assert!(damaged(&root, &manifest)?);
        std::os::unix::fs::symlink("a b", dir.path().join("usr/link"))?;
        assert!(!damaged(&root, &manifest)?);
        assert!(damaged(&root, &format!("{manifest}/"))?);
        for bytes in [b"ELG".as_slice(), b"", b"#!/bin/sh"] {
            std::fs::write(&file, bytes)?;
            assert!(damaged(&root, &manifest)?);
        }
        std::fs::remove_file(file)?;
        assert!(damaged(&root, &manifest)?);
        assert!(damaged(&root, "./usr/file type=file").is_err());
        Ok(())
    }
}

#[test]
fn runtime_repair_metadata_is_part_of_integrity() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir()?;
    let root = File::open(dir.path())?;
    std::fs::create_dir(dir.path().join("usr"))?;
    std::fs::write(dir.path().join("usr/app"), b"same")?;
    std::fs::set_permissions(
        dir.path().join("usr/app"),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
    )?;
    let m = dir.path().join("usr/app").metadata()?;
    let manifest = format!(
        "/set type=file uid={} gid={} mode={:o}\n./usr/app sha256digest={}",
        m.uid(),
        m.gid(),
        m.mode() & 0o7777,
        json::sha256(b"same")
    );
    assert!(!damaged(&root, &manifest)?);
    for change in [
        format!("uid={}", m.uid() ^ 1),
        format!("gid={}", m.gid() ^ 1),
        "mode=755".into(),
        "mode=4755".into(),
    ] {
        assert!(damaged(&root, &format!("{manifest} {change}"))?, "{change}");
    }
    Ok(())
}

#[test]
fn runtime_repair_private_cache_names_are_immutable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = File::open(dir.path())?;
    std::fs::create_dir(dir.path().join("usr"))?;
    std::fs::write(dir.path().join("usr/app"), b"same")?;
    std::fs::set_permissions(
        dir.path().join("usr/app"),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
    )?;
    let manifest = format!(
        "/set type=file uid={} gid={} mode=644\n./usr/app sha256digest={}\n./usr/private/gschemas.compiled sha256digest={}",
        root.metadata()?.uid(),
        root.metadata()?.gid(),
        json::sha256(b"same"),
        json::sha256(b"private")
    );
    assert!(damaged(&root, &manifest)?);
    Ok(())
}

#[test]
fn runtime_repair_checks_empty_directories_defaults_and_overrides() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = File::open(dir.path())?;
    std::fs::create_dir_all(dir.path().join("usr/empty"))?;
    std::fs::write(dir.path().join("usr/app"), b"same")?;
    let meta = dir.path().join("usr/empty").metadata()?;
    let mode = dir.path().join("usr/app").metadata()?.mode() & 0o7777;
    let manifest = format!(
        "/set type=dir uid={} gid={} mode={:o}\n./usr\n./usr/empty\n/unset mode type\n./usr/app type=file mode={mode:o} sha256digest={}",
        meta.uid(),
        meta.gid(),
        meta.mode() & 0o7777,
        json::sha256(b"same")
    );
    assert!(!damaged(&root, &manifest)?);
    assert!(damaged(&root, &manifest.replace("/unset mode type", "/unset all")).is_err());
    std::fs::remove_dir(dir.path().join("usr/empty"))?;
    assert!(damaged(&root, &manifest)?);
    for cache in [
        "usr/share/icons/hicolor/icon-theme.cache",
        "usr/share/applications/mimeinfo.cache",
        "usr/share/glib-2.0/schemas/gschemas.compiled",
    ] {
        assert!(generated(Path::new(cache)));
    }
    Ok(())
}
