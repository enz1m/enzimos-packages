// SPDX-License-Identifier: MIT
//! Account and machine state a restore keeps from the main root.
//!
//! A restore rolls back the operating system: packages, `/usr` and package
//! configuration. Passwords, accounts, network connections, pairings, enrolled
//! fingerprints and faces, printers and the machine's identity belong to the
//! people using the computer, so the clone takes them from the root it replaces.
use enzimos_platform::{Error, Result, files, require};
use serde_json::{Value, json as value};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// Single files under the root, kept as they are on the main root.
pub(super) const FILES: &[&str] = &[
    "etc/passwd",
    "etc/shadow",
    "etc/group",
    "etc/gshadow",
    "etc/subuid",
    "etc/subgid",
    "etc/machine-id",
    "etc/hostname",
    "etc/localtime",
    "etc/locale.conf",
    "etc/vconsole.conf",
    "etc/adjtime",
    "etc/X11/xorg.conf.d/00-keyboard.conf",
];

/// Whole directories under the root, replaced by the main root's copy.
pub(super) const DIRECTORIES: &[&str] = &[
    "etc/NetworkManager/system-connections",
    "etc/cups",
    "etc/firewalld/zones",
    "var/lib/AccountsService",
    "var/lib/bluetooth",
    "var/lib/fprint",
    "var/lib/enzimos-face-unlock",
    "var/lib/enzimos-disk-unlock",
    "var/lib/enzimos-keyring-unlock",
    "var/lib/enzimos-login-appearance",
    "var/lib/enzimos-history",
];

const TEMPORARY: &str = ".enzimos-carry";

fn run(program: &str, args: &[&str]) -> Result<()> {
    crate::operation::query(program, args, Duration::from_secs(600), 65536, &[0]).map(|_| ())
}

fn present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn remove(path: &Path) -> Result<()> {
    if present(path)? {
        let text = path
            .to_str()
            .ok_or_else(|| Error("carried path encoding".into()))?;
        run("/usr/bin/rm", &["-r", "--one-file-system", "--", text])?;
    }
    Ok(())
}

/// The temporary name beside `destination` used while it is replaced.
fn temporary(destination: &Path, suffix: &str) -> Result<PathBuf> {
    let name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error("carried path name".into()))?;
    Ok(destination.with_file_name(format!("{TEMPORARY}-{suffix}-{name}")))
}

/// Replace `relative` in `clone` with the main root's version, or remove it
/// when the main root has none. Each step tolerates an earlier interrupted
/// attempt, so a retried restore converges on the same result.
pub(super) fn replace(main: &Path, clone: &Path, relative: &str) -> Result<&'static str> {
    require(
        !relative.starts_with('/')
            && !relative
                .split('/')
                .any(|part| matches!(part, "" | "." | "..")),
        "carried path must be relative and canonical",
    )?;
    let source = main.join(relative);
    let destination = clone.join(relative);
    let copy = temporary(&destination, "new")?;
    let old = temporary(&destination, "old")?;
    remove(&copy)?;
    remove(&old)?;
    if !present(&source)? {
        remove(&destination)?;
        return Ok("absent");
    }
    let metadata = std::fs::symlink_metadata(&source)?;
    let parent = destination
        .parent()
        .ok_or_else(|| Error("carried path parent".into()))?;
    if !present(parent)? {
        std::fs::create_dir_all(parent)?;
    }
    let text = |path: &Path| -> Result<String> {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Error("carried path encoding".into()))
    };
    run(
        "/usr/bin/cp",
        &[
            "-a",
            "--reflink=auto",
            "--no-target-directory",
            "--",
            &text(&source)?,
            &text(&copy)?,
        ],
    )?;
    if metadata.is_dir() && present(&destination)? {
        std::fs::rename(&destination, &old)?;
    }
    std::fs::rename(&copy, &destination)?;
    remove(&old)?;
    files::directory(parent, None)?.sync_all()?;
    Ok("carried")
}

fn carry(main: &Path, clone: &Path, relative: &str) -> Result<&'static str> {
    if let Ok(metadata) = std::fs::symlink_metadata(main.join(relative)) {
        require(metadata.uid() == 0, "carried state must be owned by root")?;
    }
    replace(main, clone, relative)
}

/// Carry the account and machine state from the main root at `main` into the
/// restore `clone`, before the clone is published.
///
/// # Errors
///
/// Fails when a carried path cannot be copied or replaced.
pub(super) fn forward(main: &Path, clone: &Path) -> Result<Value> {
    let mut rows = serde_json::Map::new();
    for relative in FILES.iter().chain(DIRECTORIES) {
        rows.insert((*relative).into(), value!(carry(main, clone, relative)?));
    }
    Ok(Value::Object(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carried_paths_are_relative_distinct_and_outside_the_os_tree() {
        let mut seen = std::collections::BTreeSet::new();
        for path in FILES.iter().chain(DIRECTORIES) {
            assert!(!path.starts_with('/') && !path.ends_with('/'), "{path}");
            assert!(
                path.starts_with("etc/") || path.starts_with("var/lib/"),
                "{path}"
            );
            assert!(!path.starts_with("var/lib/pacman"), "{path}");
            assert!(seen.insert(*path), "{path}");
        }
        assert!(FILES.contains(&"etc/shadow") && DIRECTORIES.contains(&"var/lib/bluetooth"));
    }

    #[test]
    fn carrying_replaces_removes_and_is_repeatable() {
        let temp = tempfile::tempdir().unwrap();
        let (main, clone) = (temp.path().join("main"), temp.path().join("clone"));
        for root in [&main, &clone] {
            std::fs::create_dir_all(root.join("etc/conns")).unwrap();
        }
        std::fs::write(main.join("etc/passwd"), "new\n").unwrap();
        std::fs::write(clone.join("etc/passwd"), "old\n").unwrap();
        std::fs::write(main.join("etc/conns/home"), "wifi\n").unwrap();
        std::fs::write(clone.join("etc/conns/stale"), "gone\n").unwrap();
        std::fs::write(clone.join("etc/hostname"), "old\n").unwrap();
        if std::fs::metadata(&main).unwrap().uid() != 0 {
            return;
        }
        for _ in 0..2 {
            assert_eq!(carry(&main, &clone, "etc/passwd").unwrap(), "carried");
            assert_eq!(carry(&main, &clone, "etc/conns").unwrap(), "carried");
            assert_eq!(carry(&main, &clone, "etc/hostname").unwrap(), "absent");
        }
        assert_eq!(
            std::fs::read_to_string(clone.join("etc/passwd")).unwrap(),
            "new\n"
        );
        assert!(clone.join("etc/conns/home").exists() && !clone.join("etc/conns/stale").exists());
        assert!(!clone.join("etc/hostname").exists());
        assert!(carry(&main, &clone, "../escape").is_err());
    }
}
