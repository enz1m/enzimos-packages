// SPDX-License-Identifier: MIT
//! Activation based on resolved package payloads and verified boot inputs.
use super::{LIMIT, inventory, listed_files};
use enzimos_platform::{Error, Result, files, require};
use openssl::sha::Sha256;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

const SESSION_PREFIXES: &[&str] = &[
    "usr/lib/enzimos-desktop/",
    "usr/share/enzimos-desktop/",
    "usr/lib/xdg-desktop-portal",
    "usr/lib/dri/",
    "usr/lib/enzimos-ai/",
    "usr/lib/systemd/user/",
];
const SESSION_FILES: &[&str] = &[
    "usr/bin/enzimos-shell",
    "usr/bin/enzimos-session",
    "usr/bin/enzimos-hyprland",
    "usr/bin/enzimos-agent-harness",
];
const BOOT_PREFIXES: &[&str] = &[
    "boot/",
    "usr/lib/initcpio/",
    "usr/lib/kernel/",
    "usr/lib/modprobe.d/",
    "usr/lib/modules-load.d/",
    "usr/lib/systemd/boot/",
    "usr/lib/systemd/system-generators/",
    "usr/src/",
    "etc/initcpio/",
    "etc/kernel/",
    "etc/mkinitcpio",
    "etc/modprobe.d/",
    "etc/modules-load.d/",
    "etc/crypttab",
];
const GENERATED_TREES: &[&str] = &["usr/lib/modules", "usr/lib/firmware"];

fn boot_reason(path: &str, members: &BTreeSet<String>) -> Option<&'static str> {
    if path.starts_with("usr/lib/modules/") {
        Some("kernel")
    } else if path.starts_with("usr/lib/firmware/") || path.ends_with("-ucode.img") {
        Some("firmware")
    } else if matches!(
        path,
        "usr/lib/systemd/systemd"
            | "usr/lib/systemd/systemd-udevd"
            | "usr/bin/cryptsetup"
            | "usr/bin/lvm"
            | "usr/bin/mdadm"
            | "usr/bin/pdata_tools"
            | "usr/bin/mkinitcpio"
            | "usr/bin/bootctl"
            | "usr/bin/limine"
            | "usr/bin/pacman"
    ) || ["usr/lib/libcryptsetup.so", "usr/lib/libalpm.so"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        Some("startup")
    } else if members.contains(path) || BOOT_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
    {
        Some("boot-files")
    } else {
        None
    }
}

fn session_path(path: &str) -> bool {
    SESSION_FILES.contains(&path)
        || SESSION_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

#[derive(Default)]
pub(super) struct Impact {
    pub(super) reasons: BTreeSet<&'static str>,
    pub(super) session: bool,
    pub(super) boot_candidates: bool,
}

impl Impact {
    pub(super) fn flags(&self) -> u64 {
        u64::from(self.session) * 2 | u64::from(!self.reasons.is_empty()) * 4
    }

    pub(super) fn prediction(&self) -> Value {
        if let Some(reason) = ["kernel", "firmware", "startup", "boot-files"]
            .into_iter()
            .find(|reason| self.reasons.contains(reason))
        {
            json!({"action":"restart","reason":reason})
        } else if self.session {
            json!({"action":"sign-out","reason":"desktop"})
        } else {
            Value::Null
        }
    }

    /// Boot inputs changed without a package naming them.
    pub(super) fn boot_inputs_changed(&mut self) {
        self.boot_candidates = true;
        self.reasons.insert("boot-files");
    }

    fn observe(&mut self, path: &str, reason: Option<&'static str>, changed: bool) {
        self.session |= session_path(path);
        if let Some(reason) = reason {
            self.boot_candidates = true;
            if changed {
                self.reasons.insert(reason);
            }
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Payload {
    File { mode: u32, digest: [u8; 32] },
    Link(PathBuf),
    Other,
}

pub(super) fn hash(mut input: impl Read) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    let mut input = input.by_ref().take(2 * 1024 * 1024 * 1024 + 1);
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    require(input.limit() > 0, "boot input exceeds byte bound")?;
    Ok(hasher.finish())
}

pub(super) fn installed_payload(root: &File, path: &str) -> Result<Option<Payload>> {
    let path = Path::new(path);
    let parent = path
        .parent()
        .ok_or_else(|| Error("boot input parent".into()))?;
    let name = path
        .file_name()
        .ok_or_else(|| Error("boot input name".into()))?;
    let Some(directory) =
        files::optional_directory_relative(root, parent, Some(root.metadata()?.uid()))?
    else {
        return Ok(None);
    };
    let member = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
    let meta = match fs::symlink_metadata(&member) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some(if meta.is_file() {
        let file = files::open_relative(&directory, Path::new(name))?;
        let initial = files::identity(&meta);
        require(
            files::identity(&file.metadata()?) == initial,
            "boot input changed while opening",
        )?;
        let digest = hash(&file)?;
        require(
            files::identity(&file.metadata()?) == initial,
            "boot input changed while hashing",
        )?;
        Payload::File {
            mode: meta.mode() & 0o7777,
            digest,
        }
    } else if meta.is_symlink() {
        Payload::Link(fs::read_link(member)?)
    } else {
        Payload::Other
    }))
}

fn installed_paths(
    root: &File,
    versions: &BTreeMap<String, String>,
    names: &[&str],
) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for name in names {
        let Some(version) = versions.get(*name) else {
            continue;
        };
        let path = format!("var/lib/pacman/local/{name}-{version}/files");
        let file = files::open_relative(root, Path::new(&path))?;
        let body = files::read_file(&file, LIMIT, Some(0), true)?;
        let text = std::str::from_utf8(&body)
            .map_err(|_| Error("installed package file list encoding".into()))?;
        for path in listed_files(text).filter(|path| !path.ends_with('/')) {
            if path.starts_with('/') || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            {
                return Err(Error("invalid installed package member path".into()));
            }
            paths.insert(path.to_owned());
        }
    }
    Ok(paths)
}

pub(super) fn projected<'a>(
    root: &File,
    names: &[&str],
    archives: impl IntoIterator<Item = &'a File>,
    members: &BTreeSet<String>,
) -> Result<Impact> {
    project_payloads(
        root,
        installed_paths(root, &inventory(root)?, names)?,
        archives,
        members,
    )
}

fn project_payloads<'a>(
    root: &File,
    mut previous: BTreeSet<String>,
    archives: impl IntoIterator<Item = &'a File>,
    members: &BTreeSet<String>,
) -> Result<Impact> {
    let mut impact = Impact::default();
    for archive in archives {
        crate::package_archive::visit(archive, |path, entry| {
            let reason = boot_reason(path, members);
            previous.remove(path);
            let mut changed = false;
            if reason.is_some() {
                let kind = entry.header().entry_type();
                let next = if kind.is_file() {
                    Payload::File {
                        mode: entry.header().mode()? & 0o7777,
                        digest: hash(entry)?,
                    }
                } else if kind.is_symlink() {
                    Payload::Link(
                        entry
                            .link_name()?
                            .ok_or_else(|| Error("missing package symlink target".into()))?
                            .into_owned(),
                    )
                } else {
                    Payload::Other
                };
                changed = next == Payload::Other
                    || installed_payload(root, path)?.as_ref() != Some(&next);
            }
            impact.observe(path, reason, changed);
            Ok(())
        })?;
    }
    for path in previous {
        let reason = boot_reason(&path, members);
        let changed = reason.is_some() && installed_payload(root, &path)?.is_some();
        impact.observe(&path, reason, changed);
    }
    Ok(impact)
}

pub(super) fn observed(
    saved: &File,
    live: &File,
    names: &[&str],
    members: &BTreeSet<String>,
    boot_guard: bool,
) -> Result<Impact> {
    let mut paths = installed_paths(saved, &inventory(saved)?, names)?;
    paths.extend(installed_paths(live, &inventory(live)?, names)?);
    if boot_guard {
        for tree in GENERATED_TREES {
            let old = super::tree_listing(saved, tree, &BTreeSet::new())?;
            let new = super::tree_listing(live, tree, &BTreeSet::new())?;
            for (path, entry) in old.iter().chain(&new) {
                if entry.0 & libc::S_IFMT != libc::S_IFDIR && old.get(path) != new.get(path) {
                    paths.insert(format!("{tree}/{path}"));
                }
            }
        }
    }
    compare_installed(saved, live, paths, members)
}

fn compare_installed(
    saved: &File,
    live: &File,
    paths: BTreeSet<String>,
    members: &BTreeSet<String>,
) -> Result<Impact> {
    let mut impact = Impact::default();
    for path in paths {
        let reason = boot_reason(&path, members);
        let changed =
            reason.is_some() && installed_payload(saved, &path)? != installed_payload(live, &path)?;
        impact.observe(&path, reason, changed);
    }
    Ok(impact)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn package(entries: &[(&str, &[u8])]) -> File {
        let file = tempfile::tempfile().unwrap();
        let encoder = zstd::stream::write::Encoder::new(&file, 1).unwrap();
        let mut archive = tar::Builder::new(encoder);
        for &(name, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(contents.len() as u64);
            archive.append_data(&mut header, name, contents).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap();
        file
    }

    fn root(entries: &[(&str, &[u8])]) -> (tempfile::TempDir, File) {
        let root = tempfile::tempdir().unwrap();
        for &(name, contents) in entries {
            let path = root.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let directory = File::open(root.path()).unwrap();
        (root, directory)
    }

    fn assert_activation(before: &[(&str, &[u8])], after: &[(&str, &[u8])], expected: Value) {
        let (_previous, saved) = root(before);
        let (_current, live) = root(after);
        let archive = package(after);
        let old_paths = before
            .iter()
            .map(|(name, _)| (*name).into())
            .collect::<BTreeSet<_>>();
        let mut actual_paths = old_paths.clone();
        actual_paths.extend(after.iter().map(|(name, _)| (*name).to_owned()));
        let members = BTreeSet::from(["usr/lib/libearly.so".into()]);
        let predicted = project_payloads(&saved, old_paths, [&archive], &members).unwrap();
        let actual = compare_installed(&saved, &live, actual_paths, &members).unwrap();
        assert_eq!(predicted.prediction(), expected);
        assert_eq!(actual.prediction(), expected);
        assert_eq!(predicted.flags(), actual.flags());
    }

    #[test]
    fn runtime_with_unchanged_boot_files_needs_sign_out() {
        let hook = "usr/lib/initcpio/install/enzimos-recovery-mode";
        let config = "usr/lib/modules-load.d/30-controller.conf";
        let shell = "usr/lib/enzimos-desktop/bin/enzimos-shell";
        assert_activation(
            &[(hook, b"hook"), (config, b"config"), (shell, b"old")],
            &[(hook, b"hook"), (config, b"config"), (shell, b"new")],
            json!({"action":"sign-out","reason":"desktop"}),
        );
    }

    #[test]
    fn runtime_with_a_changed_hook_needs_restart() {
        let hook = "usr/lib/initcpio/install/enzimos-recovery-mode";
        let shell = "usr/lib/enzimos-desktop/bin/enzimos-shell";
        assert_activation(
            &[(hook, b"before"), (shell, b"old")],
            &[(hook, b"after"), (shell, b"new")],
            json!({"action":"restart","reason":"boot-files"}),
        );
    }

    #[test]
    fn a_kernel_update_needs_restart() {
        assert_activation(
            &[("usr/lib/modules/1/vmlinuz", b"old")],
            &[("usr/lib/modules/2/vmlinuz", b"new")],
            json!({"action":"restart","reason":"kernel"}),
        );
    }

    #[test]
    fn an_app_update_needs_no_activation() {
        assert_activation(
            &[("usr/bin/calculator", b"old")],
            &[("usr/bin/calculator", b"new")],
            Value::Null,
        );
    }

    #[test]
    fn removal_of_an_initramfs_dependency_needs_restart() {
        assert_activation(
            &[("usr/lib/libearly.so", b"library")],
            &[],
            json!({"action":"restart","reason":"boot-files"}),
        );
    }
}
