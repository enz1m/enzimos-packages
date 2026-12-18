// SPDX-License-Identifier: MIT
//! Boot inputs changed outside package payloads.
//!
//! Package payloads show when an update changes a boot input. An administrator
//! or a migration can also edit one, such as the console keymap or the splash
//! settings, and no later package names that file. After each live
//! publication, the publisher records the image every default entry boots and
//! the inputs it was built from: each file mkinitcpio copied into the image
//! unchanged, and the configuration and build hooks it read. An update
//! rebuilds the boot images when a booted image or any recorded input differs.
//!
//! The record lives on control storage, which restoring a point does not roll
//! back. It names the exact images it describes. After a restore, or after any
//! publication other than the live publisher's, the booted images differ and
//! the next update rebuilds them once.
use super::{LIMIT, State, impact};
use enzimos_platform::{Result, files};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

const RECORD: &str = "boot-inputs.json";
/// Files mkinitcpio reads that the image does not carry unchanged under the
/// same path: its configuration, presets and hooks, the unlock table, and the
/// console and splash settings its hooks translate. The module option
/// directories are listed so that a new file in them is noticed.
const SOURCES: &[&str] = &[
    "etc/mkinitcpio.conf",
    "etc/mkinitcpio.conf.d",
    "etc/mkinitcpio.d",
    "etc/initcpio",
    "usr/lib/initcpio",
    "etc/crypttab.initramfs",
    "etc/vconsole.conf",
    "etc/modprobe.d",
    "usr/lib/modprobe.d",
    "etc/plymouth",
    "usr/share/plymouth/plymouthd.defaults",
];

fn describe(payload: Option<impact::Payload>) -> String {
    match payload {
        None => "absent".into(),
        Some(impact::Payload::File { mode, digest }) => format!("file {mode:o} {}", hex(&digest)),
        Some(impact::Payload::Link(target)) => format!("link {}", target.display()),
        Some(impact::Payload::Other) => "other".into(),
    }
}

/// The recorded form of `path` in `root`. A path that cannot be inspected is
/// recorded as such, so it cannot make every later update rebuild.
fn current(root: &File, path: &str) -> String {
    impact::installed_payload(root, path).map_or_else(|_| "unreadable".into(), describe)
}

pub(super) fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Every non-directory under the configured sources, or the source itself.
fn sources(root: &File) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for source in SOURCES {
        let top = PathBuf::from(format!("/proc/self/fd/{}/{source}", root.as_raw_fd()));
        match fs::symlink_metadata(&top) {
            Ok(meta) if meta.is_dir() => {
                for (key, entry) in super::tree_listing(root, source, &BTreeSet::new())? {
                    if entry.0 & libc::S_IFMT != libc::S_IFDIR {
                        paths.insert(format!("{source}/{key}"));
                    }
                }
            }
            Ok(_) => {
                paths.insert((*source).to_owned());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                paths.insert((*source).to_owned());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(paths)
}

/// Why the booted images may not reflect the current boot inputs, if they may not.
pub(super) fn changed(
    state: Option<&State>,
    root: &File,
    images: &Value,
) -> Result<Option<String>> {
    let Some(record) = state
        .map(|state| state.read(RECORD, LIMIT))
        .transpose()?
        .flatten()
    else {
        return Ok(Some(
            "no boot inputs are recorded for the booted images".into(),
        ));
    };
    compare(&record, root, images)
}

fn compare(record: &Value, root: &File, images: &Value) -> Result<Option<String>> {
    if record["schema"] != 1 || record["images"] != *images {
        return Ok(Some(
            "the booted images differ from the recorded publication".into(),
        ));
    }
    let Some(inputs) = record["inputs"].as_object() else {
        return Ok(Some("the boot input record is incomplete".into()));
    };
    for (path, recorded) in inputs {
        if recorded.as_str() != Some(current(root, path).as_str()) {
            return Ok(Some(format!("/{path} changed")));
        }
    }
    if let Some(added) = sources(root)?
        .into_iter()
        .find(|path| !inputs.contains_key(path))
    {
        return Ok(Some(format!("/{added} was added")));
    }
    Ok(None)
}

/// Mark the update as boot-changing when the inputs changed.
pub(super) fn observe(
    found: &mut impact::Impact,
    state: Option<&State>,
    root: &File,
    images: &Value,
) {
    // An input that cannot be compared is treated as changed: a rebuild is
    // always safe, while an error would refuse the update.
    let reason = changed(state, root, images)
        .unwrap_or_else(|error| Some(format!("boot inputs cannot be compared: {error}")));
    if let Some(reason) = reason {
        eprintln!("managed live update: boot images will be rebuilt: {reason}");
        found.boot_inputs_changed();
    }
}

/// The inputs of the given images: each regular member identical to the file
/// at the same path in `root`, and every configured source.
fn inputs(root: &File, images: &BTreeMap<String, Vec<u8>>) -> Result<Value> {
    let mut paths = sources(root)?;
    for initrd in images.values() {
        let regular = crate::initramfs::inventory(initrd, &BTreeSet::new())?
            .into_iter()
            .filter(|(_, member)| member.mode & libc::S_IFMT == libc::S_IFREG)
            .map(|(path, _)| path)
            .collect::<BTreeSet<_>>();
        for (path, member) in crate::initramfs::inventory(initrd, &regular)? {
            // A member that cannot be read from the root, or that differs, was
            // generated by a hook; its sources are covered above.
            if let (Some(sha), Ok(Some(impact::Payload::File { digest, .. }))) =
                (member.sha, impact::installed_payload(root, &path))
                && hex(&digest) == sha
            {
                paths.insert(path);
            }
        }
    }
    let mut described = serde_json::Map::new();
    for path in paths {
        let payload = current(root, &path);
        described.insert(path, value!(payload));
    }
    Ok(Value::Object(described))
}

/// Record the inputs of the images the default entries now boot.
pub(super) fn record(state: &State) -> Result<()> {
    let intent = super::boot::intent()?;
    let anchors = super::boot::live_intent(&intent)?;
    let mut digests = value!({});
    let mut images = BTreeMap::new();
    super::boot::visit_initramfs(&intent, &anchors, &mut |flavor, sha, initrd| {
        digests[flavor] = value!(sha);
        images.insert(flavor.to_owned(), initrd.to_vec());
        Ok(())
    })?;
    let root = files::directory(Path::new("/"), Some(0))?;
    let inputs = inputs(&root, &images)?;
    state.write(
        RECORD,
        &value!({"schema":1,"images":digests,"inputs":inputs}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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

    /// A zstd newc initramfs with the given regular members.
    fn initramfs(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut newc = Vec::new();
        for &(name, contents) in entries {
            let member = crate::initramfs::newc(name, contents, 0o100_644).unwrap();
            // Drop each member's trailer, keeping only the last one.
            let trailer = member
                .windows(10)
                .rposition(|window| window == b"TRAILER!!!")
                .unwrap()
                - 110;
            newc.extend_from_slice(&member[..trailer]);
        }
        newc.extend(crate::initramfs::newc("end", b"", 0o100_644).unwrap());
        zstd::stream::encode_all(&newc[..], 1).unwrap()
    }

    const CONSOLE: &str = "etc/vconsole.conf";
    const SPLASH: &str = "etc/plymouth/plymouthd.conf";

    fn recorded(root: &File, image: &[u8]) -> Value {
        let images = BTreeMap::from([("linux".to_owned(), image.to_vec())]);
        value!({"schema":1,"images":{"linux":"image"},"inputs":inputs(root, &images).unwrap()})
    }

    fn published() -> (tempfile::TempDir, File, Value) {
        let (directory, root) = root(&[
            (CONSOLE, b"KEYMAP=us\n"),
            (SPLASH, b"[Daemon]\nTheme=enzimos\n"),
            ("etc/ld.so.cache", b"host cache"),
            ("etc/mkinitcpio.conf", b"HOOKS=(base systemd)\n"),
            (
                "etc/mkinitcpio.conf.d/10-enzimos.conf",
                b"COMPRESSION=zstd\n",
            ),
            ("usr/lib/initcpio/install/systemd", b"build() { :; }\n"),
        ]);
        let image = initramfs(&[
            (CONSOLE, b"KEYMAP=us\n"),
            (SPLASH, b"[Daemon]\nTheme=enzimos\n"),
            ("etc/ld.so.cache", b"generated cache"),
            ("init", b"#!/bin/sh\n"),
        ]);
        let record = recorded(&root, &image);
        (directory, root, record)
    }

    fn compared(record: &Value, root: &File) -> Option<String> {
        compare(record, root, &value!({"linux":"image"})).unwrap()
    }

    #[test]
    fn records_copied_members_and_sources_but_not_generated_members() {
        let (_directory, _root, record) = published();
        let inputs = record["inputs"].as_object().unwrap();
        for path in [
            CONSOLE,
            SPLASH,
            "etc/mkinitcpio.conf",
            "usr/lib/initcpio/install/systemd",
            "etc/crypttab.initramfs",
        ] {
            assert!(inputs.contains_key(path), "{path}");
        }
        assert!(!inputs.contains_key("etc/ld.so.cache"));
        assert!(!inputs.contains_key("init"));
        assert_eq!(inputs["etc/crypttab.initramfs"], "absent");
    }

    #[test]
    fn unchanged_inputs_need_no_rebuild() {
        let (directory, root, record) = published();
        fs::write(directory.path().join("etc/ld.so.cache"), b"refreshed").unwrap();
        fs::write(directory.path().join("etc/hostname"), b"other").unwrap();
        assert_eq!(compared(&record, &root), None);
    }

    #[test]
    fn an_edited_console_or_splash_setting_needs_a_rebuild() {
        for path in [CONSOLE, SPLASH] {
            let (directory, root, record) = published();
            fs::write(directory.path().join(path), b"edited\n").unwrap();
            assert_eq!(compared(&record, &root), Some(format!("/{path} changed")));
        }
    }

    #[test]
    fn a_new_configuration_drop_in_needs_a_rebuild() {
        let (directory, root, record) = published();
        let drop_in = directory.path().join("etc/mkinitcpio.conf.d/20-local.conf");
        fs::create_dir_all(drop_in.parent().unwrap()).unwrap();
        fs::write(drop_in, b"MODULES=(i915)\n").unwrap();
        assert_eq!(
            compared(&record, &root),
            Some("/etc/mkinitcpio.conf.d/20-local.conf was added".into())
        );
    }

    #[test]
    fn a_new_module_option_file_needs_a_rebuild() {
        let (directory, root, record) = published();
        let options = directory.path().join("etc/modprobe.d/local.conf");
        fs::create_dir_all(options.parent().unwrap()).unwrap();
        fs::write(options, b"options snd_hda_intel power_save=0\n").unwrap();
        assert!(compared(&record, &root).is_some_and(|reason| reason.contains("/etc/modprobe.d")));
    }

    #[test]
    fn a_removed_input_needs_a_rebuild() {
        let (directory, root, record) = published();
        fs::remove_file(directory.path().join(CONSOLE)).unwrap();
        assert_eq!(
            compared(&record, &root),
            Some(format!("/{CONSOLE} changed"))
        );
    }

    #[test]
    fn other_booted_images_need_a_rebuild() {
        let (_directory, root, record) = published();
        assert!(
            compare(&record, &root, &value!({"linux":"restored"}))
                .unwrap()
                .is_some()
        );
        assert!(
            changed(None, &root, &value!({"linux":"image"}))
                .unwrap()
                .is_some()
        );
    }
}
