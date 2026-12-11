// SPDX-License-Identifier: MIT
//! Keep the enzimOS files on the ESP current after an update: the boot loaders
//! of installs without owner signing, the rEFInd background and icons, and
//! installer kernel copies that no boot entry uses any more.
//!
//! Only files that are still ours are replaced: bytes this step wrote before
//! (its receipt on control storage, outside root rollback) or bytes an earlier
//! release shipped. A file the administrator replaced is left and logged.
use super::{State, boot, space};
use crate::{boot_entries, boot_volume::Volume, secure_loader_refresh, update_resources};
use enzimos_platform::{Result, files, json, publication, require};
use serde_json::{Map, Value, json as value};
use std::{collections::BTreeSet, path::Path};

const RECEIPT: &str = "esp-files.json";
const MAX_FILE: u64 = 16 * 1024 * 1024;
/// The atomic publication writer's size bound.
const MAX_WRITE: usize = 2 * 1024 * 1024;
const MARGIN: u64 = super::MIB;
/// Loader and boot art bytes that earlier enzimOS releases installed.
const SHIPPED: &str = include_str!("esp_shipped.txt");
/// Kernel copies the installer writes at the ESP root.
const ROOT_IMAGES: [&str; 4] = [
    "vmlinuz-linux",
    "vmlinuz-linux-lts",
    "initramfs-linux.img",
    "initramfs-linux-lts.img",
];
/// systemd-boot entries the installer writes, unused on Limine (BIOS) installs.
const BIOS_UNUSED_ENTRIES: [&str; 2] =
    ["loader/entries/linux.conf", "loader/entries/linux-lts.conf"];

/// One managed destination and the installed file it follows.
#[derive(Debug, PartialEq, Eq)]
struct Item {
    destination: String,
    source: String,
    /// Write it when it is missing (art), or only replace an existing copy (loaders).
    create: bool,
}

fn shipped() -> BTreeSet<&'static str> {
    SHIPPED
        .lines()
        .map(str::trim)
        .filter(|line| line.len() == 64)
        .collect()
}

fn png(name: &str) -> bool {
    name.len() <= 128
        && name.ends_with(".png")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !name.starts_with('.')
}

/// The art the installer copies: the background, then rEFInd's icons with
/// same-named enzimOS icons taking precedence.
fn art(root: &Path) -> Vec<Item> {
    let mut icons = std::collections::BTreeMap::new();
    for directory in ["usr/share/refind/icons", "usr/share/enzimos-boot"] {
        let Ok(entries) = std::fs::read_dir(root.join(directory)) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str().filter(|name| png(name)) {
                icons.insert(name.to_owned(), format!("/{directory}/{name}"));
            }
        }
    }
    let mut items = vec![Item {
        destination: "EFI/enzimos/background.png".into(),
        source: "/usr/share/enzimos-boot/background.png".into(),
        create: true,
    }];
    items.extend(icons.into_iter().map(|(name, source)| Item {
        destination: format!("EFI/enzimos/icons/{name}"),
        source,
        create: true,
    }));
    items
}

fn loaders() -> Vec<Item> {
    secure_loader_refresh::LOADERS
        .iter()
        .map(|(destination, source)| Item {
            destination: (*destination).into(),
            source: (*source).into(),
            create: false,
        })
        .collect()
}

/// What to do with one destination, given its current and new bytes.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Current,
    Write,
    Skip(&'static str),
}

fn decide(
    current: Option<&str>,
    source: &str,
    recorded: Option<&str>,
    create: bool,
    shipped: &BTreeSet<&str>,
) -> Action {
    match current {
        None if create => Action::Write,
        None => Action::Skip("not installed"),
        Some(sha) if sha == source => Action::Current,
        Some(sha) if recorded == Some(sha) || shipped.contains(sha) => Action::Write,
        Some(_) => Action::Skip("replaced by the administrator"),
    }
}

fn current(volume: &Volume, relative: &str) -> Result<Option<String>> {
    let path = volume.path(Path::new(relative))?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(metadata) if metadata.is_file() => {
            Ok(Some(volume.artifact(Path::new(relative), MAX_FILE)?.sha))
        }
        Ok(_) => Ok(Some(String::new())),
    }
}

fn exists(volume: &Volume, relative: &str) -> Result<bool> {
    match std::fs::symlink_metadata(volume.path(Path::new(relative))?) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) => Ok(metadata.is_file()),
    }
}

fn write(
    volume: &Volume,
    relative: &str,
    body: &[u8],
    replace: bool,
    lock: &files::Lock,
) -> Result<()> {
    let path = volume.path(Path::new(relative))?;
    let parent = Path::new(relative)
        .parent()
        .ok_or_else(|| enzimos_platform::Error("ESP file parent missing".into()))?;
    let prepared = publication::Prepared::write(&path, body, 0)?;
    if replace {
        prepared.require_original(&volume.artifact(Path::new(relative), MAX_FILE)?.file)?;
    }
    prepared.commit_authorized(replace, &mut || {
        lock.recheck()?;
        volume.writable()
    })?;
    volume.directory(parent)?.sync_all()?;
    // FAT records a renamed file's size and first cluster with the file itself.
    std::fs::File::open(&path)?.sync_all()?;
    require(
        volume.artifact(Path::new(relative), MAX_FILE)?.sha == json::sha256(body),
        "ESP file readback differs",
    )
}

fn note(report: &mut Value, list: &str, path: &str) {
    if let Some(rows) = report[list].as_array_mut() {
        rows.push(value!(path));
    }
}

fn refresh_files(
    volume: &Volume,
    items: &[Item],
    receipt: &mut Map<String, Value>,
    lock: &files::Lock,
    report: &mut Value,
) -> Result<()> {
    let known = shipped();
    for item in items {
        let Ok(body) = files::read(Path::new(&item.source), MAX_FILE as usize, Some(0), true)
        else {
            continue;
        };
        let source = json::sha256(&body);
        let present = match current(volume, &item.destination) {
            Ok(present) => present,
            Err(error) => {
                eprintln!("enzimOS boot files: kept {}: {}", item.destination, error.0);
                continue;
            }
        };
        let recorded = receipt.get(&item.destination).and_then(Value::as_str);
        match decide(present.as_deref(), &source, recorded, item.create, &known) {
            Action::Current => {
                receipt.insert(item.destination.clone(), value!(source));
            }
            Action::Skip(reason) => {
                if present.is_some() {
                    eprintln!("enzimOS boot files: kept {}: {reason}", item.destination);
                    report["kept"][&item.destination] = value!(reason);
                }
            }
            Action::Write if body.len() > MAX_WRITE => {
                eprintln!(
                    "enzimOS boot files: {} is too large to update in place",
                    item.destination
                );
            }
            Action::Write => {
                let free = update_resources::available(&volume.directory)?;
                if free < space::add(body.len() as u64, MARGIN)? {
                    eprintln!(
                        "enzimOS boot files: not enough space on the boot partition to update {}",
                        item.destination
                    );
                    report["skipped_space"] = value!(true);
                    return Ok(());
                }
                if Path::new(&item.destination)
                    .parent()
                    .is_some_and(|parent| volume.directory(parent).is_err())
                {
                    continue;
                }
                write(volume, &item.destination, &body, present.is_some(), lock)?;
                receipt.insert(item.destination.clone(), value!(source));
                note(report, "updated", &item.destination);
            }
        }
    }
    Ok(())
}

/// Whether a systemd-boot entry boots only installer kernel copies at the ESP root.
fn installer_entry(text: &str) -> bool {
    let Ok(fields) = boot_entries::fields(text, false) else {
        return false;
    };
    let root_image = |key: &str| {
        fields
            .get(key)
            .map(|path| path.trim().trim_start_matches('/'))
            .is_some_and(|path| ROOT_IMAGES.contains(&path))
    };
    root_image("linux") && root_image("initrd") && !fields.contains_key("uki")
}

/// Whether any boot text names the ESP-root file `name` as a path of its own
/// (`/name` or `boot():/name`), not as the tail of a longer path.
fn referenced(texts: &crate::root_rebind_plan::Texts, name: &str) -> bool {
    texts.values().any(|text| {
        text.split(|c: char| c.is_whitespace() || c == '"')
            .map(|token| token.trim_start_matches("boot():"))
            .any(|token| {
                token
                    .strip_prefix('/')
                    .is_some_and(|path| path.eq_ignore_ascii_case(name))
            })
    })
}

/// On Limine installs, retire the unused systemd-boot kernel entries, then any
/// installer kernel copy at the ESP root that no boot entry names any more.
/// UEFI installs keep the Limine configuration: the boot state inspection reads it.
fn retire_leftovers(
    volume: &Volume,
    uefi: bool,
    lock: &files::Lock,
    report: &mut Value,
) -> Result<()> {
    if !uefi {
        let texts = boot::reference_texts(volume)?;
        for name in BIOS_UNUSED_ENTRIES {
            let Some(text) = texts.get(name) else {
                continue;
            };
            // A Limine install boots through limine.conf; the entry is only a
            // copy the installer wrote for the loader it does not use.
            if installer_entry(text) {
                space::remove_staging(volume, Path::new(name), lock)?;
                note(report, "removed", name);
            }
        }
    }
    let texts = boot::reference_texts(volume)?;
    for name in ROOT_IMAGES {
        if !exists(volume, name)? || referenced(&texts, name) {
            continue;
        }
        space::remove_staging(volume, Path::new(name), lock)?;
        note(report, "removed", name);
    }
    Ok(())
}

/// Refresh enzimOS files on the ESP. Never fails an update: problems are
/// logged and reported, and the next update tries again.
pub(super) fn refresh(state: &State, record: &Value, lock: &files::Lock) -> Value {
    let mut report = value!({"updated":[],"removed":[],"kept":{}});
    let result = (|| -> Result<()> {
        let volume = Volume::observe()?;
        volume.writable()?;
        let uefi = record["boot"]["uefi"] == true;
        let signed = crate::secure_boot::configured()?;
        let mut receipt = state
            .read(RECEIPT, 1 << 20)?
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        if uefi {
            let mut items = art(Path::new("/"));
            if !signed {
                items.extend(loaders());
            }
            refresh_files(&volume, &items, &mut receipt, lock, &mut report)?;
            state.write(RECEIPT, &Value::Object(receipt))?;
            if signed {
                // Owner-signed loaders keep their own receipt and signing step.
                secure_loader_refresh::refresh_locked(&volume, lock)?;
            }
        }
        if report["skipped_space"] != true {
            retire_leftovers(&volume, uefi, lock, &mut report)?;
        }
        volume.sync()
    })();
    if let Err(error) = result {
        eprintln!("enzimOS boot files: refresh stopped: {}", error.0);
        report["error"] = value!(enzimos_platform::diagnostic::bounded(&error.0));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_or_shipped_bytes_are_replaced() {
        let known = BTreeSet::from(["old"]);
        assert_eq!(
            decide(Some("new"), "new", None, true, &known),
            Action::Current
        );
        assert_eq!(
            decide(Some("old"), "new", None, true, &known),
            Action::Write
        );
        assert_eq!(
            decide(Some("mine"), "new", Some("mine"), false, &known),
            Action::Write
        );
        assert!(matches!(
            decide(Some("custom"), "new", Some("mine"), true, &known),
            Action::Skip(_)
        ));
        assert_eq!(decide(None, "new", None, true, &known), Action::Write);
        assert!(matches!(
            decide(None, "new", None, false, &known),
            Action::Skip(_)
        ));
    }

    #[test]
    fn shipped_list_holds_digests_only() {
        let known = shipped();
        assert!(known.len() > 10);
        assert!(known.iter().all(|sha| crate::identity::sha(sha).is_ok()));
    }

    #[test]
    fn only_installer_kernel_entries_count_as_unused_copies() {
        assert!(installer_entry(
            "title enzimOS\nlinux /vmlinuz-linux\ninitrd /initramfs-linux.img\noptions root=x\n"
        ));
        assert!(!installer_entry(
            "title enzimOS\nlinux /enzimos/live-system/a/vmlinuz-linux\ninitrd /enzimos/live-system/a/initramfs-linux.img\noptions root=x\n"
        ));
        assert!(!installer_entry(
            "title mine\nlinux /vmlinuz-custom\ninitrd /initramfs-linux.img\noptions root=x\n"
        ));
    }

    #[test]
    fn a_root_copy_counts_as_used_only_by_its_own_path() {
        let mut texts = crate::root_rebind_plan::Texts::new();
        texts.insert(
            "limine/limine.conf".into(),
            "/enzimOS linux\n    path: boot():/enzimos/live-system/a/vmlinuz-linux\n    module_path: boot():/vmlinuz-linux-lts\n".into(),
        );
        assert!(!referenced(&texts, "vmlinuz-linux"));
        assert!(referenced(&texts, "vmlinuz-linux-lts"));
        texts.insert(
            "loader/entries/x.conf".into(),
            "linux /VMLINUZ-LINUX\n".into(),
        );
        assert!(referenced(&texts, "vmlinuz-linux"));
    }

    #[test]
    fn art_follows_the_installer_precedence() {
        let root = tempfile::tempdir().unwrap();
        for (directory, name) in [
            ("usr/share/refind/icons", "os_linux.png"),
            ("usr/share/refind/icons", "tool_rescue.png"),
            ("usr/share/enzimos-boot", "tool_rescue.png"),
            ("usr/share/enzimos-boot", "background.png"),
            ("usr/share/enzimos-boot", "select-entry.efi"),
        ] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
            std::fs::write(root.path().join(directory).join(name), b"x").unwrap();
        }
        let items = art(root.path());
        let rescue = items
            .iter()
            .find(|item| item.destination == "EFI/enzimos/icons/tool_rescue.png")
            .unwrap();
        assert_eq!(rescue.source, "/usr/share/enzimos-boot/tool_rescue.png");
        assert!(
            items
                .iter()
                .any(|item| item.destination == "EFI/enzimos/icons/background.png")
        );
        assert!(items.iter().all(|item| !item.destination.ends_with(".efi")));
        assert_eq!(items[0].destination, "EFI/enzimos/background.png");
    }
}
