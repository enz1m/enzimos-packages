// SPDX-License-Identifier: MIT
//! Keep the running generation selected until the replacement passes confirmation.

use crate::{
    boot_entries, boot_options,
    boot_volume::Volume,
    operation,
    recovery_activation_runtime::{EFI, GUID, efi_guard},
    recovery_boot, root_rebind_boot,
};
use enzimos_platform::{Error, Result, files, json, publication, require};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, time::Duration};

const LOADER: &str = "loader/loader.conf";
const BIOS: &str = "limine/limine.conf";
pub(crate) const DEFAULT_MISMATCH: &str = "boot-default-mismatch";

pub(crate) fn variable(name: &str) -> Result<String> {
    boot_entries::efi_string(&files::read_kernel(
        &Path::new(EFI).join(format!("{name}-{GUID}")),
        8192,
    )?)
}

fn field<'a>(config: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    config
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| Error(format!("missing boot field {name}")))
}

fn require_root(options: &str, root: &str) -> Result<()> {
    require(
        boot_options::subvolume_from_options(options)? == root
            && !options.split_whitespace().any(|word| {
                [
                    "enzimos.recovery=",
                    "enzimos.staged=",
                    "enzimos.run=",
                    "init=",
                    "rdinit=",
                ]
                .iter()
                .any(|prefix| word.starts_with(prefix))
            }),
        DEFAULT_MISMATCH,
    )
}

pub(crate) fn predecessor(
    root: &str,
    volume: &Volume,
    texts: &BTreeMap<String, String>,
) -> Result<bool> {
    let uefi = efi_guard()?;
    let menu = boot_entries::menu(&texts[BIOS])?;
    if uefi {
        let loader = variable("LoaderInfo")?;
        let version = loader
            .strip_prefix("systemd-boot ")
            .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next());
        require(
            version
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|v| v >= 258),
            "rolling boot trials require systemd-boot 258 or newer",
        )?;
        let config = boot_entries::fields(&texts[LOADER], false)?;
        require(
            !config.contains_key("preferred"),
            "boot selection preference requires review",
        )?;
        let default = field(&config, "default")?;
        let selected = variable("LoaderEntrySelected")?;
        for id in [default, &selected] {
            let entry = texts
                .get(&format!("loader/entries/{id}"))
                .ok_or_else(|| Error("a literal managed loader entry is required".into()))?;
            let fields = boot_entries::fields(entry, false)?;
            require_root(field(&fields, "options")?, root)?;
            crate::signed_entry::verify(&fields)?;
            if let Some(uri) = fields.get("efi") {
                retained_payload(volume, uri)?;
            } else {
                retained_payload(volume, field(&fields, "linux")?)?;
                retained_payload(volume, field(&fields, "initrd")?)?;
            }
        }
    } else {
        let entry = boot_entries::fields(&menu.entries[menu.selected - 1].text, true)?;
        require_root(field(&entry, "cmdline")?, root)?;
        for key in ["path", "module_path"] {
            let uri = field(&entry, key)?
                .strip_prefix("boot():")
                .ok_or_else(|| Error("a local BIOS predecessor artifact is required".into()))?;
            retained_payload(volume, uri)?;
        }
    }
    Ok(uefi)
}

fn retained_payload(volume: &Volume, uri: &str) -> Result<()> {
    let relative = uri
        .strip_prefix('/')
        .ok_or_else(|| Error("a local boot artifact is required".into()))?;
    let artifact = volume.artifact(Path::new(relative), 128 * 1024 * 1024)?;
    require(artifact.bytes > 0, "empty boot predecessor artifact")?;
    artifact.recheck()
}

pub(crate) fn with_reboot_on_error(text: &str) -> Result<String> {
    let config = boot_entries::fields(text, false)?;
    if config.get("reboot-on-error").is_some_and(|v| v == "yes") {
        return Ok(text.into());
    }
    let mut result = String::new();
    for line in text.lines() {
        if !line.trim_start().starts_with("reboot-on-error ")
            && !line.trim_start().starts_with("reboot-on-error\t")
        {
            result.push_str(line);
            result.push('\n');
        }
    }
    result.push_str("reboot-on-error yes\n");
    boot_entries::fields(&result, false)?;
    Ok(result)
}

pub(crate) fn arm(generation: &str, volume: &Volume) -> Result<()> {
    arm_flavor(generation, "linux", volume)
}

pub(crate) fn arm_flavor(generation: &str, flavor: &str, volume: &Volume) -> Result<()> {
    require(efi_guard()?, "UEFI boot trial authority changed")?;
    let id = format!("enzimos-{generation}-{flavor}.conf");
    crate::identity::safe_id(&id)?;
    let loader = volume.artifact(Path::new(LOADER), boot_entries::MAX_TEXT as u64)?;
    let entry = volume.artifact(
        Path::new(&format!("loader/entries/{id}")),
        boot_entries::MAX_TEXT as u64,
    )?;
    operation::query(
        "/usr/bin/bootctl",
        &["--esp-path=/boot", "set-oneshot", &id],
        Duration::from_secs(15),
        65536,
        &[0],
    )?;
    require(
        variable("LoaderEntryOneShot")? == id,
        "rolling boot trial selection readback differs",
    )?;
    loader.recheck()?;
    entry.recheck()?;
    volume.recheck()
}

pub(crate) fn promotion(
    texts: &BTreeMap<String, String>,
    trial: &Value,
    flavor: &str,
) -> Result<(String, String)> {
    let generation = json::string(&trial["generation"])?;
    let uefi_initial = json::string(&trial["defaults_before"])?;
    let bios_initial = json::string(&trial["bios_before"])?;
    let before = boot_entries::fields(uefi_initial, false)?;
    let actual = boot_entries::fields(&texts[LOADER], false)?;
    let id = format!("enzimos-{generation}-{flavor}.conf");
    require(
        field(&actual, "default")? == field(&before, "default")?
            || field(&actual, "default")? == id,
        "rolling trial predecessor loader default changed",
    )?;
    let new_bios = bios_promotion(bios_initial, &texts[BIOS], generation, flavor)?;
    let base = if texts[LOADER] == with_reboot_on_error(uefi_initial)? {
        uefi_initial
    } else {
        &texts[LOADER]
    };
    let next_loader = recovery_boot::replace_default(base, "default ", &id)?;
    let next_bios =
        recovery_boot::replace_default(&texts[BIOS], "default_entry: ", &new_bios.to_string())?;
    Ok((next_loader, next_bios))
}

pub(crate) fn promote(
    volume: &Volume,
    texts: &BTreeMap<String, String>,
    next: &(String, String),
    lock: &files::Lock,
) -> Result<()> {
    replace(volume, LOADER, &texts[LOADER], &next.0, lock)?;
    replace(volume, BIOS, &texts[BIOS], &next.1, lock)
}

// Titles are compared: retiring older entries since publication renumbers the
// menu but keeps its selected entry.
fn bios_promotion(initial: &str, current: &str, generation: &str, flavor: &str) -> Result<usize> {
    let selected = |menu: &boot_entries::Menu| {
        menu.selected
            .checked_sub(1)
            .and_then(|index| menu.entries.get(index))
            .map(|entry| entry.title.clone())
    };
    let before = selected(&boot_entries::menu(initial)?);
    let trial = boot_entries::number(current, &format!("enzimOS {generation} {flavor}"))?;
    let current = boot_entries::menu(current)?;
    require(
        (before.is_some() && selected(&current) == before) || current.selected == trial,
        "rolling trial predecessor BIOS default changed",
    )?;
    Ok(trial)
}

pub(crate) fn restore_predecessor(trial: &Value, root: &str, lock: &files::Lock) -> Result<()> {
    if !efi_guard()? {
        return Ok(());
    }
    let volume = Volume::observe()?;
    let original = json::string(&trial["defaults_before"])?;
    let texts = root_rebind_boot::texts(&volume)?;
    let current = &texts[LOADER];
    if current == original || *current != with_reboot_on_error(original)? {
        return Ok(());
    }
    require(
        predecessor(root, &volume, &texts)?,
        "UEFI boot trial authority changed",
    )?;
    replace(&volume, LOADER, current, original, lock)
}

fn replace(
    volume: &Volume,
    name: &str,
    original: &str,
    next: &str,
    lock: &files::Lock,
) -> Result<()> {
    if next == original {
        return Ok(());
    }
    lock.recheck()?;
    volume.writable()?;
    let artifact = volume.artifact(Path::new(name), boot_entries::MAX_TEXT as u64)?;
    require(
        files::read_file(&artifact.file, boot_entries::MAX_TEXT, Some(0), true)?
            == original.as_bytes(),
        "rolling trial default changed before confirmation",
    )?;
    let prepared =
        publication::Prepared::write(&volume.path(Path::new(name))?, next.as_bytes(), 0)?;
    prepared.require_original(&artifact.file)?;
    prepared.commit_authorized(true, &mut || {
        lock.recheck()?;
        volume.writable()
    })?;
    require(
        root_rebind_boot::body(volume, name, boot_entries::MAX_TEXT)? == next.as_bytes(),
        "rolling trial default readback differs",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enables_loader_reboot_without_selecting_an_unconfirmed_entry() {
        let input = "default linux.conf\ntimeout menu-hidden\nreboot-on-error auto\n";
        let changed = with_reboot_on_error(input).unwrap();
        assert_eq!(
            changed,
            "default linux.conf\ntimeout menu-hidden\nreboot-on-error yes\n"
        );
        assert_eq!(with_reboot_on_error(&changed).unwrap(), changed);
    }

    #[test]
    fn promotes_after_older_entries_were_retired() {
        let entry = |title: &str| format!("/{title}\n  protocol: linux\n");
        let menu = |selected: usize, titles: &[&str]| {
            format!(
                "default_entry: {selected}\n{}",
                titles.iter().map(|t| entry(t)).collect::<String>()
            )
        };
        let initial = menu(
            3,
            &[
                "enzimOS old linux",
                "enzimOS old linux-lts",
                "enzimOS running linux",
                "enzimOS new linux",
            ],
        );
        // Retiring "old" since publication renumbers the running entry.
        let current = menu(1, &["enzimOS running linux", "enzimOS new linux"]);
        assert_eq!(
            bios_promotion(&initial, &current, "new", "linux").unwrap(),
            2
        );
        let promoted = menu(2, &["enzimOS running linux", "enzimOS new linux"]);
        assert_eq!(
            bios_promotion(&initial, &promoted, "new", "linux").unwrap(),
            2
        );
        let elsewhere = menu(
            2,
            &[
                "enzimOS running linux",
                "enzimOS other linux",
                "enzimOS new linux",
            ],
        );
        assert!(bios_promotion(&initial, &elsewhere, "new", "linux").is_err());
    }

    #[test]
    fn rejects_a_foreign_or_recovery_predecessor() {
        assert!(require_root("rootflags=subvol=enzimos-root", "enzimos-root").is_ok());
        assert_eq!(
            require_root("rootflags=subvol=other", "enzimos-root")
                .unwrap_err()
                .0,
            DEFAULT_MISMATCH,
        );
        assert!(
            require_root(
                "rootflags=subvol=enzimos-root enzimos.recovery=yes",
                "enzimos-root"
            )
            .is_err()
        );
    }
}
