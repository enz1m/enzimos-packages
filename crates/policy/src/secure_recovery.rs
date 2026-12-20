// SPDX-License-Identifier: MIT
//! Recovery entries: owner-signed for systemd-boot, and the BIOS menu's copy.
//!
//! Shim refusal can change PCR 7. Publish only owner-signed recovery UKIs,
//! which require the disk passphrase or recovery key.
use crate::{
    boot_entries, boot_options, boot_volume::Volume, limine_default, operation, secure_boot,
    signed_entry,
};
use enzimos_platform::{Error, Result, files, require};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, path::Path, time::Duration};

/// Independent recovery environment entry (RAM root from the ESP).
pub const ENVIRONMENT_ENTRY: &str = "enzimos-recovery-env.conf";
/// Command-line recovery of the installed system.
pub const CONSOLE_ENTRY: &str = "enzimos-recovery-console.conf";
pub(crate) const ENVIRONMENT_TITLE: &str = "enzimOS Recovery";
pub(crate) const ENVIRONMENT_BACKUP: &str = "enzimos-recovery-env-previous.conf";
const ENVIRONMENT: &str = "enzimos/recovery-env";
pub(crate) const ENVIRONMENT_DIRECTORIES: [&str; 3] = [
    ENVIRONMENT,
    "enzimos/recovery-env-a",
    "enzimos/recovery-env-b",
];
pub(crate) const ENVIRONMENT_IMAGES: [&str; 4] = ["vmlinuz", "initrd.img", "base.sfs", "usr.sfs"];

pub(crate) fn environment_directory(text: &str) -> Result<&'static str> {
    let fields = boot_entries::fields(text, false)?;
    ENVIRONMENT_DIRECTORIES
        .into_iter()
        .find(|path| {
            let slot = path.strip_prefix("enzimos/recovery-env-");
            fields.get("linux") == Some(&format!("/{path}/vmlinuz"))
                && fields.get("initrd") == Some(&format!("/{path}/initrd.img"))
                && fields.get("options").is_some_and(|options| {
                    let mut slots = options
                        .split_whitespace()
                        .filter_map(|word| word.strip_prefix("enzimos.recovery_env.slot="));
                    slots.next() == slot && slots.next().is_none()
                })
        })
        .ok_or_else(|| Error("invalid recovery environment image directory".into()))
}

fn environment_source(directory: &str, digests: Option<(&str, &str)>) -> Result<String> {
    let mut options = String::from(ENVIRONMENT_OPTIONS);
    if let Some(slot) = directory.strip_prefix("enzimos/recovery-env-") {
        options.push_str(&format!(" enzimos.recovery_env.slot={slot}"));
    }
    if let Some((base, usr)) = digests {
        options.push_str(" lsm=landlock,lockdown,yama,integrity,bpf lockdown=integrity");
        crate::identity::sha(base)?;
        crate::identity::sha(usr)?;
        options.push_str(&format!(" {BASE_MARKER}{base} {USR_MARKER}{usr}"));
    }
    Ok(format!(
        "title {ENVIRONMENT_TITLE}\nlinux /{directory}/vmlinuz\ninitrd /{directory}/initrd.img\noptions {options}\n"
    ))
}
const ENVIRONMENT_OPTIONS: &str = "rd.systemd.wants=enzimos-recovery-env-root.service rd.systemd.gpt_auto=no systemd.firstboot=no quiet splash plymouth.ignore-serial-consoles loglevel=3 rd.systemd.show_status=error systemd.show_status=error vt.global_cursor_default=0";
/// The environment's initramfs refuses images that differ from these signed digests.
const BASE_MARKER: &str = "enzimos.recovery_env.base_sha256=";
const USR_MARKER: &str = "enzimos.recovery_env.usr_sha256=";
const IMAGE_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
/// Pulled in only by this command line; it selects the authenticated console
/// before Plymouth, greetd or the recovery console unit starts.
pub const CONSOLE_REQUEST: &str =
    "enzimos.boot-request=recovery-console systemd.wants=enzimos-recovery-console-request.service";

/// The console entry's source text derived from the signed default entry `default`.
///
/// # Errors
///
/// Fails when the default entry is not an owner-signed entry with its kernel, initramfs and
/// command line, or already carries a boot request.
pub fn console_text(default: &str) -> Result<String> {
    let fields = boot_entries::fields(default, false)?;
    let field = |key: &str| {
        fields
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| Error("signed default entry incomplete".into()))
    };
    require(
        field("uki")?.starts_with("/enzimos/secure-boot/"),
        "console recovery requires an owner-signed default entry",
    )?;
    let words = field("options")?
        .split_whitespace()
        .filter(|word| !word.starts_with("enzimos.pcr-policy="))
        .collect::<Vec<_>>();
    require(
        !words.iter().any(|word| {
            word.starts_with("enzimos.boot-request=") || word.starts_with("systemd.wants=")
        }),
        "default entry already carries a boot request",
    )?;
    let options = format!("{} {CONSOLE_REQUEST}", words.join(" "));
    crate::recovery_records::command_line(&options)?;
    Ok(format!(
        "title enzimOS Command-line recovery\nlinux {}\ninitrd {}\noptions {options}\n",
        field("linux")?,
        field("initrd")?
    ))
}

/// Whether `text` is an entry this module would accept as already owner-signed recovery.
fn signed(text: &str) -> bool {
    boot_entries::fields(text, false).is_ok_and(|f| {
        f.get("uki")
            .is_some_and(|u| u.starts_with("/enzimos/secure-boot/"))
    })
}

fn read_entries(volume: &Volume) -> Result<BTreeMap<String, String>> {
    let directory = volume.directory(Path::new("loader/entries"))?;
    let mut result = BTreeMap::new();
    for name in files::directory_names(&directory, 256)? {
        let name = name
            .into_string()
            .map_err(|_| Error("loader entry name encoding".into()))?;
        if !name.ends_with(".conf") || name.starts_with('.') {
            continue;
        }
        crate::identity::safe_id(&name)?;
        let relative = Path::new("loader/entries").join(&name);
        let body = volume
            .read_optional_config(&relative, boot_entries::MAX_TEXT)?
            .ok_or_else(|| Error("loader entry disappeared".into()))?;
        let recovery = matches!(
            name.as_str(),
            ENVIRONMENT_ENTRY | ENVIRONMENT_BACKUP | CONSOLE_ENTRY
        );
        if body.is_empty() && recovery {
            continue;
        }
        require(!body.is_empty(), "empty loader entry")?;
        let text = match String::from_utf8(body) {
            Ok(text) => text,
            Err(_) if name == ENVIRONMENT_ENTRY || name == ENVIRONMENT_BACKUP => String::new(),
            Err(_) => return Err(Error("loader entry encoding".into())),
        };
        result.insert(name, text);
    }
    Ok(result)
}

fn remove(volume: &Volume, relative: &Path) -> Result<()> {
    let artifact = volume.artifact(relative, IMAGE_LIMIT)?;
    let path = artifact.path.clone();
    artifact.recheck()?;
    std::fs::remove_file(&path)?;
    volume
        .directory(relative.parent().unwrap_or_else(|| Path::new("")))?
        .sync_all()?;
    Ok(())
}

/// Replace `name` with the signed rendering of `text`, removing a superseded
/// recovery UKI that no other entry references.
fn publish(
    volume: &Volume,
    lock: &files::Lock,
    entries: &mut BTreeMap<String, String>,
    name: &str,
    text: &str,
) -> Result<bool> {
    let wrapped = signed_entry::wrap_generated_recovery(text, lock)?;
    require(
        signed(&wrapped),
        "recovery entry signing produced no owner UKI",
    )?;
    let previous = entries.get(name).cloned();
    if previous.as_deref() == Some(wrapped.as_str()) {
        return Ok(false);
    }
    write_entry(volume, lock, name, &wrapped)?;
    entries.insert(name.into(), wrapped);
    remove_unused_uki(volume, entries, previous.as_deref())?;
    Ok(true)
}

fn write_entry(volume: &Volume, lock: &files::Lock, name: &str, text: &str) -> Result<()> {
    let directory = volume.directory(Path::new("loader/entries"))?;
    let mode = files::public_file_mode(&directory)?;
    lock.recheck()?;
    files::atomic_relative(
        &directory,
        Path::new(name),
        text.as_bytes(),
        mode,
        Some(0),
        true,
        boot_entries::MAX_TEXT,
    )?;
    directory.sync_all()?;
    require(
        volume
            .read_optional_config(
                &Path::new("loader/entries").join(name),
                boot_entries::MAX_TEXT,
            )?
            .as_deref()
            == Some(text.as_bytes()),
        "published recovery entry differs",
    )
}

fn remove_unused_uki(
    volume: &Volume,
    entries: &BTreeMap<String, String>,
    previous: Option<&str>,
) -> Result<()> {
    if let Some(old) = previous
        .and_then(|t| boot_entries::fields(t, false).ok())
        .and_then(|f| f.get("uki").cloned())
        .filter(|uki| uki.starts_with("/enzimos/secure-boot/"))
    {
        let referenced = entries
            .values()
            .any(|t| boot_entries::fields(t, false).is_ok_and(|f| f.get("uki") == Some(&old)));
        if !referenced {
            remove(volume, Path::new(old.trim_start_matches('/')))?;
        }
    }
    Ok(())
}

fn replace_environment(
    volume: &Volume,
    lock: &files::Lock,
    entries: &mut BTreeMap<String, String>,
    text: String,
    owner_signed: bool,
) -> Result<bool> {
    let previous = entries.get(ENVIRONMENT_ENTRY).cloned();
    let changed = previous.as_deref() != Some(&text);
    if changed {
        // Keep a separately synced entry through the FAT rename of the primary entry.
        if !entries
            .get(ENVIRONMENT_BACKUP)
            .is_some_and(|text| environment_directory(text).is_ok())
            && let Some(old) = previous
                .as_ref()
                .filter(|old| environment_directory(old).is_ok() && (!owner_signed || signed(old)))
        {
            write_entry(volume, lock, ENVIRONMENT_BACKUP, old)?;
            entries.insert(ENVIRONMENT_BACKUP.into(), old.clone());
        }
        write_entry(volume, lock, ENVIRONMENT_ENTRY, &text)?;
        entries.insert(ENVIRONMENT_ENTRY.into(), text);
    }
    let backup = entries.get(ENVIRONMENT_BACKUP).cloned();
    if retire(volume, entries, ENVIRONMENT_BACKUP)? {
        remove_unused_uki(volume, entries, backup.as_deref())?;
    }
    if changed && previous != backup {
        remove_unused_uki(volume, entries, previous.as_deref())?;
    }
    Ok(changed)
}

/// The BIOS menu `body` with the recovery environment of the loader entry `entry`.
/// Limine does not report its boot partition, so the options name it.
fn environment_menu(body: &str, entry: &str, partition: &str) -> Result<String> {
    let directory = environment_directory(entry)?;
    let fields = boot_entries::fields(entry, false)?;
    let text = format!(
        "/{ENVIRONMENT_TITLE}\n    protocol: linux\n    path: boot():/{directory}/vmlinuz\n    module_path: boot():/{directory}/initrd.img\n    cmdline: {} enzimos.recovery_env=PARTUUID={partition}\n",
        fields["options"]
    );
    let menu = boot_entries::menu(body)?;
    let mut next = menu.header;
    let mut found = false;
    for entry in menu.entries {
        if entry.title == ENVIRONMENT_TITLE {
            found = true;
            next.push_str(&text);
        } else {
            next.push_str(&entry.text);
        }
    }
    if !found {
        if !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(&text);
    }
    boot_entries::menu(&next)?;
    Ok(next)
}

/// Whether the menu's default entry starts the running system. An unfinished update or
/// restore selects another root and compares the menu with its own copy.
fn starts_running_system(menu: &boot_entries::Menu, running: &str) -> bool {
    boot_entries::fields(&menu.entries[menu.selected - 1].text, true)
        .ok()
        .and_then(|fields| fields.get("cmdline").cloned())
        .and_then(|options| boot_options::subvolume_from_options(&options).ok())
        .is_some_and(|root| {
            boot_options::subvolume_from_options(running).is_ok_and(|other| other == root)
        })
}

/// Bring the BIOS menu in line with the published recovery entry.
fn publish_environment_menu(volume: &Volume, lock: &files::Lock, entry: &str) -> Result<bool> {
    // The first recovery image is retried against the menu it started with.
    if Path::new(operation::CONTROL)
        .join("recovery-image-pending")
        .try_exists()?
    {
        return Ok(false);
    }
    let read = || {
        volume
            .read_optional_config(Path::new(limine_default::MENU), boot_entries::MAX_TEXT)?
            .map(|body| {
                String::from_utf8(body).map_err(|_| Error("Limine configuration encoding".into()))
            })
            .transpose()
    };
    let bios = !Path::new("/sys/firmware/efi").is_dir();
    if bios {
        limine_default::recover(volume, lock)?;
    }
    let Some(body) = read()? else {
        return Ok(false);
    };
    let menu = boot_entries::menu(&body)?;
    if !bios
        && !menu
            .entries
            .iter()
            .any(|entry| entry.title == ENVIRONMENT_TITLE)
    {
        return Ok(false);
    }
    let running = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let running =
        std::str::from_utf8(&running).map_err(|_| Error("kernel options encoding".into()))?;
    if !starts_running_system(&menu, running) {
        return Ok(false);
    }
    let next = environment_menu(&body, entry, &volume.partition()?)?;
    limine_default::replace(volume, &body, &next, lock)?;
    Ok(body != next)
}

fn retire(volume: &Volume, entries: &mut BTreeMap<String, String>, name: &str) -> Result<bool> {
    if entries.remove(name).is_none() {
        return Ok(false);
    }
    remove(volume, &Path::new("loader/entries").join(name))?;
    Ok(true)
}

/// Publish a selected recovery image slot or refresh the owner-signed recovery entries.
///
/// # Errors
///
/// Fails when the ESP, owner key or default entry cannot be used, or signing fails.
pub fn publish_entries(slot: Option<&str>) -> Result<Value> {
    operation::root_only()?;
    let directory = match slot {
        Some("legacy") => Some(ENVIRONMENT),
        Some("a") => Some(ENVIRONMENT_DIRECTORIES[1]),
        Some("b") => Some(ENVIRONMENT_DIRECTORIES[2]),
        None => None,
        _ => return Err(Error("invalid recovery environment slot".into())),
    };
    let owner_signed = secure_boot::configured()?;
    if !owner_signed && directory.is_none() {
        return Ok(value!({"status":"unsigned-boot","changed":[]}));
    }
    // Starts at boot beside other policy units; wait for them.
    let lock = operation::lock_wait(Duration::from_secs(900))?;
    let volume = Volume::observe()?;
    volume.writable()?;
    if owner_signed {
        crate::secure_owner_source::Owner::observe()?
            .publish_enrollment_certificate(&volume, &mut || lock.recheck())?;
    }
    let mut entries = read_entries(&volume)?;
    let directory = directory.unwrap_or_else(|| {
        [ENVIRONMENT_ENTRY, ENVIRONMENT_BACKUP]
            .iter()
            .find_map(|name| environment_directory(entries.get(*name)?).ok())
            .unwrap_or(ENVIRONMENT)
    });
    let mut changed = Vec::new();
    let images = ENVIRONMENT_IMAGES.map(|f| format!("{directory}/{f}"));
    let present = images.iter().try_fold(true, |present, image| {
        let path = volume.path(Path::new(image))?;
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(present && m.is_file() && m.len() > 0),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::from(e)),
        }
    })?;
    if present {
        let text = if owner_signed {
            let base = volume.artifact(Path::new(&images[2]), IMAGE_LIMIT)?;
            let usr = volume.artifact(Path::new(&images[3]), IMAGE_LIMIT)?;
            // Loop devices round down to whole sectors; the initramfs hashes the device it mounts.
            require(
                base.bytes % 512 == 0 && usr.bytes % 512 == 0,
                "recovery images must be sector aligned",
            )?;
            let text = environment_source(directory, Some((&base.sha, &usr.sha)))?;
            let wrapped = signed_entry::wrap_generated_recovery(&text, &lock)?;
            require(
                signed(&wrapped),
                "recovery entry signing produced no owner UKI",
            )?;
            base.recheck()?;
            usr.recheck()?;
            wrapped
        } else {
            environment_source(directory, None)?
        };
        if replace_environment(&volume, &lock, &mut entries, text, owner_signed)? {
            changed.push(value!({"entry":ENVIRONMENT_ENTRY,"action":"published"}));
        }
        if publish_environment_menu(&volume, &lock, &entries[ENVIRONMENT_ENTRY])? {
            changed.push(value!({"entry":limine_default::MENU,"action":"published"}));
        }
    } else {
        require(
            slot.is_none(),
            "replacement recovery environment is incomplete",
        )?;
        if entries
            .get(ENVIRONMENT_ENTRY)
            .is_some_and(|text| !signed(text))
        {
            retire(&volume, &mut entries, ENVIRONMENT_ENTRY)?;
        }
    }
    if !owner_signed {
        return Ok(value!({"status":"unsigned-boot","changed":changed}));
    }
    if entries.get(CONSOLE_ENTRY).is_some_and(|text| !signed(text)) {
        retire(&volume, &mut entries, CONSOLE_ENTRY)?;
    }
    if slot.is_some() {
        return Ok(
            value!({"status":"owner-signed-recovery-published","changed":changed,"tpm_bound":false}),
        );
    }
    let default = crate::loader_default::observed_entry(&volume)?;
    require(
        !matches!(
            default.as_str(),
            CONSOLE_ENTRY | ENVIRONMENT_ENTRY | ENVIRONMENT_BACKUP
        ),
        "recovery entry cannot be the default",
    )?;
    let source = entries
        .get(&default)
        .ok_or_else(|| Error("default entry missing".into()))?
        .clone();
    let text = console_text(&source)?;
    if publish(&volume, &lock, &mut entries, CONSOLE_ENTRY, &text)? {
        changed.push(value!({"entry":CONSOLE_ENTRY,"action":"signed","default":default}));
    }
    volume.recheck()?;
    lock.recheck()?;
    Ok(value!({"status":"owner-signed-recovery-published","changed":changed,"tpm_bound":false}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: &str = "title enzimOS (linux)\n# enzimos-source-linux /vmlinuz-linux\n# enzimos-source-initrd /initramfs-linux.img\noptions root=/dev/mapper/enzimos-crypt rootflags=subvol=enzimos-root rw quiet lockdown=integrity enzimos.pcr-policy=9f0455617edd62146edb9953dd05a9e1bcc2354ac16d9e47849456a028940c45 panic=10\nuki /enzimos/secure-boot/7c4fd264a6289505d23d8710cce1f37a13ddc11f7eb01446c9e4305ddfc9ee7b.efi\n";

    #[test]
    fn console_recovery_drops_the_tpm_binding_and_requests_the_console() {
        let text = console_text(DEFAULT).unwrap();
        let fields = boot_entries::fields(&text, false).unwrap();
        assert_eq!(fields["linux"], "/vmlinuz-linux");
        assert_eq!(fields["initrd"], "/initramfs-linux.img");
        assert!(!fields.contains_key("uki"));
        let options = &fields["options"];
        assert!(!options.contains("enzimos.pcr-policy="));
        assert!(options.contains("rootflags=subvol=enzimos-root"));
        assert!(options.ends_with(CONSOLE_REQUEST));
    }

    #[test]
    fn console_recovery_requires_a_signed_default() {
        let unsigned = DEFAULT
            .lines()
            .filter(|l| !l.starts_with("uki "))
            .collect::<Vec<_>>()
            .join("\n");
        let unsigned = unsigned.replace("# enzimos-source-", "");
        assert!(console_text(&unsigned).is_err());
        let requested =
            DEFAULT.replace("panic=10", "panic=10 enzimos.boot-request=recovery-console");
        assert!(console_text(&requested).is_err());
    }

    #[test]
    fn environment_entry_binds_both_images_without_a_tpm_policy() {
        let text =
            environment_source(ENVIRONMENT, Some((&"a".repeat(64), &"b".repeat(64)))).unwrap();
        let fields = boot_entries::fields(&text, false).unwrap();
        assert_eq!(fields["linux"], "/enzimos/recovery-env/vmlinuz");
        assert_eq!(fields["initrd"], "/enzimos/recovery-env/initrd.img");
        let options = &fields["options"];
        assert!(options.contains(&format!("{BASE_MARKER}{}", "a".repeat(64))));
        assert!(options.contains(&format!("{USR_MARKER}{}", "b".repeat(64))));
        assert!(!options.contains("enzimos.pcr-policy="));
        assert!(!options.split_whitespace().any(|w| w.starts_with("root=")));
        assert!(environment_source(ENVIRONMENT, Some(("A", &"b".repeat(64)))).is_err());
    }

    #[test]
    fn recovery_entry_only_accepts_matching_fixed_slots() {
        for directory in ENVIRONMENT_DIRECTORIES {
            let text = environment_source(directory, None).unwrap();
            assert_eq!(environment_directory(&text).unwrap(), directory);
        }
        let text = environment_source(ENVIRONMENT_DIRECTORIES[1], None).unwrap();
        assert!(environment_directory(&text.replace(".slot=a", ".slot=b")).is_err());
        assert!(
            environment_directory(
                &text.replace("/recovery-env-a/initrd", "/recovery-env-b/initrd")
            )
            .is_err()
        );
    }

    #[test]
    fn bios_menu_lists_one_recovery_environment_and_keeps_its_default() {
        let menu = "timeout: 3\ndefault_entry: 1\n/enzimOS linux\n    protocol: linux\n    path: boot():/vmlinuz-linux\n    cmdline: root=UUID=1 rootflags=subvol=enzimos-root\n";
        let partition = "11111111-2222-4333-8444-555555555555";
        let publish = |menu: &str, slot| {
            let entry = environment_source(ENVIRONMENT_DIRECTORIES[slot], None).unwrap();
            environment_menu(menu, &entry, partition).unwrap()
        };
        let first = publish(menu, 1);
        assert!(first.starts_with(menu));
        let second = boot_entries::menu(&publish(&first, 2)).unwrap();
        assert_eq!((second.selected, second.entries.len()), (1, 2));
        let fields = boot_entries::fields(&second.entries[1].text, true).unwrap();
        assert_eq!(fields["path"], "boot():/enzimos/recovery-env-b/vmlinuz");
        let options = &fields["cmdline"];
        assert!(options.contains(".slot=b "));
        assert!(options.ends_with(&format!(" enzimos.recovery_env=PARTUUID={partition}")));
        assert!(starts_running_system(
            &second,
            "rootflags=subvol=enzimos-root quiet"
        ));
        assert!(!starts_running_system(
            &second,
            "rootflags=subvol=restored-1 quiet"
        ));
    }

    #[test]
    fn only_owner_ukis_count_as_signed_recovery() {
        assert!(signed(DEFAULT));
        assert!(!signed(
            "title enzimOS Recovery\nlinux /enzimos/recovery-env/vmlinuz\ninitrd /enzimos/recovery-env/initrd.img\noptions quiet\n"
        ));
    }
}
