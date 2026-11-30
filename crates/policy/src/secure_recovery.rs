// SPDX-License-Identifier: MIT
//! Owner-signed recovery entries for systemd-boot.
//!
//! On an owner-signed installation shim refuses an unsigned kernel, and the
//! refused load stays in PCR 7 until the next power cycle, so the following
//! normal boot cannot unlock the disk from the TPM. The menu therefore lists
//! recovery only as owner-signed UKIs. They carry no TPM policy binding:
//! recovery asks for the disk passphrase or recovery key.
use crate::{boot_entries, boot_volume::Volume, operation, secure_boot, signed_entry};
use enzimos_platform::{Error, Result, files, require};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, path::Path, time::Duration};

/// Independent recovery environment entry (RAM root from the ESP).
pub const ENVIRONMENT_ENTRY: &str = "enzimos-recovery-env.conf";
/// Command-line recovery of the installed system.
pub const CONSOLE_ENTRY: &str = "enzimos-recovery-console.conf";
const ENVIRONMENT: &str = "enzimos/recovery-env";
const ENVIRONMENT_OPTIONS: &str = "rd.systemd.wants=enzimos-recovery-env-root.service rd.systemd.gpt_auto=no systemd.firstboot=no quiet loglevel=3 lsm=landlock,lockdown,yama,integrity,bpf lockdown=integrity";
/// The environment's initramfs refuses images that differ from these signed digests.
const BASE_MARKER: &str = "enzimos.recovery_env.base_sha256=";
const USR_MARKER: &str = "enzimos.recovery_env.usr_sha256=";
const IMAGE_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
/// Pulled in only by this command line; it selects the authenticated console
/// before Plymouth, greetd or the recovery console unit starts.
pub const CONSOLE_REQUEST: &str =
    "enzimos.boot-request=recovery-console systemd.wants=enzimos-recovery-console-request.service";

/// The signed environment entry's source text for the image digests.
///
/// # Errors
///
/// Fails when a digest is not lowercase SHA-256.
pub fn environment_text(base: &str, usr: &str) -> Result<String> {
    crate::identity::sha(base)?;
    crate::identity::sha(usr)?;
    Ok(format!(
        "title enzimOS Recovery\nlinux /{ENVIRONMENT}/vmlinuz\ninitrd /{ENVIRONMENT}/initrd.img\noptions {ENVIRONMENT_OPTIONS} {BASE_MARKER}{base} {USR_MARKER}{usr}\n"
    ))
}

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
        let artifact = volume.artifact(
            &Path::new("loader/entries").join(&name),
            boot_entries::MAX_TEXT as u64,
        )?;
        let body = files::read_file(&artifact.file, boot_entries::MAX_TEXT, Some(0), true)?;
        let text = String::from_utf8(body).map_err(|_| Error("loader entry encoding".into()))?;
        artifact.recheck()?;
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
    let wrapped = signed_entry::wrap_locked(text, lock)?;
    require(
        signed(&wrapped),
        "recovery entry signing produced no owner UKI",
    )?;
    let previous = entries.get(name).cloned();
    if previous.as_deref() == Some(wrapped.as_str()) {
        return Ok(false);
    }
    let directory = volume.directory(Path::new("loader/entries"))?;
    let mode = files::public_file_mode(&directory)?;
    lock.recheck()?;
    files::atomic_relative(
        &directory,
        Path::new(name),
        wrapped.as_bytes(),
        mode,
        Some(0),
        true,
        boot_entries::MAX_TEXT,
    )?;
    directory.sync_all()?;
    entries.insert(name.into(), wrapped);
    if let Some(old) = previous
        .as_deref()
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
    Ok(true)
}

fn retire(volume: &Volume, entries: &mut BTreeMap<String, String>, name: &str) -> Result<bool> {
    if entries.remove(name).is_none() {
        return Ok(false);
    }
    remove(volume, &Path::new("loader/entries").join(name))?;
    Ok(true)
}

/// Publish the owner-signed recovery entries, and never leave an unsigned one.
///
/// # Errors
///
/// Fails when the ESP, owner key or default entry cannot be used, or signing fails. An unsigned
/// environment entry is removed before any signing is attempted.
pub fn publish_entries() -> Result<Value> {
    operation::root_only()?;
    if !secure_boot::configured()? {
        return Ok(value!({"status":"unsigned-boot","changed":[]}));
    }
    // Starts at boot beside other policy units; wait for them.
    let lock = operation::lock_wait(Duration::from_secs(900))?;
    let volume = Volume::observe()?;
    volume.writable()?;
    crate::secure_owner_source::Owner::observe()?
        .publish_enrollment_certificate(&volume, &mut || lock.recheck())?;
    let mut entries = read_entries(&volume)?;
    let mut changed = Vec::new();
    for name in [ENVIRONMENT_ENTRY, CONSOLE_ENTRY] {
        if entries.get(name).is_some_and(|text| !signed(text))
            && retire(&volume, &mut entries, name)?
        {
            changed.push(value!({"entry":name,"action":"removed-unsigned"}));
        }
    }
    let images =
        ["vmlinuz", "initrd.img", "base.sfs", "usr.sfs"].map(|f| format!("{ENVIRONMENT}/{f}"));
    let present = images
        .iter()
        .map(
            |f| match std::fs::symlink_metadata(volume.path(Path::new(f))?) {
                Ok(m) => Ok(m.is_file()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(Error::from(e)),
            },
        )
        .collect::<Result<Vec<_>>>()?;
    if present.iter().all(|p| *p) {
        let base = volume.artifact(Path::new(&images[2]), IMAGE_LIMIT)?;
        let usr = volume.artifact(Path::new(&images[3]), IMAGE_LIMIT)?;
        // Loop devices round down to whole sectors; the initramfs hashes the device it mounts.
        require(
            base.bytes % 512 == 0 && usr.bytes % 512 == 0,
            "recovery images must be sector aligned",
        )?;
        let text = environment_text(&base.sha, &usr.sha)?;
        base.recheck()?;
        usr.recheck()?;
        if publish(&volume, &lock, &mut entries, ENVIRONMENT_ENTRY, &text)? {
            changed.push(value!({"entry":ENVIRONMENT_ENTRY,"action":"signed"}));
        }
    } else if retire(&volume, &mut entries, ENVIRONMENT_ENTRY)? {
        changed.push(value!({"entry":ENVIRONMENT_ENTRY,"action":"removed-incomplete"}));
    }
    let loader = files::read(Path::new("/boot/loader/loader.conf"), 65536, Some(0), false)?;
    let loader = String::from_utf8(loader).map_err(|_| Error("loader.conf encoding".into()))?;
    let default = boot_entries::fields(&loader, false)?
        .get("default")
        .cloned()
        .ok_or_else(|| Error("literal default entry required".into()))?;
    require(
        default != CONSOLE_ENTRY && default != ENVIRONMENT_ENTRY,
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
        let text = environment_text(&"a".repeat(64), &"b".repeat(64)).unwrap();
        let fields = boot_entries::fields(&text, false).unwrap();
        assert_eq!(fields["linux"], "/enzimos/recovery-env/vmlinuz");
        assert_eq!(fields["initrd"], "/enzimos/recovery-env/initrd.img");
        let options = &fields["options"];
        assert!(options.contains(&format!("{BASE_MARKER}{}", "a".repeat(64))));
        assert!(options.contains(&format!("{USR_MARKER}{}", "b".repeat(64))));
        assert!(!options.contains("enzimos.pcr-policy="));
        assert!(!options.split_whitespace().any(|w| w.starts_with("root=")));
        assert!(environment_text("A", &"b".repeat(64)).is_err());
    }

    #[test]
    fn only_owner_ukis_count_as_signed_recovery() {
        assert!(signed(DEFAULT));
        assert!(!signed(
            "title enzimOS Recovery\nlinux /enzimos/recovery-env/vmlinuz\ninitrd /enzimos/recovery-env/initrd.img\noptions quiet\n"
        ));
    }
}
