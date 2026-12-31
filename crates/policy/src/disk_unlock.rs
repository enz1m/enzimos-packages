// SPDX-License-Identifier: MIT
//! Enroll only the running system's LUKS2 root from its authenticated measured boot.
use crate::{
    boot_entries, boot_volume::Volume, operation, pe, recovery_devices::Block, recovery_key,
    recovery_run_stage, secure_boot, signed_entry, storage_runtime::Guard,
};
use enzimos_platform::{Error, Result, accounts, files, json, memfile, process, require};
use serde_json::{Value, json as value};
use std::{os::fd::AsFd, path::Path, time::Duration};
use zeroize::Zeroizing;

const CRYPTSETUP: &str = "/usr/bin/cryptsetup";
const ENROLL: &str = "/usr/bin/systemd-cryptenroll";
const REENROLLED: &str = "/run/enzimos/disk-unlock-reenrolled";
const OWNER_DIRECTORY: &str = "/var/lib/enzimos-disk-unlock";
const OWNER: &str = "/var/lib/enzimos-disk-unlock/owner";
/// The disk and the slot of a recovery key that is being added.
const ADDING: &str = "/var/lib/enzimos-disk-unlock/recovery-key-slot";
const PASSPHRASE_SLOT: &str = "0";
/// Marks a slot as made here before its token exists, by a count that no other tool uses. A
/// recovery key is random and long, so it needs no slow derivation.
const RECOVERY_ITERATIONS: &str = "1009";
const PIN_ENROLL: &str =
    "IFS= read -r NEWPIN || exit 2; export NEWPIN; exec /usr/bin/systemd-cryptenroll \"$@\"";

fn efi(name: &str) -> Result<Vec<u8>> {
    let path = Path::new(crate::recovery_activation_runtime::EFI).join(format!(
        "{name}-{}",
        crate::recovery_activation_runtime::GUID
    ));
    files::read_kernel(&path, 8192)
}

/// Why this boot cannot enroll the TPM, as a code for [`status`].
fn unmeasured_boot() -> Result<Option<&'static str>> {
    if !std::fs::symlink_metadata("/dev/tpmrm0").is_ok_and(|metadata| {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_char_device()
    }) {
        return Ok(Some("no-tpm"));
    }
    if secure_boot::mode()?.as_deref() != Some("shim-mok-uki") {
        return Ok(Some("signing-not-set-up"));
    }
    if !secure_boot::enforcing_shim()? {
        return Ok(Some("secure-boot-off"));
    }
    let lockdown = files::read_kernel(Path::new("/sys/kernel/security/lockdown"), 256)?;
    let locked = std::str::from_utf8(&lockdown)
        .is_ok_and(|mode| mode.contains("[integrity]") || mode.contains("[confidentiality]"));
    Ok((!locked).then_some("secure-boot-off"))
}

/// Whether this boot completed PCR 7. A token bound to an incomplete value fails at the next boot.
fn separator_measured() -> bool {
    std::fs::read("/run/log/systemd/tpm2-measure.log").is_ok_and(|log| {
        log.split(|byte| *byte == 0x1e)
            .filter_map(|record| serde_json::from_slice::<Value>(record).ok())
            .any(|record| record["pcr"] == 7 && record["content"]["string"] == "os-separator")
    })
}

fn measured_boot() -> Result<bool> {
    Ok(unmeasured_boot()?.is_none())
}

fn current_uki(guard: &Guard) -> Result<signed_entry::Verification> {
    let selected = boot_entries::efi_string(&efi("LoaderEntrySelected")?)?;
    crate::identity::safe_id(&selected)?;
    require(selected.ends_with(".conf"), "managed boot entry required")?;
    let volume = Volume::observe()?;
    let entry = volume.artifact(&Path::new("loader/entries").join(selected), 65536)?;
    let body = files::read_file(&entry.file, 65536, Some(0), true)?;
    let text = std::str::from_utf8(&body).map_err(|_| Error("boot entry encoding".into()))?;
    let fields = boot_entries::fields(text, false)?;
    let options = fields
        .get("options")
        .ok_or_else(|| Error("boot entry options missing".into()))?;
    let original = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    require(
        std::str::from_utf8(&original).is_ok_and(|args| args.trim() == options)
            && crate::boot_options::subvolume_from_options(options)?
                == guard.configuration["root_subvol"]
            && options
                .split_whitespace()
                .any(|part| part.starts_with("enzimos.pcr-policy="))
            && boot_entries::efi_string(&efi("StubPcrKernelImage")?)? == "11",
        "the running kernel is not an enrolled-boot candidate",
    )?;
    let proof =
        signed_entry::retain(&fields)?.ok_or_else(|| Error("signed boot entry required".into()))?;
    let stub = boot_entries::efi_text(&efi("StubImageIdentifier")?)?.replace('\\', "/");
    require(
        stub.eq_ignore_ascii_case(proof.relative()),
        "running UKI path differs from signed entry",
    )?;
    entry.recheck()?;
    guard.recheck()?;
    proof.recheck()?;
    Ok(proof)
}

fn header(block: &Block) -> Result<Value> {
    block.recheck_luks_write()?;
    let result = process::run_with_fds(
        CRYPTSETUP,
        &["luksDump", "--dump-json-metadata", "@fd:0"],
        &[],
        Duration::from_secs(30),
        262144,
        &[block.file.as_fd()],
    )?;
    block.recheck_luks_write()?;
    require(result.status.success(), "root LUKS2 metadata unavailable")?;
    json::decode(&result.stdout, 262144)
}

fn tokens_of<'a>(header: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    header["tokens"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(move |(_, token)| (token["type"] == kind).then_some(token))
}

fn mode(header: &Value) -> Result<&'static str> {
    let mut tpm = tokens_of(header, "systemd-tpm2");
    let result = tpm.next().map_or("passphrase", |token| {
        if token["tpm2-pin"] == true {
            "pin"
        } else {
            "tpm"
        }
    });
    require(
        tpm.next().is_none(),
        "more than one TPM enrollment requires review",
    )?;
    Ok(result)
}

/// A recovery key in the header: its token and its slot.
struct Recovery {
    token: String,
    slot: String,
}

fn recovery_keys(header: &Value) -> Vec<Recovery> {
    header["tokens"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, token)| token["type"] == "systemd-recovery")
        .filter_map(|(id, token)| {
            let [slot] = token["keyslots"].as_array()?.as_slice() else {
                return None;
            };
            let slot = slot.as_str().filter(|slot| *slot != PASSPHRASE_SLOT)?;
            header["keyslots"][slot].is_object().then(|| Recovery {
                token: id.clone(),
                slot: slot.to_owned(),
            })
        })
        .collect()
}

fn require_recovery(header: &Value) -> Result<()> {
    require(
        header["keyslots"][PASSPHRASE_SLOT].is_object() && !recovery_keys(header).is_empty(),
        "the original passphrase and recovery slots are required",
    )
}

/// The passphrase and recovery key slots as they were in `before` are still in `after`.
fn require_same_keys(before: &Value, after: &Value) -> Result<()> {
    let recovery = recovery_keys(before);
    for slot in std::iter::once(PASSPHRASE_SLOT).chain(recovery.iter().map(|key| key.slot.as_str()))
    {
        require(
            after["keyslots"][slot] == before["keyslots"][slot],
            "original unlock slot changed",
        )?;
    }
    require_recovery(after)
}

fn tpm_fallback_message(line: &str) -> bool {
    // The LUKS2 token plugin reports a PCR mismatch without the fallback wording.
    line.starts_with("TPM policy does not match current system state.")
        // A token bound to another PCR policy key has no signature for this boot.
        || line.starts_with("No signature for current PCR policy in TPM2 signature JSON")
        || line.contains("falling back to traditional unlocking")
            // The start screen cancels the PIN question when a recovery key is typed there.
            && !line.ends_with(": Operation canceled")
            && (line.starts_with("TPM2 ")
                || line.starts_with("No TPM2 metadata matching the current system state "))
}

fn passphrase_fallback(uuid: &str) -> Result<bool> {
    if files::read_optional(Path::new(REENROLLED), 64, Some(0), true)?.as_deref()
        == Some(uuid.as_bytes())
    {
        return Ok(false);
    }
    let result = process::run(
        "/usr/bin/journalctl",
        &[
            "--boot",
            "--no-pager",
            "--lines=100",
            "--output=cat",
            "_UID=0",
            "_SYSTEMD_UNIT=systemd-cryptsetup@enzimos\\x2dcrypt.service",
        ],
        &[],
        Duration::from_secs(10),
        64 * 1024,
    );
    Ok(result.is_ok_and(|result| {
        result.status.success()
            && String::from_utf8_lossy(&result.stdout)
                .lines()
                .any(tpm_fallback_message)
    }))
}

const UNLOCK_UNIT: &str = "systemd-cryptsetup@enzimos\\x2dcrypt.service";
/// systemd starts one of these agents whenever any process asks for a password.
const PASSWORD_AGENTS: [&str; 3] = [
    "systemd-ask-password-plymouth.service",
    "systemd-ask-password-console.service",
    "systemd-ask-password-wall.service",
];

/// This boot's service manager records for the root unlock and password agents, and the
/// unlock service's own messages, as journal JSON lines.
fn unlock_records() -> Result<Vec<Value>> {
    let mut args = vec![
        "--boot".to_owned(),
        "--no-pager".into(),
        "--output=json".into(),
        "--output-fields=_PID,_UID,_SYSTEMD_UNIT,UNIT,JOB_TYPE,JOB_RESULT,MESSAGE".into(),
    ];
    for unit in std::iter::once(UNLOCK_UNIT).chain(PASSWORD_AGENTS) {
        args.extend([
            "_PID=1".into(),
            "_UID=0".into(),
            format!("UNIT={unit}"),
            "+".into(),
        ]);
    }
    args.extend(["_UID=0".into(), format!("_SYSTEMD_UNIT={UNLOCK_UNIT}")]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = process::run(
        "/usr/bin/journalctl",
        &args,
        &[],
        Duration::from_secs(10),
        512 * 1024,
    )?;
    require(result.status.success(), "unlock journal unavailable")?;
    result
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| json::decode(line, 64 * 1024))
        .collect()
}

/// Whether the root volume opened in this boot without anyone being asked for a secret.
///
/// The service manager finished the unlock job, never started a password agent, and the
/// unlock service reported no fallback from its TPM token. A passphrase, PIN or recovery key
/// always goes through a password agent.
fn unlocked_without_prompt(records: &[Value]) -> bool {
    let manager = |record: &Value| record["_PID"] == "1" && record["_UID"] == "0";
    let finished = records.iter().any(|record| {
        manager(record) && record["UNIT"] == UNLOCK_UNIT && record["JOB_RESULT"] == "done"
    });
    let asked = records.iter().any(|record| {
        manager(record)
            && record["UNIT"]
                .as_str()
                .is_some_and(|unit| PASSWORD_AGENTS.contains(&unit))
    });
    let fallback = records.iter().any(|record| {
        record["_SYSTEMD_UNIT"] == UNLOCK_UNIT
            && record["MESSAGE"].as_str().is_none_or(tpm_fallback_message)
    });
    finished && !asked && !fallback
}

/// The account that enrolled TPM-only unlock, when the record still names an account.
fn owner() -> Result<Option<u32>> {
    let Some(body) = files::read_optional(Path::new(OWNER), 256, Some(0), true)? else {
        return Ok(None);
    };
    let record = json::decode(&body, 256)?;
    if record["schema"] != 1 {
        return Ok(None);
    }
    Ok(record["uid"]
        .as_u64()
        .and_then(|uid| u32::try_from(uid).ok())
        .filter(|uid| *uid >= 1000))
}

fn record_owner(mode: &str, uid: Option<u32>) -> Result<()> {
    match uid.filter(|uid| mode == "tpm" && *uid >= 1000) {
        Some(uid) => {
            let name = accounts::lookup_uid(uid)?.name;
            files::ensure_directory(Path::new(OWNER_DIRECTORY), 0o755, 0)?;
            files::atomic(
                Path::new(OWNER),
                &serde_json::to_vec(&value!({"schema":1,"uid":uid,"name":name}))?,
                0o644,
                Some(0),
                true,
            )
        }
        None => match std::fs::remove_file(OWNER) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        },
    }
}

/// Report whether this boot opened the installed root with the TPM alone.
///
/// The answer is `tpm_only` only for an enrolled measured boot of the managed entry whose root
/// has a single TPM token without a PIN, and whose unlock service activated it from that token
/// without asking for a secret. The result also names the account that enrolled TPM unlock.
///
/// # Errors
///
/// Fails when the caller is not Root.
pub fn boot_unlock() -> Result<Value> {
    operation::root_only()?;
    let reason = match tpm_only_boot() {
        Ok(()) => None,
        Err(error) => Some(error.0),
    };
    Ok(value!({
        "tpm_only": reason.is_none(),
        "reason": reason,
        "owner": owner().ok().flatten(),
    }))
}

fn tpm_only_boot() -> Result<()> {
    require(measured_boot()?, "measured-boot-required")?;
    let guard = Guard::observe()?;
    current_uki(&guard).map_err(|_| Error("enrolled-boot-entry-required".into()))?;
    let uuid = recovery_run_stage::luks_uuid(&guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let header = header(&block)?;
    guard.recheck()?;
    require(mode(&header)? == "tpm", "tpm-only-enrollment-required")?;
    require(
        files::read_optional(Path::new(REENROLLED), 64, Some(0), true)?.is_none(),
        "unlock-changed-this-boot",
    )?;
    require(
        unlocked_without_prompt(&unlock_records()?),
        "tpm-unlock-not-observed",
    )
}

/// Report whether the root is encrypted, whether this boot supports TPM enrollment, and the
/// selected mode or the `reason` enrollment is unavailable.
///
/// # Errors
///
/// Fails when the installed root or its LUKS2 metadata cannot be observed.
pub fn status() -> Result<Value> {
    let guard = Guard::observe()?;
    if !recovery_run_stage::root_encrypted(&guard)? {
        return Ok(value!({"available":false,"encrypted":false}));
    }
    let uuid = recovery_run_stage::luks_uuid(&guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let header = header(&block)?;
    guard.recheck()?;
    let recovery = !recovery_keys(&header).is_empty();
    let unavailable = |reason: &str| {
        Ok(value!({"available":false,"encrypted":true,"reason":reason,"recovery_key":recovery}))
    };
    if let Some(reason) = unmeasured_boot()? {
        return unavailable(reason);
    }
    if current_uki(&guard).is_err() {
        return unavailable("boot-entry");
    }
    if require_recovery(&header).is_err() {
        return unavailable("no-recovery-key");
    }
    let mode = mode(&header)?;
    Ok(
        value!({"available":true,"encrypted":true,"mode":mode,"recovery_key":recovery,
        "passphrase_fallback":mode != "passphrase" && passphrase_fallback(&uuid)?}),
    )
}

/// Whether the installed root has a TPM token, which binds the running PCR policy key.
pub(crate) fn tpm_enrolled(guard: &Guard) -> Result<bool> {
    let block = Block::by_mounted_luks_uuid(&recovery_run_stage::luks_uuid(guard)?)?;
    let header = header(&block)?;
    guard.recheck()?;
    Ok(mode(&header)? != "passphrase")
}

fn run(
    tool: &str,
    args: &[&str],
    input: &[u8],
    descriptors: &[std::os::fd::BorrowedFd<'_>],
    authorize: &mut dyn FnMut() -> Result<()>,
    failure: &str,
) -> Result<()> {
    let directory = files::directory(Path::new("/usr/bin"), Some(0))?;
    let image = files::open_relative(&directory, Path::new(tool).file_name().unwrap().as_ref())?;
    let result = process::run_pinned_with_checkpoint(
        tool,
        &image,
        args,
        input,
        Duration::from_secs(90),
        65536,
        descriptors,
        authorize,
    )?;
    if result.status.success() {
        return Ok(());
    }
    let detail = diagnostic(&result.stderr);
    eprintln!(
        "enzimos-policy: {} failed ({}): {detail}",
        Path::new(tool).display(),
        result.status
    );
    Err(Error(refusal(&detail, failure).into()))
}

// systemd-cryptenroll reports errors only; its stderr carries no key material without debug logging.
fn diagnostic(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(6)..].join(" | ");
    tail.chars()
        .filter(|c| !c.is_control())
        .take(1024)
        .collect()
}

fn refusal<'a>(detail: &str, failure: &'a str) -> &'a str {
    if failure != "disk-tpm-enrollment-incomplete" {
        failure
    } else if detail.contains("Esys_LoadExternal") {
        // Loading the UKI's PCR policy public key is the only external key load in enrollment.
        "disk-tpm-key-unsupported"
    } else if detail.contains("lockout") || detail.contains("ErrorCode (0x00000921)") {
        "disk-tpm-locked-out"
    } else {
        failure
    }
}

fn typeable(secret: &[u8]) -> bool {
    (1..=1000).contains(&secret.len())
        && std::str::from_utf8(secret).is_ok_and(|text| !text.chars().any(char::is_control))
}

/// Check that the secret in `devices[1]` opens `slot` of the LUKS2 device in `devices[0]`.
fn test_slot(
    slot: &str,
    devices: &[std::os::fd::BorrowedFd<'_>],
    authorize: &mut dyn FnMut() -> Result<()>,
    failure: &str,
) -> Result<()> {
    run(
        CRYPTSETUP,
        &[
            "open",
            "--type",
            "luks2",
            "--test-passphrase",
            "--key-slot",
            slot,
            "--key-file",
            "@fd:1",
            "@fd:0",
        ],
        &[],
        devices,
        authorize,
        failure,
    )
}

/// The first of `slots` that the typed `secret` opens, as it is or as the recovery key it spells.
fn opened_slot(
    secret: &[u8],
    slots: &[&str],
    block: &Block,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Option<(String, std::fs::File)>> {
    let refused = "recovery-key-refused";
    for candidate in recovery_key::candidates(secret) {
        let candidate = memfile::sealed("enzimos-disk-secret", &candidate)?;
        for slot in slots {
            let devices = [block.file.as_fd(), candidate.as_fd()];
            match test_slot(slot, &devices, authorize, refused) {
                Err(error) if error.0 == refused => {}
                result => {
                    result?;
                    return Ok(Some(((*slot).to_owned(), candidate)));
                }
            }
        }
    }
    Ok(None)
}

/// Change the passphrase, the recovery key, or check either on the current LUKS2 root. Secure Boot
/// and a TPM are not needed.
///
/// `check-passphrase` takes the disk passphrase and `check-recovery-key` a recovery key as typed.
/// `set-recovery-key` takes the passphrase, a NUL and a new key, and removes earlier recovery
/// keys only once the new one opens the disk. `set-passphrase` takes the passphrase or the recovery
/// key as typed, a NUL and the new passphrase.
///
/// # Errors
///
/// Fails when administration, the given secret or LUKS2 metadata cannot be verified.
pub fn recovery(
    action: &str,
    secret: &[u8],
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    operation::root_only()?;
    let mut parts = secret.splitn(2, |byte| *byte == 0);
    let given = parts.next().unwrap_or_default();
    let new = parts.next();
    require(
        matches!(
            action,
            "check-passphrase" | "check-recovery-key" | "set-recovery-key" | "set-passphrase"
        ) && typeable(given)
            && match action {
                "set-recovery-key" => new.is_some_and(|key| {
                    std::str::from_utf8(key).is_ok_and(recovery_key::valid) && key != given
                }),
                "set-passphrase" => new.is_some_and(|new| typeable(new) && new != given),
                _ => new.is_none(),
            },
        "invalid-disk-unlock-input",
    )?;
    authorize()?;
    let lock = operation::lock()?;
    let guard = Guard::observe()?;
    require(
        recovery_run_stage::root_encrypted(&guard)?,
        "disk-unlock-unavailable",
    )?;
    let uuid = recovery_run_stage::luks_uuid(&guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let mut checkpoint = || {
        authorize()?;
        lock.recheck()?;
        guard.recheck()?;
        block.recheck_luks_write()
    };
    checkpoint()?;
    files::ensure_directory(Path::new(OWNER_DIRECTORY), 0o755, 0)?;
    let mut before = header(&block)?;
    if remove_unfinished(&uuid, &before, &block, &mut checkpoint)? {
        before = header(&block)?;
    }
    let previous = recovery_keys(&before);
    let recovery_slots = previous.iter().map(|key| key.slot.as_str());
    if action == "check-recovery-key" {
        let slots: Vec<_> = recovery_slots.collect();
        return opened_slot(given, &slots, &block, &mut checkpoint)?
            .map(|_| value!({"recovery_key":true}))
            .ok_or_else(|| Error("recovery-key-refused".into()));
    }
    if action == "set-passphrase" {
        let slots: Vec<_> = before["keyslots"][PASSPHRASE_SLOT]
            .is_object()
            .then_some(PASSPHRASE_SLOT)
            .into_iter()
            .chain(recovery_slots)
            .collect();
        let opener = opened_slot(given, &slots, &block, &mut checkpoint)?
            .ok_or_else(|| Error("disk-secret-refused".into()))?;
        replace_passphrase(
            &block,
            &before,
            &opener,
            new.unwrap_or_default(),
            &mut checkpoint,
        )?;
        return Ok(value!({"recovery_key":!previous.is_empty()}));
    }
    let password = memfile::sealed("enzimos-disk-passphrase", given)?;
    let unlocked = [block.file.as_fd(), password.as_fd()];
    test_slot(
        PASSPHRASE_SLOT,
        &unlocked,
        &mut checkpoint,
        "disk-passphrase-refused",
    )?;
    let Some(new) = new else {
        return Ok(value!({"recovery_key":!previous.is_empty()}));
    };

    let slot = (1..32)
        .map(|slot| slot.to_string())
        .find(|slot| !before["keyslots"][slot].is_object())
        .ok_or_else(|| Error("recovery-key-incomplete".into()))?;
    let new = memfile::sealed("enzimos-recovery-key", new)?;
    let failure = "recovery-key-incomplete";
    files::atomic(
        Path::new(ADDING),
        format!("{uuid} {slot}").as_bytes(),
        0o600,
        Some(0),
        true,
    )?;
    let added = run(
        CRYPTSETUP,
        &[
            "luksAddKey",
            "--batch-mode",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            RECOVERY_ITERATIONS,
            "--key-file",
            "@fd:1",
            "--new-keyfile",
            "@fd:2",
            "--new-key-slot",
            &slot,
            "@fd:0",
        ],
        &[],
        &[unlocked[0], unlocked[1], new.as_fd()],
        &mut checkpoint,
        failure,
    );
    let ready = added
        .and_then(|()| test_slot(&slot, &[unlocked[0], new.as_fd()], &mut checkpoint, failure))
        .and_then(|()| {
            run(
                CRYPTSETUP,
                &["token", "import", "--json-file", "-", "@fd:0"],
                &serde_json::to_vec(&recovery_key::token(&slot))?,
                &unlocked[..1],
                &mut checkpoint,
                failure,
            )
        });
    let kill = |slot: &str, authorize: &mut dyn FnMut() -> Result<()>| {
        run(
            CRYPTSETUP,
            &[
                "luksKillSlot",
                "--batch-mode",
                "--key-file",
                "@fd:1",
                "@fd:0",
                slot,
            ],
            &[],
            &unlocked,
            authorize,
            failure,
        )
    };
    if let Err(error) = ready {
        // Nobody was told this key works, so it goes even when the request was cancelled.
        if made_here(&header(&block)?, &slot) {
            kill(&slot, &mut || Ok(()))?;
        }
        std::fs::remove_file(ADDING)?;
        return Err(error);
    }
    std::fs::remove_file(ADDING)?;
    for key in &previous {
        kill(&key.slot, &mut checkpoint)?;
    }
    for key in &previous {
        run(
            CRYPTSETUP,
            &["token", "remove", "--token-id", &key.token, "@fd:0"],
            &[],
            &unlocked[..1],
            &mut checkpoint,
            failure,
        )?;
    }
    let after = header(&block)?;
    require(
        after["keyslots"][PASSPHRASE_SLOT] == before["keyslots"][PASSPHRASE_SLOT]
            && mode(&after)? == mode(&before)?
            && matches!(recovery_keys(&after).as_slice(), [key] if key.slot == slot),
        failure,
    )?;
    checkpoint()?;
    Ok(value!({"recovery_key":true}))
}

fn made_here(header: &Value, slot: &str) -> bool {
    let kdf = &header["keyslots"][slot]["kdf"];
    kdf["type"] == "pbkdf2" && kdf["iterations"].to_string() == RECOVERY_ITERATIONS
}

/// The slot that `note` says was being filled on the disk `uuid`, if it holds a key made here
/// without a token: the change was cut off, and nobody was told that this key works. A key that
/// someone added to the same slot later is left alone.
fn unfinished<'a>(note: &'a str, uuid: &str, header: &Value) -> Option<&'a str> {
    let (disk, slot) = note.split_once(' ')?;
    let marked = header["tokens"].as_object().into_iter().flatten().any(|t| {
        t.1["keyslots"]
            .as_array()
            .is_some_and(|slots| slots.iter().any(|used| used == slot))
    });
    (disk == uuid
        && slot != PASSPHRASE_SLOT
        && !marked
        && made_here(header, slot)
        && header["keyslots"][PASSPHRASE_SLOT].is_object())
    .then_some(slot)
}

/// Remove a key whose creation was cut off, and report whether there was one.
fn remove_unfinished(
    uuid: &str,
    header: &Value,
    block: &Block,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<bool> {
    let Some(note) = files::read_optional(Path::new(ADDING), 128, Some(0), true)? else {
        return Ok(false);
    };
    let note = String::from_utf8_lossy(&note);
    let slot = unfinished(&note, uuid, header);
    if let Some(slot) = slot {
        run(
            CRYPTSETUP,
            &["luksKillSlot", "--batch-mode", "@fd:0", slot],
            &[],
            &[block.file.as_fd()],
            authorize,
            "recovery-key-incomplete",
        )?;
    }
    std::fs::remove_file(ADDING)?;
    Ok(slot.is_some())
}

/// Put `new` in the passphrase slot. With the old passphrase, cryptsetup keeps that slot until the
/// new one is written. With the recovery key the slot is replaced, and that key opens the disk
/// throughout. Once started, the change can't be cancelled between the old passphrase and the new.
fn replace_passphrase(
    block: &Block,
    before: &Value,
    (slot, opener): &(String, std::fs::File),
    new: &[u8],
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let failure = "disk-passphrase-incomplete";
    let new = memfile::sealed("enzimos-disk-passphrase", new)?;
    let devices = [block.file.as_fd(), opener.as_fd(), new.as_fd()];
    authorize()?;
    let authorize = &mut || Ok(());
    let mut cryptsetup = |args: &[&str]| {
        let args = [&["--batch-mode", "--key-file", "@fd:1"], args].concat();
        run(CRYPTSETUP, &args, &[], &devices, authorize, failure)
    };
    if slot == PASSPHRASE_SLOT {
        cryptsetup(&["--key-slot", slot, "luksChangeKey", "@fd:0", "@fd:2"])?;
    } else {
        if before["keyslots"][PASSPHRASE_SLOT].is_object() {
            cryptsetup(&["luksKillSlot", "@fd:0", PASSPHRASE_SLOT])?;
        }
        cryptsetup(&[
            "--new-key-slot",
            PASSPHRASE_SLOT,
            "--new-keyfile",
            "@fd:2",
            "luksAddKey",
            "@fd:0",
        ])?;
    }
    test_slot(
        PASSPHRASE_SLOT,
        &[devices[0], devices[2]],
        authorize,
        failure,
    )?;
    let after = header(block)?;
    require(
        mode(&after)? == mode(before)?
            && recovery_keys(before)
                .iter()
                .all(|key| after["keyslots"][&key.slot] == before["keyslots"][&key.slot]),
        failure,
    )
}

/// Change the TPM token for the current authenticated LUKS2 root.
///
/// `secret` is the verified disk passphrase followed by a NUL and the new PIN when requested.
/// `owner` is the account that asked for TPM-only unlock; it may sign in automatically.
///
/// # Errors
///
/// Fails when boot trust, administration, an unlock factor or LUKS2 metadata cannot be verified.
pub fn set_mode(
    requested: &str,
    secret: &[u8],
    owner: Option<u32>,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    operation::root_only()?;
    let split = secret.iter().position(|byte| *byte == 0);
    let (password, pin) = split.map_or((secret, &[][..]), |index| {
        (&secret[..index], &secret[index + 1..])
    });
    require(
        matches!(requested, "passphrase" | "tpm" | "pin")
            && (1..=1000).contains(&password.len())
            && std::str::from_utf8(password).is_ok_and(|word| !word.chars().any(char::is_control))
            && if requested == "pin" {
                (4..=16).contains(&pin.len()) && pin.iter().all(u8::is_ascii_digit)
            } else {
                split.is_none()
            },
        "invalid-disk-unlock-input",
    )?;
    crate::live_update::install_update::disk_unlock_allowed()?;
    require(measured_boot()?, "disk-unlock-unavailable")?;
    authorize()?;
    let lock = operation::lock()?;
    let snapshot = crate::transition_idle::Snapshot::online()?;
    let guard = &snapshot.guard;
    let uki = current_uki(guard)?;
    let uuid = recovery_run_stage::luks_uuid(guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let mut checkpoint = || {
        authorize()?;
        lock.recheck()?;
        snapshot.recheck()?;
        block.recheck_luks_write()?;
        uki.recheck()
    };
    checkpoint()?;
    let before = header(&block)?;
    require_recovery(&before)?;
    let initial = mode(&before)?;
    if requested != "passphrase" {
        let options = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
        let options =
            std::str::from_utf8(&options).map_err(|_| Error("boot options encoding".into()))?;
        require(
            !crate::secure_pcr::rotated_after_boot(options.trim())? && separator_measured(),
            "disk-tpm-restart-required",
        )?;
    }
    let password = memfile::sealed("enzimos-disk-passphrase", password)?;
    let devices = [block.file.as_fd(), password.as_fd()];
    test_slot(
        PASSPHRASE_SLOT,
        &devices,
        &mut checkpoint,
        "disk-passphrase-refused",
    )?;
    if initial != "passphrase" {
        run(
            ENROLL,
            &["--wipe-slot=tpm2", "--unlock-key-file", "@fd:1", "@fd:0"],
            &[],
            &devices,
            &mut checkpoint,
            "disk-tpm-removal-incomplete",
        )?;
    }
    let cleared = header(&block)?;
    require_same_keys(&before, &cleared)?;
    require(
        mode(&cleared)? == "passphrase",
        "old TPM slot remains enrolled",
    )?;
    if requested != "passphrase" {
        let uki_body = files::read_file(uki.descriptor()?, 256 * 1024 * 1024, Some(0), true)?;
        let sections = pe::sections(&uki_body)?;
        let public = memfile::sealed("enzimos-tpm-policy-public", sections[".pcrpkey"])?;
        let signature = memfile::sealed("enzimos-tpm-policy-signature", sections[".pcrsig"])?;
        let descriptors = [devices[0], devices[1], public.as_fd(), signature.as_fd()];
        let mut args = vec![
            "--unlock-key-file",
            "@fd:1",
            "--tpm2-device=auto",
            "--tpm2-pcrs=7:sha256",
            "--tpm2-public-key",
            "@fd:2",
            "--tpm2-public-key-pcrs=11",
            "--tpm2-signature",
            "@fd:3",
            if requested == "pin" {
                "--tpm2-with-pin=yes"
            } else {
                "--tpm2-with-pin=no"
            },
            "@fd:0",
        ];
        let mut input = Zeroizing::new(Vec::new());
        let tool = if requested == "pin" {
            input.extend_from_slice(pin);
            input.push(b'\n');
            args.splice(..0, ["-c", PIN_ENROLL, "tpm-pin-enrollment"]);
            "/usr/bin/bash"
        } else {
            ENROLL
        };
        run(
            tool,
            &args,
            &input,
            &descriptors,
            &mut checkpoint,
            "disk-tpm-enrollment-incomplete",
        )?;
    }
    let after = header(&block)?;
    require_same_keys(&before, &after)?;
    require(
        mode(&after)? == requested,
        "disk unlock readback differs from the requested mode",
    )?;
    checkpoint()?;
    files::atomic(Path::new(REENROLLED), uuid.as_bytes(), 0o600, Some(0), true)?;
    // The unlock change is complete. Without a record, only a sole person account signs in.
    if let Err(error) = record_owner(requested, owner) {
        eprintln!("enzimos-policy: disk unlock owner not recorded: {error}");
    }
    Ok(value!({"available":true,"mode":requested,"passphrase_fallback":false,"recovery_key":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pid: &str, unit: (&str, &str), result: Option<&str>, message: &str) -> Value {
        let mut record = value!({"_PID": pid, "_UID": "0", "MESSAGE": message});
        record[unit.0] = value!(unit.1);
        if let Some(result) = result {
            record["JOB_RESULT"] = value!(result);
        }
        record
    }

    #[test]
    fn removes_only_the_unmarked_slot_of_a_cut_off_change() {
        let mut header = value!({
            "keyslots": {
                "0": {},
                "1": {},
                "2": {"kdf": {"type": "pbkdf2", "iterations": 1009}},
                "3": {"kdf": {"type": "argon2id"}},
            },
            "tokens": {"0": recovery_key::token("1")},
        });
        assert_eq!(unfinished("disk 2", "disk", &header), Some("2"));
        assert_eq!(unfinished("other 2", "disk", &header), None);
        assert_eq!(unfinished("disk 0", "disk", &header), None);
        assert_eq!(unfinished("disk 3", "disk", &header), None);
        header["tokens"]["1"] = recovery_key::token("2");
        assert_eq!(unfinished("disk 2", "disk", &header), None);
    }

    #[test]
    fn accepts_only_an_unlock_without_a_password_agent() {
        let started = record(
            "1",
            ("UNIT", UNLOCK_UNIT),
            None,
            "Starting Cryptography Setup",
        );
        let finished = record("1", ("UNIT", UNLOCK_UNIT), Some("done"), "Finished");
        let tpm = [started.clone(), finished.clone()];
        assert!(unlocked_without_prompt(&tpm));
        assert!(!unlocked_without_prompt(std::slice::from_ref(&started)));
        assert!(!unlocked_without_prompt(&[
            started,
            record("1", ("UNIT", UNLOCK_UNIT), Some("failed"), "Failed"),
        ]));
        for agent in PASSWORD_AGENTS {
            let asked = record("1", ("UNIT", agent), Some("done"), "Started agent");
            assert!(
                !unlocked_without_prompt(&[asked, finished.clone()]),
                "{agent}"
            );
        }
        // Only the service manager's records describe jobs.
        let forged = record("4242", ("UNIT", UNLOCK_UNIT), Some("done"), "Finished");
        assert!(!unlocked_without_prompt(&[forged]));
        let fallback = record(
            "178",
            ("_SYSTEMD_UNIT", UNLOCK_UNIT),
            None,
            "TPM2 operation failed, falling back to traditional unlocking: No such device",
        );
        assert!(!unlocked_without_prompt(&[fallback, finished.clone()]));
        let cipher = record(
            "178",
            ("_SYSTEMD_UNIT", UNLOCK_UNIT),
            None,
            "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/0.",
        );
        assert!(unlocked_without_prompt(&[cipher, finished]));
    }
}
