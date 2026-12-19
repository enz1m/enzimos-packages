// SPDX-License-Identifier: MIT
//! Opt-in live ALPM preflight, Btrfs restore capture and durable status.
mod adopt;
mod boot;
mod boot_inputs;
mod carry;
mod cleanup;
mod esp_refresh;
mod flatpak;
mod impact;
mod payloads;
mod restore;
mod resume;
mod retention;
mod running;
pub(crate) mod runtime_repair;
pub use runtime_repair::check_runtime;
mod sleep;
mod space;
mod trust;
mod view;
mod wire;
mod worker;
pub(crate) use adopt::finish_legacy_retirements;
pub use adopt::{adopt, adopt_reviewed, adoption, close_interrupted_switch};
pub use resume::resume_at_boot;
pub use worker::{apply, check, check_reviewed, enqueue, enqueue_reviewed, verify_review};

use crate::{generation_stage, operation, storage_runtime, subvolume, update_resources};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use wire::{Add, Transaction};

/// Check for recovery publication without holding a lock during approval.
///
/// # Errors
/// Returns busy if the publisher is active or an error if its lock is unsafe.
pub fn check_recovery_idle() -> Result<()> {
    drop(space::recovery_lock()?);
    Ok(())
}

const LIMIT: usize = 8 * 1024 * 1024;
const MODE: &str = "/var/lib/enzimos-control/live-update-mode";
const STATE: &str = "/var/lib/enzimos-control/live-update-v1";
const CURRENT: &str = "transaction.json";
const LOCK: &str = "/var/lib/pacman/db.lck";
const MIB: u64 = 1024 * 1024;
/// Boot-affecting transactions keep the running kernel's module view until reboot.
pub(crate) const RESTART_FIRST: &str = "Restart to finish the previous update first";
/// Admission and authorization checks that never write to the root.
const READ_ONLY_HOOKS: [&str; 2] = [
    "00-enzimos-live-admission.hook",
    "05-enzimos-owner-boot.hook",
];

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    json::string(&v[key])
}

fn clock() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error("system clock precedes epoch".into()))
}

/// The installation's update mode, from the marker on control storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Not switched to live updates yet.
    Legacy,
    /// Live updates with dated restore points.
    Live,
}

/// The marker token. Recovery images built since live updates were introduced
/// accept only this token, so switched installations keep writing it.
const LIVE_MARKER: &[u8] = b"qualification-v1\n";

fn decode_mode(bytes: &[u8]) -> Result<Mode> {
    match bytes {
        LIVE_MARKER | b"live-v1\n" => Ok(Mode::Live),
        _ => Err(Error("unrecognized managed live update mode".into())),
    }
}

pub(crate) fn mode() -> Result<Mode> {
    match fs::symlink_metadata(MODE) {
        Ok(_) => decode_mode(&files::read(Path::new(MODE), 64, Some(0), true)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Mode::Legacy),
        Err(error) => Err(error.into()),
    }
}

/// Whether this installation has switched from legacy rolling updates to live updates.
///
/// # Errors
/// Fails when the live-update mode marker exists with unrecognized contents or cannot be read.
pub fn enabled() -> Result<bool> {
    Ok(mode()? != Mode::Legacy)
}

struct State {
    dir: File,
}

impl State {
    fn open(create: bool) -> Result<Self> {
        let dir = if create {
            files::ensure_directory(Path::new(STATE), 0o700, 0)?
        } else {
            files::directory(Path::new(STATE), Some(0))?
        };
        let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
        require(
            dir.metadata()?.mode() & 0o7777 == 0o700
                && mount_identity::id(dir.as_fd(), true)?
                    == mount_identity::id(control.as_fd(), true)?,
            "live update ledger left independent control storage",
        )?;
        Ok(Self { dir })
    }

    fn optional() -> Result<Option<Self>> {
        match fs::symlink_metadata(STATE) {
            Ok(_) => Self::open(false).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn read(&self, name: &str, limit: usize) -> Result<Option<Value>> {
        files::optional_relative(&self.dir, Path::new(name))?
            .map(|f| json::decode(&files::read_file(&f, limit, Some(0), true)?, limit))
            .transpose()
    }

    fn write(&self, name: &str, document: &Value) -> Result<()> {
        files::atomic_relative_retained(
            &self.dir,
            Path::new(name),
            &json::canonical(document)?,
            0o600,
            Some(0),
            true,
            LIMIT,
        )?;
        require(
            self.read(name, LIMIT)?.as_ref() == Some(document),
            "live ledger readback differs",
        )
    }
}

fn lock_present() -> Result<bool> {
    match fs::symlink_metadata(LOCK) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn pending(record: &Value) -> bool {
    !matches!(
        record["phase"].as_str(),
        Some("applied" | "abandoned" | "restored")
    )
}

fn component_prewrite(record: &Value) -> bool {
    record["component"]
        .as_str()
        .is_some_and(crate::ai_components::optional_package)
        && resume::prewrite(record)
}

fn receipt_owner_active(record: &Value) -> bool {
    let owner = record["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok());
    let device = record["lock"]["device"].as_u64();
    let inode = record["lock"]["inode"].as_u64();
    matches!((owner, device, inode), (Some(pid), Some(dev), Some(ino))
        if holds_lock(pid, dev, ino))
}

pub(crate) fn external_writer_idle(lock: &files::Lock) -> Result<()> {
    if !enabled()? {
        return Ok(());
    }
    if let Some(state) = State::optional()? {
        if !restore::trial_running(&state)? {
            restore::idle(&state)?;
        }
        retention::idle(&state)?;
        let current = state.read(CURRENT, LIMIT)?;
        if let Some(record) = current.as_ref().filter(|r| pending(r)) {
            require(!receipt_owner_active(record), operation::BUSY)?;
            if resume::prewrite(record)
                && !storage_runtime::live_preview()
                && (component_prewrite(record) || !lock_present()?)
                && !restore::trial_running(&state)?
            {
                reconcile_locked(lock)?;
            } else {
                return Err(Error(
                    "unfinished managed live update requires review".into(),
                ));
            }
        }
    }
    require(
        !lock_present()?,
        "managed Pacman transaction is active or its lock requires review",
    )
}

pub(crate) fn component_failure(digest: &str) -> Result<&'static str> {
    let lock = match operation::lock_for_live_update() {
        Ok(lock) => lock,
        Err(error) if error.0 == operation::BUSY => return Ok("busy"),
        Err(error) => return Err(error),
    };
    let Some(state) = State::optional()? else {
        return Ok("failed");
    };
    let Some(record) = state.read(CURRENT, LIMIT)?.filter(pending) else {
        return Ok("failed");
    };
    if record["review_sha256"] != digest {
        return Ok("failed");
    }
    if component_prewrite(&record) {
        reconcile_locked(&lock)?;
        Ok("failed")
    } else {
        Ok("repair-required")
    }
}

#[allow(
    unsafe_code,
    reason = "Read the gate's actual parent PID with getppid."
)]
fn package_owner(t: &Transaction) -> Result<()> {
    let lock = fs::symlink_metadata(LOCK)?;
    require(
        // SAFETY: getppid takes no arguments.
        unsafe { libc::getppid() } as u32 == t.pid
            && lock.is_file()
            && lock.uid() == 0
            && lock.nlink() == 1
            && lock.dev() == t.device
            && lock.ino() == t.inode,
        "libalpm gate did not inherit the actual Pacman lock owner",
    )?;
    require(
        holds_lock(t.pid, t.device, t.inode),
        "Pacman lock descriptor not held by transaction",
    )
}

fn holds_lock(pid: u32, device: u64, inode: u64) -> bool {
    fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|entries| {
        entries
            .take(65536)
            .filter_map(std::result::Result::ok)
            .any(|entry| {
                fs::metadata(entry.path()).is_ok_and(|m| m.dev() == device && m.ino() == inode)
            })
    })
}

/// Require the patched boundary before a managed stock hook can run.
///
/// # Errors
///
/// Refuses a package writer without its own entered transaction and lock.
#[allow(unsafe_code, reason = "Read the ALPM hook's parent PID with getppid.")]
pub fn protect_hook() -> Result<()> {
    if Path::new("/proc/cmdline").exists() {
        require(
            !files::read_kernel(Path::new("/proc/cmdline"), 65536)?
                .split(|byte| byte.is_ascii_whitespace())
                .any(|word| word == b"enzimos.live-preview=1"),
            "package commits are disabled in restore point previews",
        )?;
    }
    if !enabled()? {
        return Ok(());
    }
    let record = State::open(false)?
        .read(CURRENT, LIMIT)?
        .ok_or_else(|| Error("managed transaction has no admission intent".into()))?;
    // SAFETY: getppid takes no arguments.
    let parent = unsafe { libc::getppid() } as u64;
    let lock = fs::symlink_metadata(LOCK)?;
    require(
        record["phase"] == "commit-entered"
            && record["boot_id"] == operation::boot_id()?
            && record["pid"] == parent
            && record["lock"]["device"] == lock.dev()
            && record["lock"]["inode"] == lock.ino(),
        "managed ALPM admission is required",
    )
}

fn inventory(root: &File) -> Result<BTreeMap<String, String>> {
    generation_stage::inventory(root)?
        .lines()
        .map(|line| {
            let (name, version) = line
                .split_once(' ')
                .ok_or_else(|| Error("invalid Pacman inventory".into()))?;
            Ok((name.into(), version.into()))
        })
        .collect()
}

fn transaction_state(
    t: &Transaction,
    old: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut expected = old.clone();
    for r in &t.remove {
        require(
            expected.remove(&r.name).as_deref() == Some(r.version.as_str()),
            "resolved removal differs from local inventory",
        )?;
    }
    for a in &t.add {
        expected.insert(a.name.clone(), a.version.clone());
    }
    Ok(expected)
}

fn log_identity() -> Result<Value> {
    let parent = files::directory(Path::new("/var/log"), Some(0))?;
    let file = files::open_relative(&parent, Path::new("pacman.log"))?;
    let m = file.metadata()?;
    require(
        m.uid() == 0 && m.mode() & 0o022 == 0 && m.nlink() == 1,
        "unsafe Pacman transaction log",
    )?;
    let mut log = value!({"device":m.dev(),"inode":m.ino(),"offset":m.len()});
    // Device numbers can change across boots. Bind the log to its containing
    // subvolume when available, retaining strict device checks for old receipts.
    if parent.metadata()?.dev() == m.dev()
        && let Ok(root) = subvolume::containing_identity(parent.as_fd())
        && root["uuid"].is_string()
    {
        log["subvolume"] = root["uuid"].clone();
    }
    Ok(log)
}

fn same_log(before: &Value, after: &Value) -> bool {
    before["inode"] == after["inode"]
        && match before.get("subvolume") {
            Some(uuid) => uuid.is_string() && uuid == &after["subvolume"],
            None => before["device"] == after["device"],
        }
}

// Legacy receipts recorded device numbers only. Admission proved that the
// package database was on the root subvolume. A log on that same device
// therefore has the root UUID, which the caller revalidates before use.
// Keep the original inode and offset, and never rebind a separate log mount.
fn reconciliation_log(record: &Value) -> Value {
    let mut log = record["log"].clone();
    if log.get("subvolume").is_none()
        && log["device"].is_u64()
        && log["device"] == record["lock"]["device"]
        && record["root"]["uuid"].is_string()
    {
        log["subvolume"] = record["root"]["uuid"].clone();
    }
    log
}

fn log_observation(before: &Value) -> Result<Value> {
    let (offset, bytes) = log_text(before)?;
    let end = offset + bytes.len() as u64;
    let text = String::from_utf8_lossy(&bytes);
    Ok(value!({"tail_sha256":json::sha256(&bytes), "end":end,
        "started":text.lines().any(|line| line.ends_with("[ALPM] transaction started")),
        "completed":text.lines().any(|line| line.ends_with("[ALPM] transaction completed")),
        "changed":text.lines().any(|line| ["installed", "upgraded", "downgraded", "reinstalled", "removed"]
            .iter().any(|operation| line.contains(&format!("[ALPM] {operation} "))))}))
}

/// The Pacman log after `before`, bounded and on the same file.
fn log_text(before: &Value) -> Result<(u64, Vec<u8>)> {
    let after = log_identity()?;
    let offset = before["offset"]
        .as_u64()
        .ok_or_else(|| Error("missing Pacman log offset".into()))?;
    let end = after["offset"].as_u64().unwrap_or_default();
    require(
        same_log(before, &after) && end >= offset && end - offset <= LIMIT as u64,
        "Pacman log rotated or exceeds bound",
    )?;
    let parent = files::directory(Path::new("/var/log"), Some(0))?;
    let mut file = files::open_relative(&parent, Path::new("pacman.log"))?;
    let m = file.metadata()?;
    require(
        value!(m.dev()) == after["device"] && value!(m.ino()) == after["inode"],
        "Pacman log changed while being opened",
    )?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(end - offset).read_to_end(&mut bytes)?;
    require(
        bytes.len() as u64 == end - offset,
        "short Pacman log readback",
    )?;
    Ok((offset, bytes))
}

/// Hooks libalpm logged as started since the transaction's log offset.
fn logged_hooks(before: &Value) -> Result<Vec<String>> {
    let (_, bytes) = log_text(before)?;
    Ok(hooks_in(&String::from_utf8_lossy(&bytes)))
}

fn hooks_in(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split_once("[ALPM] running '"))
        .filter_map(|(_, rest)| rest.strip_suffix("'..."))
        .map(str::to_owned)
        .collect()
}

/// Hooks that may have written to the root: everything but the admission checks.
fn foreign_hooks(hooks: &[String]) -> Vec<String> {
    hooks
        .iter()
        .filter(|hook| !READ_ONLY_HOOKS.contains(&hook.as_str()))
        .cloned()
        .collect()
}

/// The log still begins with the observed transaction and records no later
/// package transaction. Unrelated appended lines do not invalidate evidence.
fn log_extends(before: &Value, observed: &Value) -> Result<()> {
    let (offset, bytes) = log_text(before)?;
    let end = json::unsigned(&observed["end"])?;
    require(end >= offset, "Pacman log offset regressed")?;
    let length =
        usize::try_from(end - offset).map_err(|_| Error("Pacman log offset overflow".into()))?;
    extends(&bytes, length, &observed["tail_sha256"])
}

fn extends(bytes: &[u8], length: usize, tail: &Value) -> Result<()> {
    require(
        bytes.len() >= length && value!(json::sha256(&bytes[..length])) == *tail,
        "Pacman log changed since the verified transaction",
    )?;
    require(
        !String::from_utf8_lossy(&bytes[length..])
            .lines()
            .any(|line| line.contains("[ALPM] transaction started")),
        "another package transaction ran since the verified transaction",
    )
}

/// Boot-affecting transactions bind the snapshot's module and firmware trees
/// over the running system until reboot.
/// Whether the running kernel's module view is retained, so package changes wait for a restart.
///
/// # Errors
///
/// Fails if the mount table cannot be read.
pub(crate) fn restart_first() -> Result<bool> {
    Ok(running_view_retained(&storage_runtime::rows()?))
}

fn running_view_retained(rows: &[enzimos_platform::mountinfo::Row]) -> bool {
    rows.iter()
        .any(|row| row.target == "/usr/lib/modules" || row.target == "/usr/lib/firmware")
}

fn require_layout(guard: &storage_runtime::Guard, installed_bytes: u64) -> Result<()> {
    let root = guard.root_descriptor()?;
    let root_id = subvolume::containing_identity(root.as_fd())?;
    let data = crate::storage::data_subvolumes(&guard.configuration)?;
    // With its own cache subvolume, the package cache is checked as a data mount below.
    let cache_separate = data.iter().any(|(target, _)| *target == "/var/cache");
    for path in [
        "usr",
        "etc",
        "var/lib/pacman/local",
        "var/cache/pacman",
        "usr/lib/modules",
        "usr/lib/firmware",
    ] {
        if cache_separate && path == "var/cache/pacman" {
            continue;
        }
        let dir = files::directory_relative(root, Path::new(path), Some(0))?;
        require(
            mount_identity::id(dir.as_fd(), true)? == guard.root_mount_id()
                && subvolume::containing_identity(dir.as_fd())? == root_id,
            "package inputs outside live root",
        )?;
    }
    let rows = storage_runtime::rows()?;
    for (target, key) in [
        ("/home", "home_subvol"),
        ("/etc/pacman.d/gnupg", "authority_subvol"),
    ] {
        let path = format!("/{}", field(&guard.configuration, key)?);
        let mount = files::directory(Path::new(target), Some(0))?;
        storage_runtime::mount_row(
            &rows,
            target,
            Some(&path),
            mount_identity::id(mount.as_fd(), false)?,
        )?;
        require(
            crate::filesystem::observe(mount.as_fd())?["filesystem_uuid"]
                == guard.configuration["filesystem_uuid"],
            "shared mount belongs to a different filesystem",
        )?;
    }

    for (target, name) in data {
        // Only the mount identity matters here; /var/tmp is world-writable by design.
        let mount = files::directory(Path::new(target), None)?;
        storage_runtime::mount_row(
            &rows,
            target,
            Some(&format!("/{name}")),
            mount_identity::id(mount.as_fd(), false)?,
        )?;
        require(
            crate::filesystem::observe(mount.as_fd())?["filesystem_uuid"]
                == guard.configuration["filesystem_uuid"],
            "data mount belongs to a different filesystem",
        )?;
    }
    require(
        !rows.iter().any(|row| {
            row.target.starts_with("/usr/") || row.target.starts_with("/var/lib/pacman/")
        }),
        "nested package tree mount",
    )?;
    let needed = installed_bytes
        .checked_add(512 * MIB)
        .ok_or_else(|| Error("live update space overflow".into()))?;
    require(
        update_resources::available(root)? >= needed,
        "insufficient Btrfs space for live update",
    )?;
    let mut unallocated = unallocated_bytes()?;
    if unallocated.is_some_and(|n| n < 512 * MIB) {
        // Free space can sit in partly used data chunks; compact a few once.
        if let Err(error) = crate::maintenance::quick_balance(root.as_fd()) {
            eprintln!("managed live update: Btrfs space reclaim failed: {error}");
        }
        unallocated = unallocated_bytes()?;
    }
    require(
        unallocated.is_some_and(|n| n >= 512 * MIB),
        "insufficient unallocated Btrfs metadata reserve",
    )?;

    require(
        rows.iter()
            .any(|row| row.target == "/boot" && row.filesystem == "vfat"),
        "managed live update requires an independently mounted ESP",
    )?;
    Ok(())
}

fn unallocated_bytes() -> Result<Option<u64>> {
    let report =
        operation::update_query("/usr/bin/btrfs", &["filesystem", "usage", "-b", "/"], 65536)?;
    let usage = std::str::from_utf8(&report).map_err(|_| Error("Btrfs usage encoding".into()))?;
    Ok(usage
        .lines()
        .find_map(|line| line.trim().strip_prefix("Device unallocated:"))
        .and_then(|v| v.trim().parse::<u64>().ok()))
}

/// The `%FILES%` section of a local Pacman database entry.
fn listed_files(desc: &str) -> impl Iterator<Item = &str> {
    desc.lines()
        .skip_while(|line| *line != "%FILES%")
        .skip(1)
        .take_while(|line| !line.is_empty())
}

fn transaction_names(t: &Transaction) -> Vec<&str> {
    t.add
        .iter()
        .map(|row| row.name.as_str())
        .chain(t.remove.iter().map(|row| row.name.as_str()))
        .collect()
}

fn held_boot_view(record: &Value) -> bool {
    record["boot_guard"].as_bool().unwrap_or_else(|| {
        record["affected"]
            .as_u64()
            .is_some_and(|flags| flags & 4 != 0)
    })
}

fn wire_affected(t: &Transaction) -> u64 {
    t.add
        .iter()
        .map(|a| a.affected)
        .chain(t.remove.iter().map(|r| r.affected))
        .fold(0, |previous, next| previous | u64::from(next))
}

pub(crate) fn component_trust(review: &Value) -> Result<()> {
    let databases = worker::recorded_databases(review)?;
    if crate::boot_management::depthcharge()? {
        match State::optional()? {
            Some(state) => {
                trust::epoch(&state, &databases)?;
            }
            None => {
                trust::verify_covered_signatures(&databases)?;
            }
        }
        return Ok(());
    }
    trust::epoch(&State::open(false)?, &databases)?;
    Ok(())
}

pub(crate) fn verify_component_sync(sync: &Path, review: &Value) -> Result<()> {
    let recorded = worker::recorded_databases(review)?;
    let repos: Vec<String> = recorded
        .as_object()
        .ok_or_else(|| Error("missing recorded AI repositories".into()))?
        .keys()
        .cloned()
        .collect();
    let databases = trust::databases_at(sync, &repos)?;
    require(
        databases == recorded,
        "AI repository bytes differ from the review",
    )?;
    component_trust(review)
}

fn component_change(t: &Transaction, live: &BTreeMap<String, String>) -> Result<Option<Value>> {
    let Some(name) = t.component.as_ref() else {
        return Ok(None);
    };
    use crate::ai_components::optional_detected;
    let path = Path::new(crate::rolling_update::TRANSACTION);
    let installed = fs::symlink_metadata(path)?;
    let writer = fs::metadata(format!("/proc/{}/exe", t.pid))?;
    require(
        installed.is_file()
            && installed.uid() == 0
            && installed.mode() & 0o022 == 0
            && files::identity(&installed) == files::identity(&writer)
            && t.review.is_some()
            && crate::ai_components::optional_package(name),
        "AI component request does not match the installed package writer",
    )?;
    let active = crate::ai_components::active_review()?;
    require(
        t.review.as_deref() == Some(&json::sha256(&json::canonical(&active)?))
            && active["plan"]["package"] == *name,
        "AI package review changed before admission",
    )?;
    let plan = &active["plan"];
    if t.add.is_empty() {
        require(
            plan["change"] == "remove" && t.remove.iter().any(|removed| &removed.name == name),
            "AI component removal does not include its selected package",
        )?;
        return Ok(Some(active));
    }
    let extras = plan["extras"].as_array().map_or(&[][..], Vec::as_slice);
    let adds_extras = extras.iter().all(|extra| {
        extra
            .as_str()
            .is_some_and(|extra| t.add.iter().any(|pkg| pkg.name == extra))
    });
    let repository = enzimos_platform::mesh_providers::optional_repository(name);
    let named = match plan["change"].as_str() {
        Some("install") => {
            t.add.iter().any(|pkg| {
                &pkg.name == name
                    && repository.map_or(pkg.repo == "enzimos-os", |r| r.serves(&pkg.repo))
            }) && optional_detected(name)
        }
        // Kernel headers for a driver that is already installed.
        Some("headers") => {
            live.contains_key(name)
                && !extras.is_empty()
                && extras
                    .iter()
                    .all(|extra| extra.as_str().is_some_and(|e| e.ends_with("-headers")))
        }
        _ => false,
    };
    require(
        named
            && adds_extras
            && t.remove.is_empty()
            && t.add.iter().all(|pkg| !live.contains_key(&pkg.name)),
        "AI installation must add a matching component without changing installed packages",
    )?;
    Ok(Some(active))
}

fn effect_rows_match(review: &Value, additions: &[Value], removals: &[Value]) -> bool {
    let set =
        |rows: &[Value], fields: &[&str]| -> Option<std::collections::BTreeSet<Vec<String>>> {
            rows.iter()
                .map(|row| {
                    fields
                        .iter()
                        .map(|field| row[*field].as_str().map(str::to_owned))
                        .collect()
                })
                .collect()
        };
    let matches = |expected: &Value, actual: &[Value], fields: &[&str]| {
        expected.as_array().is_some_and(|expected| {
            expected.len() == actual.len()
                && set(actual, fields).is_some_and(|actual| set(expected, fields) == Some(actual))
        })
    };
    matches(
        &review["packages"],
        additions,
        &["name", "version", "repo", "sha256"],
    ) && matches(&review["removals"], removals, &["name", "version"])
}

/// Admission was refused after this transaction recorded its intent, so Pacman
/// writes nothing. Abandon the intent now: left pending, it would refuse every
/// later update and keep the login screen from starting.
fn abandon_admission(t: &Transaction, state: &State, lock: &files::Lock) {
    let result = (|| -> Result<()> {
        let Some(mut r) = state.read(CURRENT, LIMIT)? else {
            return Ok(());
        };
        if !(pending(&r)
            && r["wire_sha256"] == t.digest.as_str()
            && r["boot_id"] == operation::boot_id()?
            && resume::prewrite(&r))
        {
            return Ok(());
        }
        if r["bootable"] == true {
            boot::restore_selector(&r, lock, true)?;
        }
        r["phase"] = value!("abandoned");
        r["result"] = value!("failed-before-writes");
        state.write(&format!("{}.json", field(&r, "id")?), &r)?;
        state.write(CURRENT, &r)?;
        if r["bootable"] != true {
            let control = state_control()?;
            if let Err(error) = retention::reclaim_orphans(state, &control, lock) {
                eprintln!("managed live update: unfinished restore point kept: {error}");
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("managed live update: the refused update still needs review: {error}");
    }
}

fn state_control() -> Result<String> {
    let guard = storage_runtime::Guard::observe()?;
    Ok(field(&guard.configuration, "control_subvol")?.to_owned())
}

fn begin(t: &Transaction, state: &State, lock: &files::Lock) -> Result<()> {
    restore::idle(state)?;
    // Pacman's lock keeps publishers that start later from copying to the ESP.
    let _recovery = space::recovery_lock()?;
    let guard = storage_runtime::Guard::observe()?;
    require(
        !running_view_retained(&storage_runtime::rows()?),
        RESTART_FIRST,
    )?;
    let control = field(&guard.configuration, "control_subvol")?.to_owned();
    retention::resume(state, &control, lock)?;
    let root = guard.root_descriptor()?;
    let binding = guard.backup_root_binding()?;
    crate::update_apply_pending::entry()?;
    crate::signed_entry::enable::pending_entry()?;
    let idle = crate::transition_idle::Snapshot::online()?;
    let installed_bytes = t
        .add
        .iter()
        .try_fold(0u64, |sum, a| sum.checked_add(a.installed_bytes))
        .ok_or_else(|| Error("live update space overflow".into()))?;
    require_layout(&guard, installed_bytes)?;
    let live = inventory(root)?;
    let expected = transaction_state(t, &live)?;
    let component = component_change(t, &live)?;
    // Removal-only plans consume the installed inventory and no repository artifacts.
    let (databases, epoch) = if let Some(component) = &component {
        let inputs = &component["plan"]["inputs"];
        require(
            inputs["inventory_sha256"]
                == json::sha256(generation_stage::inventory(root)?.as_bytes()),
            "installed inventory differs from the AI review",
        )?;
        let (configuration, _) = crate::rolling_update::config()?;
        require(
            inputs["config_sha256"] == json::sha256(&configuration)
                && inputs["keyring_sha256"]
                    == crate::rolling_update::keyring(Path::new("/etc/pacman.d/gnupg"), None)?,
            "Pacman configuration or keyring changed after the AI review",
        )?;
        if t.add.is_empty() {
            (value!({}), value!({"manifest":null,"manifest_sha256":null}))
        } else {
            let sync = Path::new(field(component, "sync")?);
            let held = files::directory(sync, Some(0))?.metadata()?;
            let writer = fs::metadata(format!("/proc/{}/root/var/lib/pacman/sync", t.pid))?;
            require(
                files::identity(&held) == files::identity(&writer),
                "AI writer did not use the reviewed staging directory",
            )?;
            let databases = trust::databases_at(sync, &t.repositories)?;
            require(
                databases == worker::recorded_databases(inputs)?,
                "AI repository bytes differ from the review",
            )?;
            let epoch = trust::epoch(state, &databases)?;
            (databases, epoch)
        }
    } else if t.add.is_empty() {
        // Removing packages reads no repository: a system that has never
        // synchronized its databases can still remove a package.
        (value!({}), value!({"manifest":null,"manifest_sha256":null}))
    } else {
        let databases = trust::databases(&t.repositories)?;
        let epoch = trust::epoch(state, &databases)?;
        (databases, epoch)
    };
    let additions = t
        .add
        .iter()
        .map(|a| trust::archive(a, &epoch["manifest"]))
        .collect::<Result<Vec<_>>>()?;
    let archives = t
        .add
        .iter()
        .map(|add| {
            let parent = files::directory(
                add.pin
                    .parent()
                    .ok_or_else(|| Error("archive parent".into()))?,
                Some(0),
            )?;
            files::open_relative(&parent, Path::new("archive"))
        })
        .collect::<Result<Vec<_>>>()?;
    let removals = t
        .remove
        .iter()
        .map(|r| value!({"name":r.name,"version":r.version,"affected":r.affected}))
        .collect::<Vec<_>>();
    if let Some(component) = &component {
        require(
            effect_rows_match(&component["plan"], &additions, &removals),
            "AI transaction effects differ from the approved packages",
        )?;
    }
    let id = operation::boot_id()?;
    let timestamp = clock()?;
    let nonce = files::read_kernel(Path::new("/proc/sys/kernel/random/uuid"), 64)?;
    let nonce = std::str::from_utf8(&nonce)
        .map_err(|_| Error("restore point ID encoding".into()))?
        .trim();
    crate::identity::uuid(nonce)?;
    let point = format!("pre-update-{timestamp}-{nonce}");
    let before = state.read(CURRENT, LIMIT)?;
    require(
        !before.as_ref().is_some_and(pending),
        "unfinished managed live update requires review",
    )?;
    let stored_action = before
        .as_ref()
        .filter(|v| v["boot_id"] == id)
        .and_then(|v| v["pending_activation"].as_u64())
        .unwrap_or_default();
    let mut record = value!({"schema":1,"id":point,"phase":"intent","utc_seconds":timestamp,
        "boot_id":id,"capture_time_source":"system-clock","reason":"before-system-update",
        "root":binding["root"],"wire_sha256":t.digest,"lock":{"device":t.device,"inode":t.inode},
        "pid":t.pid,"component":t.component,"review_sha256":t.review,"old_sha256":json::sha256(&json::canonical(&value!(live))?),
        "expected":expected,"databases":databases,"epoch":epoch["manifest_sha256"],
        "packages":additions,"removals":removals,"log":log_identity()?,
        "control":{"device":state.dir.metadata()?.dev(),"inode":state.dir.metadata()?.ino()},
        "pending_activation":stored_action,"bootable":false});
    cleanup::superseded_roots(state, &control, lock)?;
    record["boot"] = boot::intent()?;
    let anchors = boot::live_intent(&record["boot"])?;
    let (members, images) = boot::initramfs_members(&record["boot"], &anchors)?;
    let mut impact = impact::projected(root, &transaction_names(t), &archives, &members)?;
    boot_inputs::observe(&mut impact, Some(state), root, &images);
    if let Some(review) = t.review.as_deref()
        && component.is_none()
    {
        let targets = worker::verify_prediction(state, review, &impact.prediction())?;
        if targets.is_array() {
            record["runtime_repair"] = targets;
        }
    }
    let boot_guard = impact.boot_candidates || wire_affected(t) & 4 != 0;
    record["affected"] = value!(impact.flags());
    record["boot_guard"] = value!(boot_guard);
    record["boot_members"] = value!(members);
    record["boot_images"] = images;
    if boot_guard {
        record["live_anchors"] = anchors;
    }
    state.write(CURRENT, &record)?;
    subvolume::snapshot(state.dir.as_fd(), root.as_fd(), &point, true)?;
    subvolume::sync(state.dir.as_fd())?;
    let saved = files::directory_relative(&state.dir, Path::new(&point), Some(0))?;
    let (observed, readonly) = subvolume::observe(saved.as_fd(), &point)?;
    require(
        readonly
            && subvolume::containing_identity(saved.as_fd())?["parent_uuid"]
                == binding["root"]["uuid"]
            && inventory(&saved)? == live,
        "restore snapshot differs from the verified live root",
    )?;
    package_owner(t)?;
    idle.recheck()?;
    guard.recheck()?;
    let captured_lock =
        files::open_relative(&saved, Path::new("var/lib/pacman/db.lck"))?.metadata()?;
    require(
        captured_lock.is_file()
            && captured_lock.uid() == 0
            && captured_lock.nlink() == 1
            && captured_lock.len() == 0
            && captured_lock.ino() == t.inode,
        "saved Pacman lock differs from the original transaction",
    )?;
    record["snapshot_lock_inode"] = value!(captured_lock.ino());
    record["snapshot"] = observed;
    record["phase"] = value!("snapshot-verified");
    state.write(CURRENT, &record)?;
    let esp = crate::boot_volume::Volume::observe()?;
    let reserve = space::recovery_reserve(&esp, t.add.iter().map(|row| row.name.as_str()))?;
    let stage = boot::Stage::build(&saved, true, &mut || lock.recheck())?;
    let (retired, reserve) = space::for_capture(
        state,
        &control,
        lock,
        &stage,
        &esp,
        reserve,
        impact.flags() & 4 != 0,
    )?;
    if retired {
        record["boot"] = boot::intent()?;
        if boot_guard {
            record["live_anchors"] = boot::live_intent(&record["boot"])?;
        }
    }
    record["esp_reserve"] = value!(reserve);
    state.write(CURRENT, &record)?;
    record["publication"] = boot::publish_staged(&record, &stage, lock)?;
    record["phase"] = value!("boot-ready");
    record["bootable"] = value!(true);
    state.write(CURRENT, &record)?;
    package_owner(t)?;
    idle.recheck()?;
    guard.recheck()?;
    boot::select_safe(&record, lock)?;
    if boot_guard {
        running::hold(&saved, lock)?;
    }
    record["phase"] = value!("boot-selected");
    state.write(&format!("{point}.json"), &record)?;
    state.write(CURRENT, &record)
}

fn writer_isolated() -> Result<()> {
    require(
        fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")?
            && storage_runtime::rows()?
                .iter()
                .rev()
                .find(|row| row.target == "/boot")
                .is_some_and(|row| row.options.split(',').any(|value| value == "ro")),
        "package writer lacks a private namespace with a read-only ESP",
    )
}

#[allow(
    unsafe_code,
    reason = "The gate joins the verified publisher mount namespace."
)]
fn publisher_namespace() -> Result<()> {
    writer_isolated()?;
    let namespace = File::open("/proc/1/ns/mnt")?;
    use std::os::fd::AsRawFd;
    require(
        // SAFETY: The pinned descriptor names the mount namespace of PID 1.
        unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) } == 0,
        "cannot join the boot publisher namespace",
    )?;
    storage_runtime::initial_namespace()
}

fn authorizes_authority_hook(record: &Value) -> bool {
    record["phase"] == "commit-entered"
        && record["packages"].as_array().is_some_and(|packages| {
            packages
                .iter()
                .any(|row| row["name"] == "archlinux-keyring")
        })
}

pub(crate) fn defer_authority_hook() -> Result<Value> {
    protect_hook()?;
    publisher_namespace()?;
    let lock = operation::lock_for_live_publication()?;
    protect_hook()?;
    let record = State::open(false)?
        .read(CURRENT, LIMIT)?
        .ok_or_else(|| Error("managed transaction intent missing".into()))?;
    require(
        authorizes_authority_hook(&record) && receipt_owner_active(&record),
        "authority refresh requires the entered keyring transaction",
    )?;
    lock.recheck()?;
    crate::deferred_runtime::contended("authority")?;
    Ok(value!({"status":"authority-refresh-deferred-to-next-boot"}))
}

fn record_verification(record: &mut Value, result: Result<()>) -> Result<()> {
    record["runtime_verified"] = value!(result.is_ok());
    if result.is_err() {
        record["phase"] = value!("repair-required");
        record["result"] = value!("committed-runtime-unverified");
    }
    result
}

#[test]
fn runtime_repair_failure_preserves_the_restore_route() {
    for phase in ["packages-observed", "live-boot-ready"] {
        let mut record =
            value!({"phase":phase,"runtime_repair":["enzimos-native-runtime"],"bootable":true});
        assert!(record_verification(&mut record, Err(Error("unverified".into()))).is_err());
        assert!(pending(&record));
        assert_eq!(record["phase"], "repair-required");
        assert_eq!(record["runtime_verified"], false);
        assert_eq!(record["bootable"], true);
    }
}

fn finish_ready(
    state: &State,
    mut record: Value,
    lock: &files::Lock,
    allow_original: bool,
) -> Result<()> {
    boot::verify(&record)?;
    if let Some(publication) = record.get("live_publication") {
        boot::verify_publication(
            &crate::boot_volume::Volume::observe()?,
            &record["boot"],
            publication,
        )?;
    }
    if held_boot_view(&record)
        && record["affected"]
            .as_u64()
            .is_some_and(|flags| flags & 4 == 0)
        && record["boot_id"] == operation::boot_id()?
    {
        let (_, saved) = restore::point(state, field(&record, "id")?)?;
        running::release(&saved)?;
    }
    if let Some(object) = record.as_object_mut() {
        object.remove("boot_members");
    }
    if record["runtime_repair"].is_array() {
        let result = runtime_repair::verified_commit(&files::directory(Path::new("/"), Some(0))?);
        if let Err(error) = record_verification(&mut record, result) {
            state.write(&format!("{}.json", field(&record, "id")?), &record)?;
            state.write(CURRENT, &record)?;
            return Err(error);
        }
    }
    boot::restore_selector(&record, lock, allow_original)?;
    record["phase"] = value!("applied");
    record["applied_seconds"] = value!(clock()?);
    let activation =
        json::unsigned(&record["pending_activation"])? | json::unsigned(&record["affected"])?;
    record["pending_activation"] = value!(activation);
    record["result"] = value!(if activation & 4 != 0 {
        "applied-restart"
    } else if activation & 2 != 0 {
        "applied-sign-out"
    } else {
        "applied"
    });
    state.write(&format!("{}.json", field(&record, "id")?), &record)?;
    state.write(CURRENT, &record)?;
    // A failed record only makes the next update rebuild the boot images again.
    if record.get("live_publication").is_some()
        && let Err(error) = boot_inputs::record(state)
    {
        eprintln!("managed live update: boot inputs not recorded: {error}");
    }
    // The update is complete. A retained payload is retried after the next one.
    if let Err(error) = payloads::retire(state, &record, lock) {
        eprintln!("managed live update: superseded boot files retained: {error}");
    }
    // Only the newest restore point is kept. A failed retirement resumes from
    // its receipt before the next update.
    if record["bootable"] == true
        && let Err(error) =
            state_control().and_then(|control| retention::trim_after_apply(state, &control, lock))
    {
        eprintln!("managed live update: older restore points retained: {error}");
    }
    // The update is installed and its restore point is a snapshot, so the
    // downloaded archives are not needed again.
    if let Err(error) = worker::prune_cache(&std::collections::BTreeSet::new()) {
        eprintln!("managed live update: downloaded packages retained: {error}");
    }
    Ok(())
}

fn transition(t: &Transaction, state: &State, action: &str, lock: files::Lock) -> Result<()> {
    let mut r = state
        .read(CURRENT, LIMIT)?
        .ok_or_else(|| Error("managed transaction intent missing".into()))?;
    require(
        r["boot_id"] == operation::boot_id()?
            && r["wire_sha256"] == t.digest
            && r["control"]["device"] == state.dir.metadata()?.dev()
            && r["control"]["inode"] == state.dir.metadata()?.ino(),
        "libalpm wire and durable intent differ",
    )?;
    if action == "enter" {
        writer_isolated()?;
        require(
            r["phase"] == "boot-selected" && r["bootable"] == true,
            "verified safe boot selection is required before commit",
        )?;
        if held_boot_view(&r) {
            let (_, saved) = restore::point(state, field(&r, "id")?)?;
            running::verify_writer(&saved)?;
        }
        r["phase"] = value!("commit-entered");
        return state.write(CURRENT, &r);
    }
    require(
        r["phase"] == "commit-entered",
        "original live commit authorization is missing",
    )?;
    let root = files::directory(Path::new("/"), Some(0))?;
    let actual = value!(inventory(&root)?);
    let log = log_observation(&r["log"])?;
    let consistent = actual == r["expected"]
        && log["started"] == true
        && log["completed"] == true
        && log["changed"] == true;
    r["actual_sha256"] = value!(json::sha256(&json::canonical(&actual)?));
    r["log_observation"] = log;
    subvolume::sync(root.as_fd())?;
    // The owning libalpm process reports a failure synchronously. It logs the
    // transaction start before it extracts any package, so a missing start
    // with an unchanged local database proves no package was written.
    if action == "uncertain"
        && r["log_observation"]["started"] == false
        && r["log_observation"]["changed"] == false
        && r["actual_sha256"] == r["old_sha256"]
    {
        return refused_by_hook(t, state, r, &root, lock);
    }
    if action != "complete" || !consistent {
        r["phase"] = value!("repair-required");
        r["result"] = value!("interrupted-repair-required");
        state.write(&format!("{}.json", field(&r, "id")?), &r)?;
        state.write(CURRENT, &r)?;
        return Err(Error(
            "live transaction needs repair or a verified restore".into(),
        ));
    }
    let (_, saved) = restore::point(state, field(&r, "id")?)?;
    let members = json::array(&r["boot_members"])?
        .iter()
        .map(json::string)
        .map(|name| name.map(str::to_owned))
        .collect::<Result<_>>()?;
    let mut impact = impact::observed(
        &saved,
        &root,
        &transaction_names(t),
        &members,
        held_boot_view(&r),
    )?;
    // Publication needs the anchors recorded for a boot-changing intent. A
    // change made only by this transaction's scriptlets waits for the next update.
    if held_boot_view(&r) && r.get("boot_images").is_some() {
        boot_inputs::observe(&mut impact, Some(state), &root, &r["boot_images"]);
    }
    r["affected"] = value!(impact.flags());
    r["restart_reasons"] = value!(impact.reasons);
    r["phase"] = value!("packages-observed");
    state.write(CURRENT, &r)?;
    let staged = if impact.flags() & 4 != 0 {
        match boot::Stage::live(&root, &mut || lock.recheck()) {
            Ok(stage) => Some(stage),
            Err(error) => return Err(boot_failed(state, error)),
        }
    } else {
        None
    };
    // A lock witness is relative to its mount namespace. The real ALPM lock
    // remains held, and the durable intent fences independent mutators.
    drop(lock);
    publisher_namespace()?;
    package_owner(t)?;
    let lock = match operation::lock_for_live_publication() {
        Ok(lock) => lock,
        Err(error) => return Err(boot_failed(&State::open(false)?, error)),
    };
    let state = State::open(false)?;
    require(
        state.read(CURRENT, LIMIT)?.as_ref() == Some(&r),
        "transaction changed across publisher handoff",
    )?;
    let guard = storage_runtime::Guard::observe()?;
    require(
        guard.backup_root_binding()?["root"] == r["root"],
        "publisher sees a different live root",
    )?;
    boot::verify(&r)?;
    if let Some(stage) = staged {
        publish_live(&state, &mut r, &stage, &lock).map_err(|error| boot_failed(&state, error))?;
    }
    let refreshed = esp_refresh::refresh(&state, &r, &lock);
    if refreshed != value!({"updated":[],"removed":[],"kept":{}}) {
        eprintln!("enzimOS boot files: {refreshed}");
    }
    r["phase"] = value!("live-boot-ready");
    state.write(CURRENT, &r)?;
    finish_ready(&state, r, &lock, false)
}

/// Publish the live boot payloads, recording each loader write so an
/// interrupted attempt can be undone before it is retried.
fn publish_live(
    state: &State,
    r: &mut Value,
    stage: &boot::Stage,
    lock: &files::Lock,
) -> Result<()> {
    let mut written = r.clone();
    let publication = boot::publish_live(r, stage, lock, &mut |partial: &Value| {
        written["live_partial"] = partial.clone();
        state.write(CURRENT, &written)
    })?;
    let volume = crate::boot_volume::Volume::observe()?;
    boot::verify_publication(&volume, &r["boot"], &publication)?;
    volume.sync()?;
    if let Some(object) = r.as_object_mut() {
        object.remove("live_partial");
        object.remove("boot_error");
    }
    r["live_publication"] = publication;
    Ok(())
}

/// Packages are installed but their boot files are not yet published. The
/// restore point stays the default until `reconcile` retries the publication.
fn boot_failed(state: &State, error: Error) -> Error {
    let recorded = (|| {
        let mut r = state
            .read(CURRENT, LIMIT)?
            .ok_or_else(|| Error("managed transaction intent missing".into()))?;
        r["result"] = value!("boot-publication-failed");
        r["boot_error"] = value!(enzimos_platform::diagnostic::bounded(&error.0));
        state.write(CURRENT, &r)
    })();
    if let Err(record) = recorded {
        eprintln!("managed live update: boot failure not recorded: {record}");
    }
    // Pacman follows this with its generic "no packages were upgraded"; say
    // plainly that the packages are installed and what happens next.
    Error(format!(
        "updates were installed but their boot files could not be published ({}). \
         The packages ARE installed, whatever Pacman reports next. Until the update is \
         repaired in Settings, the system starts the previous version.",
        error.0
    ))
}

/// A pre-transaction hook failed before libalpm wrote any package. Return the
/// default to the live root, which keeps its verified boot files, home and
/// shared storage. Hooks other than the read-only admission checks may have
/// changed files outside the package database, so compare the trees they
/// commonly change against the restore point and record the result.
fn refused_by_hook(
    t: &Transaction,
    state: &State,
    mut r: Value,
    root: &File,
    lock: files::Lock,
) -> Result<()> {
    let hooks = logged_hooks(&r["log"])?;
    let foreign = foreign_hooks(&hooks);
    let changed = if foreign.is_empty() {
        Vec::new()
    } else {
        let (_, saved) = restore::point(state, field(&r, "id")?)?;
        changed_trees(root, &saved)
    };
    r["hook_failure"] = value!({"hooks":hooks,"foreign":foreign,"changed":changed});
    state.write(CURRENT, &r)?;
    drop(lock);
    publisher_namespace()?;
    package_owner(t)?;
    let lock = operation::lock_for_live_publication()?;
    let state = State::open(false)?;
    require(
        state.read(CURRENT, LIMIT)?.as_ref() == Some(&r),
        "transaction changed across publisher handoff",
    )?;
    require(
        storage_runtime::Guard::observe()?.backup_root_binding()?["root"] == r["root"],
        "publisher sees a different live root",
    )?;
    boot::verify(&r)?;
    boot::restore_selector(&r, &lock, true)?;
    // An unchanged running view can be released, so a retry needs no restart.
    if held_boot_view(&r) && changed.iter().all(|tree| !tree.starts_with("usr/lib/")) {
        let (_, saved) = restore::point(&state, field(&r, "id")?)?;
        if let Err(error) = running::release(&saved) {
            eprintln!("managed live update: running kernel view kept until restart: {error}");
        }
    }
    r["phase"] = value!("abandoned");
    r["result"] = value!(if changed.is_empty() {
        "failed-before-writes"
    } else {
        "failed-hook-changed-root"
    });
    state.write(&format!("{}.json", field(&r, "id")?), &r)?;
    state.write(CURRENT, &r)?;
    Err(Error(if changed.is_empty() {
        "a package hook failed before any package was installed; nothing changed".into()
    } else {
        format!(
            "a package hook failed before any package was installed but changed {}; retry the update or restore the saved point",
            changed.join(", ")
        )
    }))
}

/// Trees a pre-transaction hook commonly changes. A snapshot keeps each
/// inode's number and times, so any change shows up as a differing entry.
const HOOK_TREES: [&str; 5] = [
    "etc",
    "usr/lib/modules",
    "usr/lib/firmware",
    "usr/lib/initcpio",
    "var/lib/dkms",
];

fn changed_trees(root: &File, saved: &File) -> Vec<String> {
    // Separately mounted trees, such as the package keyring, are not in the snapshot.
    let mounts = storage_runtime::rows()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.target.strip_prefix('/'))
                .filter(|target| !target.is_empty())
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    HOOK_TREES
        .iter()
        .filter(|tree| {
            match (
                tree_listing(root, tree, &mounts),
                tree_listing(saved, tree, &mounts),
            ) {
                (Ok(live), Ok(kept)) => live != kept,
                _ => true,
            }
        })
        .map(|tree| (*tree).to_owned())
        .collect()
}

type Entry = (u32, u64, u64, i64, i64, i64, i64);

/// Every entry under `tree`, without following links.
fn tree_listing(
    base: &File,
    tree: &str,
    mounts: &std::collections::BTreeSet<String>,
) -> Result<BTreeMap<String, Entry>> {
    use std::os::fd::AsRawFd;
    let mut found = BTreeMap::new();
    let top = std::path::PathBuf::from(format!("/proc/self/fd/{}/{tree}", base.as_raw_fd()));
    match fs::symlink_metadata(&top) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    let mut pending = vec![(top, String::new())];
    while let Some((directory, relative)) = pending.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let m = fs::symlink_metadata(entry.path())?;
            let key = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            if mounts.contains(&format!("{tree}/{key}")) {
                continue;
            }
            require(found.len() < 400_000, "hook tree comparison bound")?;
            found.insert(
                key.clone(),
                (
                    m.mode(),
                    m.ino(),
                    m.size(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                ),
            );
            if m.is_dir() {
                pending.push((entry.path(), key));
            }
        }
    }
    Ok(found)
}

/// Run the internal libalpm gate. The parent must own the real Pacman lock.
///
/// # Errors
///
/// Refuses invalid mode, lock ownership, trust, snapshot, or completion evidence.
pub fn gate(action: &str, input: impl Read) -> Result<()> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    crate::recovery_bootstrap::protect_credentials()?;
    require(
        matches!(action, "begin" | "enter" | "complete" | "uncertain"),
        "unknown live gate action",
    )?;
    let t = wire::read(input)?;
    package_owner(&t)?;
    if action == "begin" {
        if storage_runtime::initial_namespace().is_err() {
            publisher_namespace()?;
        } else {
            require(
                wire_affected(&t) & 4 == 0,
                "boot updates require a pre-isolated Pacman writer",
            )?;
        }
        package_owner(&t)?;
    }
    let lock = gate_lock(
        action,
        operation::lock_for_live_update,
        operation::lock_for_live_publication,
    )?;
    let state = State::open(action == "begin")?;
    lock.recheck()?;
    if action == "begin" {
        begin(&t, &state, &lock).inspect_err(|_| abandon_admission(&t, &state, &lock))
    } else {
        transition(&t, &state, action, lock)
    }
}

/// Only admission refuses a busy policy lock. Later steps follow the safe boot
/// selection, so a brief independent contender must not strand the transaction.
fn gate_lock<T>(
    action: &str,
    admit: impl FnOnce() -> Result<T>,
    wait: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if action == "begin" { admit() } else { wait() }
}

/// Finish an interrupted retirement, resume an idempotent boot publication, or
/// close a provably pre-commit interruption after package lock ownership was resolved.
///
/// # Errors
///
/// Refuses a remaining Pacman lock, an ambiguous write boundary or a changed root.
pub fn reconcile() -> Result<Value> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    require(
        !storage_runtime::live_preview(),
        "updates are disabled in restore point previews",
    )?;
    crate::recovery_bootstrap::protect_credentials()?;
    let operation_lock = operation::lock_for_live_update()?;
    reconcile_locked(&operation_lock)
}

fn reconcile_locked(operation_lock: &files::Lock) -> Result<Value> {
    let guard = storage_runtime::Guard::observe()?;
    release_interrupted_lock(&guard)?;
    // Own the normal Pacman lock while inspecting the previous transaction.
    // Creating it is nonblocking, so the opposite ordering cannot deadlock.
    let mut pacman_lock = crate::pacman_lock::PacmanLock::reconcile(operation_lock)?;
    let state = State::open(false)?;
    let control = field(&guard.configuration, "control_subvol")?.to_owned();
    retention::resume(&state, &control, operation_lock)?;
    cleanup::superseded_roots(&state, &control, operation_lock)?;
    let Some(mut r) = state.read(CURRENT, LIMIT)?.filter(pending) else {
        pacman_lock.close()?;
        return status();
    };
    let boot_changed = r["affected"]
        .as_u64()
        .is_some_and(|affected| affected & 4 != 0);
    let observed = r["phase"] == "packages-observed";
    if r["phase"] == "live-boot-ready" || observed {
        require(
            guard.backup_root_binding()?["root"] == r["root"]
                && inventory_digest(guard.root_descriptor()?)? == r["actual_sha256"],
            "live root or package inventory changed since the verified transaction",
        )?;
        log_extends(&reconciliation_log(&r), &r["log_observation"])?;
        guard.recheck()?;
        pacman_lock.recheck()?;
        if observed && boot_changed {
            boot::verify(&r)?;
            boot::undo_live(&r, operation_lock)?;
            let stage =
                boot::Stage::resumed(operation_lock).map_err(|error| boot_failed(&state, error))?;
            publish_live(&state, &mut r, &stage, operation_lock)
                .map_err(|error| boot_failed(&state, error))?;
        }
        if observed {
            r["phase"] = value!("live-boot-ready");
            state.write(CURRENT, &r)?;
        }
        finish_ready(&state, r, operation_lock, true)?;
        pacman_lock.close()?;
        return status();
    }
    require(
        resume::prewrite(&r),
        "commit may have written packages; retain evidence for repair or restore",
    )?;
    require(
        guard.backup_root_binding()?["root"] == r["root"]
            && inventory_digest(guard.root_descriptor()?)? == r["old_sha256"],
        "running root or local inventory differs from the original intent",
    )?;
    let log = log_observation(&reconciliation_log(&r))?;
    require(
        log["started"] == false && log["changed"] == false,
        "Pacman log contains transaction writes",
    )?;
    guard.recheck()?;
    pacman_lock.recheck()?;
    if r["bootable"] == true {
        boot::restore_selector(&r, operation_lock, true)?;
    }
    r["phase"] = value!("abandoned");
    r["result"] = value!("failed-before-writes");
    state.write(&format!("{}.json", field(&r, "id")?), &r)?;
    state.write(CURRENT, &r)?;
    // A capture or publication cut short leaves a snapshot or partial boot
    // directory that no loader entry names. The next update retries this.
    if r["bootable"] != true
        && let Err(error) = retention::reclaim_orphans(&state, &control, operation_lock)
    {
        eprintln!("managed live update: unfinished restore point kept: {error}");
    }
    pacman_lock.close()?;
    status()
}

/// The Pacman lock of a transaction interrupted in an earlier boot. The
/// record names the lock's inode in this root, and its owner cannot outlive
/// that boot, so the lock is proven stale rather than merely old. Btrfs
/// assigns device numbers per boot, so only the root identity and inode count.
fn release_interrupted_lock(guard: &storage_runtime::Guard) -> Result<()> {
    if !lock_present()? {
        return Ok(());
    }
    let Some(state) = State::optional()? else {
        return Ok(());
    };
    let Some(record) = state.read(CURRENT, LIMIT)?.filter(pending) else {
        return Ok(());
    };
    let held = fs::symlink_metadata(LOCK)?;
    let interrupted = record["boot_id"] != operation::boot_id()?
        || (component_prewrite(&record)
            && record["pid"].as_u64().is_some_and(|pid| {
                pid > 1
                    && fs::metadata(format!("/proc/{pid}"))
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            }));
    if interrupted
        && record["root"]["uuid"] == guard.backup_root_binding()?["root"]["uuid"]
        && record["lock"]["inode"] == held.ino()
        && held.is_file()
        && held.uid() == 0
        && held.nlink() == 1
        && held.len() == 0
    {
        fs::remove_file(LOCK)?;
    }
    Ok(())
}

/// Build boot inputs for [`reconcile`] in a private mount namespace where the
/// running kernel's retained module and firmware view is detached.
///
/// # Errors
///
/// Refuses unless an observed boot-affecting transaction awaits publication.
#[allow(
    unsafe_code,
    reason = "Detach the retained view in a private mount namespace."
)]
pub fn stage_boot(target: &str) -> Result<()> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    // Signed boot inputs read the owner credentials.
    crate::recovery_bootstrap::protect_credentials()?;
    let target = Path::new(target);
    require(
        target.parent() == Some(Path::new(operation::STATE))
            && target
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("live-boot-")),
        "invalid live boot stage directory",
    )?;
    let r = State::open(false)?
        .read(CURRENT, LIMIT)?
        .ok_or_else(|| Error("managed transaction intent missing".into()))?;
    require(
        r["phase"] == "packages-observed"
            && r["affected"].as_u64().is_some_and(|a| a & 4 != 0)
            && lock_present()?,
        "no observed boot update awaits publication",
    )?;
    // SAFETY: unshare and mount take no borrowed pointers beyond literals.
    let private = unsafe {
        libc::unshare(libc::CLONE_NEWNS) == 0
            && libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) == 0
    };
    require(private, "cannot create a private boot stage namespace")?;
    for target in [c"/usr/lib/firmware", c"/usr/lib/modules"] {
        let name = target.to_str().unwrap_or_default();
        while storage_runtime::rows()?
            .iter()
            .any(|row| row.target == name)
        {
            // SAFETY: The target is a NUL-terminated literal.
            let detached = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
            require(detached == 0, "cannot detach the running kernel view")?;
        }
    }
    let root = files::directory(Path::new("/"), Some(0))?;
    boot::Stage::live(&root, &mut || Ok(()))?.export(target)
}

fn inventory_digest(root: &File) -> Result<Value> {
    Ok(value!(json::sha256(&json::canonical(&value!(inventory(
        root
    )?))?)))
}

/// Select a verified dated restore point for a single boot.
///
/// # Errors
///
/// Refuses a pending update, invalid snapshot, or changed boot files.
pub fn try_restore_point(id: &str, flavor: &str) -> Result<Value> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    require(
        !storage_runtime::live_preview(),
        "preview selection is disabled while previewing a restore point",
    )?;
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock()?;
    let guard = storage_runtime::Guard::observe()?;
    let state = State::open(false)?;
    restore::idle(&state)?;
    let (record, _snapshot) = restore::point(&state, id)?;
    lock.recheck()?;
    guard.recheck()?;
    let result = boot::try_once(&record, flavor, &lock)?;
    state.write(
        view::TRY_ONCE,
        &value!({"schema":1,"id":id,"kernel":flavor,"boot_id":operation::boot_id()?,
            "status":result["status"]}),
    )?;
    Ok(result)
}

/// Settings view of the live mode, restore points and outstanding activation.
///
/// # Errors
///
/// Refuses unreadable or invalid local state.
pub fn settings_view() -> Result<Value> {
    if crate::boot_management::depthcharge()? {
        return crate::rolling_apply::depthcharge_settings();
    }
    view::settings()
}

/// Check whether the installed system is awaiting confirmation of this boot's
/// writable restore trial.
///
/// # Errors
///
/// Fails if the restore transition cannot be read safely.
pub fn restore_trial_active() -> Result<bool> {
    operation::root_only()?;
    State::optional()?.map_or(Ok(false), |state| restore::trial_running(&state))
}

/// Whether the opt-in managed live update mode is active.
///
/// # Errors
///
/// Refuses an unrecognized mode marker.
pub fn managed() -> Result<bool> {
    enabled()
}

pub(crate) fn legacy_retention_ready(generations: &Value) -> Result<bool> {
    if !enabled()? || storage_runtime::live_preview() || lock_present()? {
        return Ok(false);
    }
    let Some(state) = State::optional()? else {
        return Ok(false);
    };
    if state.read(CURRENT, LIMIT)?.is_some_and(|row| pending(&row)) {
        return Ok(false);
    }
    restore::idle(&state)?;
    let command = crate::boot_retirement_context::command_line()?;
    if let Ok(id) = crate::boot_options::marker(&command, "enzimos.generation")
        && generations[id]["first_confirmation"].is_null()
    {
        return Ok(false);
    }
    for name in files::directory_names(&state.dir, 256)? {
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| id.starts_with("pre-update-"))
        else {
            continue;
        };
        let Some(row) = state.read(&format!("{id}.json"), LIMIT)? else {
            continue;
        };
        if row["id"] == id && row["bootable"] == true {
            let snapshot = files::directory_relative(&state.dir, Path::new(id), Some(0))?;
            let (identity, readonly) = subvolume::observe(snapshot.as_fd(), id)?;
            if readonly && identity == row["snapshot"] {
                boot::intent()?;
                boot::verify(&row)?;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether Settings can retry an interrupted legacy boot retirement.
///
/// # Errors
/// Fails when the managed storage or its retirement registry cannot be read.
pub fn adoption_retry_needed() -> Result<bool> {
    Ok(enabled()? && !storage_runtime::live_preview() && adopt::boot_retirement_pending()?)
}

/// Coarse progress of a supervised apply, from [`status`].
#[must_use]
pub fn stage(status: &Value) -> Option<&'static str> {
    view::stage(status)
}

/// The reviewed package set an approval names, without any writes.
///
/// # Errors
///
/// Refuses a disabled mode or a stale review.
pub fn reviewed(expected: &str) -> Result<Value> {
    worker::reviewed(expected)
}

/// A verified bootable restore point's public identity.
///
/// # Errors
///
/// Refuses a disabled mode or a missing, unbootable or changed point.
pub fn restore_point(id: &str) -> Result<Value> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    let (record, _) = restore::point(&State::open(false)?, id)?;
    Ok(value!({"id":record["id"],"utc_seconds":record["utc_seconds"],"bootable":true}))
}

/// Prepare a writable clone of the immutable dated point and offer a trial boot.
///
/// # Errors
///
/// Refuses a pending update or a source, clone, or boot selector that fails verification.
pub fn prepare_restore_point(id: &str) -> Result<Value> {
    restore::prepare(id)
}

/// Confirm the running clone as the default after a verified trial boot.
///
/// # Errors
///
/// Refuses a changed selector or a root, inventory, or kernel that differs from the prepared clone.
pub fn confirm_restore_point(id: &str) -> Result<Value> {
    restore::confirm(id)
}

/// Recover space for an exact, staged recovery publication.
pub fn reserve_recovery_publication(needed: u64) -> Result<Value> {
    operation::root_only()?;
    if !enabled()? {
        return Ok(value!({"status":"managed-updates-disabled"}));
    }
    require(
        !storage_runtime::live_preview(),
        "recovery publication is disabled in restore point previews",
    )?;
    let lock = operation::lock()?;
    let guard = storage_runtime::Guard::observe()?;
    let mut pacman_lock = crate::pacman_lock::PacmanLock::acquire()?;
    let state = State::open(false)?;
    crate::recovery_bootstrap::protect_credentials()?;
    let esp = crate::boot_volume::Volume::observe()?;
    let before = update_resources::available(&esp.directory)?;
    if before < needed {
        retention::make_room(
            &state,
            field(&guard.configuration, "control_subvol")?,
            &lock,
            needed,
        )?;
    }
    guard.recheck()?;
    lock.recheck()?;
    let after = update_resources::available(&esp.directory)?;
    pacman_lock.close()?;
    Ok(value!({"status":"space-reserved","before":before,"after":after,"needed":needed}))
}

/// Remove older unpinned restore points while keeping at least the newest one.
///
/// # Errors
///
/// Refuses a disabled mode, preview boot, active update, or unsafe storage state.
pub fn prune_restore_points() -> Result<Value> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    require(
        !storage_runtime::live_preview(),
        "removing restore points is disabled while previewing a restore point",
    )?;
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock_for_live_update()?;
    let guard = storage_runtime::Guard::observe()?;
    let mut pacman_lock = crate::pacman_lock::PacmanLock::acquire()?;
    let state = State::open(false)?;
    let control = field(&guard.configuration, "control_subvol")?.to_owned();
    let mut result = retention::prune(&state, &control, &lock)?;
    lock.recheck()?;
    let snapshots = prune_root_snapshots()?;
    result["removed"] = value!(json::unsigned(&result["removed"])? + snapshots);
    result["system_snapshots_removed"] = value!(snapshots);
    pacman_lock.close()?;
    Ok(result)
}

/// Delete the root Snapper snapshots no rollback uses: everything except the
/// required-update fallback's own snapshots, which its record retires.
fn prune_root_snapshots() -> Result<u64> {
    let root = files::directory(Path::new("/"), Some(0))?;
    let Some(directory) =
        files::optional_directory_relative(&root, Path::new(".snapshots"), Some(0))?
    else {
        return Ok(0);
    };
    let mut numbers = files::directory_names(&directory, 100_000)?
        .iter()
        .filter_map(|name| name.to_str()?.parse::<u32>().ok())
        .filter(|number| *number > 0)
        .collect::<Vec<_>>();
    numbers.sort_unstable();
    let mut removed = 0;
    for number in numbers {
        let info = files::open_relative(&directory, Path::new(&format!("{number}/info.xml")))
            .and_then(|file| files::read_file(&file, 64 * 1024, Some(0), true))
            .unwrap_or_default();
        if enzimos_platform::snapper_info::fallback_owned(&info) {
            continue;
        }
        operation::query(
            "/usr/bin/snapper",
            &[
                "--no-dbus",
                "-c",
                "root",
                "delete",
                "--sync",
                &number.to_string(),
            ],
            std::time::Duration::from_secs(120),
            65536,
            &[0],
        )?;
        removed += 1;
        // Snapper can leave the emptied number directory behind.
        let _ = std::fs::remove_dir(Path::new("/.snapshots").join(number.to_string()));
    }
    Ok(removed)
}

pub(crate) fn recovery_points() -> Result<Vec<Value>> {
    if !enabled()? {
        return Ok(Vec::new());
    }
    let Some(state) = State::optional()? else {
        return Ok(Vec::new());
    };
    let mut result = Vec::new();
    for name in files::directory_names(&state.dir, 128)? {
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| id.starts_with("pre-update-"))
        else {
            continue;
        };
        let row = state
            .read(&format!("{id}.json"), LIMIT)?
            .ok_or_else(|| Error("restore point receipt changed".into()))?;
        if row["bootable"] == true {
            result.push(value!({"birth":id,"generation":id,"snapshot":id,
                "kernels":row["publication"]["kernels"],"created_seconds":row["utc_seconds"],
                "available":true,"reason":"","receipt_sha256":json::fingerprint(&row)?}));
        }
    }
    result.sort_by_key(|row| std::cmp::Reverse(row["created_seconds"].as_u64()));
    Ok(result)
}

pub(crate) fn recovery_point_inventory(id: &str) -> Result<String> {
    let (record, snapshot) = restore::point(&State::open(false)?, id)?;
    boot::verify(&record)?;
    generation_stage::inventory(&snapshot)
}

pub(crate) fn recovery_default(root: &Value, entry: &Value) -> Result<bool> {
    if !enabled()? {
        return Ok(false);
    }
    let state = State::open(false)?;
    let Some(record) = state.read(CURRENT, LIMIT)?.filter(pending) else {
        return Ok(false);
    };
    if record["bootable"] != true
        || record["root"]["id"] != root["id"]
        || record["root"]["uuid"] != root["uuid"]
        || record["publication"]["options"] != entry["options"]
    {
        return Ok(false);
    }
    boot::verify(&record)?;
    Ok(true)
}

pub(crate) fn restore_from_recovery(
    id: &str,
    config: &Value,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    require(
        enabled()? && crate::graphical_recovery::requested()?,
        "managed installed recovery boot required",
    )?;
    crate::graphical_recovery::origin()?;
    let top = Path::new(storage_runtime::IndependentGuard::TOP);
    let intent = boot::recovery_intent()?;
    restore::prepare_clone(id, config, top, intent, lock, authorize)
}

/// Read the durable state without interpreting worker exit or lock age as evidence.
///
/// # Errors
///
/// Refuses invalid or unreadable local state.
pub fn status() -> Result<Value> {
    operation::root_only()?;
    if !enabled()? {
        return Ok(value!({"schema":1,"phase":"disabled"}));
    }
    let active_lock = lock_present()?;
    let Some(state) = State::optional()? else {
        return Ok(value!({"schema":1,"phase":"idle","pacman_lock":active_lock}));
    };
    let job = worker::status(&state)?;
    let Some(r) = state.read(CURRENT, LIMIT)? else {
        return Ok(value!({"schema":1,"phase":"idle","pacman_lock":active_lock,"job":job}));
    };
    let owner_active = receipt_owner_active(&r);
    let interrupted =
        pending(&r) && (r["boot_id"] != operation::boot_id()? || !active_lock || !owner_active);
    Ok(
        value!({"schema":1,"id":r["id"],"utc_seconds":r["utc_seconds"],"phase":r["phase"],
        "result":r["result"],"pacman_lock":active_lock,"interrupted":interrupted,"bootable":r["bootable"],
        "pending_activation":r["pending_activation"],"job":job}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_hook_requires_an_entered_keyring_transaction() {
        let mut receipt = value!({
            "phase":"commit-entered",
            "packages":[{"name":"archlinux-keyring"}],
        });
        assert!(authorizes_authority_hook(&receipt));
        receipt["phase"] = value!("boot-selected");
        assert!(!authorizes_authority_hook(&receipt));
        receipt["phase"] = value!("commit-entered");
        receipt["packages"] = value!([{"name":"enzimos-openvino"}]);
        assert!(!authorizes_authority_hook(&receipt));
        receipt["packages"] = Value::Null;
        assert!(!authorizes_authority_hook(&receipt));
    }

    #[test]
    fn only_admission_hooks_count_as_read_only() {
        let log = "[PACMAN] Running 'pacman -Syu'\n\
            [ALPM] running '00-enzimos-live-admission.hook'...\n\
            [ALPM] running '05-enzimos-owner-boot.hook'...\n";
        let hooks = hooks_in(log);
        assert_eq!(hooks.len(), 2);
        assert!(foreign_hooks(&hooks).is_empty());
        let dkms = format!("{log}[ALPM] running '71-dkms-remove.hook'...\n");
        assert_eq!(foreign_hooks(&hooks_in(&dkms)), ["71-dkms-remove.hook"]);
    }

    #[test]
    fn a_hook_change_shows_in_the_compared_trees() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("usr/lib/modules/7.0/updates")).unwrap();
        std::fs::write(base.path().join("usr/lib/modules/7.0/updates/a.ko"), b"x").unwrap();
        let root = File::open(base.path()).unwrap();
        let none = std::collections::BTreeSet::new();
        let mounted = std::collections::BTreeSet::from(["usr/lib/modules/7.0/updates".to_owned()]);
        let outside = tree_listing(&root, "usr/lib/modules", &mounted).unwrap();
        let before = tree_listing(&root, "usr/lib/modules", &none).unwrap();
        assert_eq!(
            before,
            tree_listing(&root, "usr/lib/modules", &none).unwrap()
        );
        assert!(
            tree_listing(&root, "var/lib/dkms", &none)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_file(base.path().join("usr/lib/modules/7.0/updates/a.ko")).unwrap();
        assert_eq!(
            outside,
            tree_listing(&root, "usr/lib/modules", &mounted).unwrap()
        );
        assert_ne!(
            before,
            tree_listing(&root, "usr/lib/modules", &none).unwrap()
        );
    }

    #[test]
    fn legacy_log_rebinding_requires_the_original_package_device() {
        let mut record = value!({"log":{"device":39,"inode":42,"offset":199},
            "root":{"uuid":"root"},"lock":{"device":39}});
        let now = value!({"device":40,"inode":42,"subvolume":"root"});
        assert!(same_log(&reconciliation_log(&record), &now));
        assert_eq!(reconciliation_log(&record)["offset"], 199);
        record["lock"]["device"] = value!(41);
        assert!(!same_log(&reconciliation_log(&record), &now));
        record["lock"]["device"] = value!(39);
        record["log"]["subvolume"] = value!("separate");
        assert!(!same_log(&reconciliation_log(&record), &now));
    }

    #[test]
    fn log_identity_survives_renumbering_but_not_rotation() {
        let old = value!({"device":1,"inode":42,"subvolume":"root"});
        let mut current = value!({"device":2,"inode":42,"subvolume":"root"});
        assert!(same_log(&old, &current));
        assert!(!same_log(&value!({"device":1,"inode":42}), &current));
        current["subvolume"] = value!("other");
        assert!(!same_log(&old, &current));
        current["subvolume"] = value!("root");
        current["inode"] = value!(43);
        assert!(!same_log(&old, &current));
    }

    #[test]
    fn verified_log_evidence_survives_unrelated_lines_only() {
        let first = b"[ALPM] transaction started\n[ALPM] upgraded linux\n";
        let tail = value!(json::sha256(first));
        let mut later = first.to_vec();
        later.extend_from_slice(b"[PACMAN] Running 'pacman -Q'\n");
        assert!(extends(&later, first.len(), &tail).is_ok());
        later.extend_from_slice(b"[ALPM] transaction started\n");
        assert!(extends(&later, first.len(), &tail).is_err());
        assert!(extends(&first[..10], first.len(), &tail).is_err());
    }

    #[test]
    fn a_retained_running_kernel_view_asks_for_a_restart() {
        let row = |target: &str| {
            format!(
                "40 30 0:44 /live-update-v1/x{target} {target} ro,relatime - btrfs /dev/vda3 rw\n"
            )
        };
        let rows = enzimos_platform::mountinfo::parse(&row("/usr/lib/modules")).unwrap();
        assert!(running_view_retained(&rows));
        let rows = enzimos_platform::mountinfo::parse(&row("/home")).unwrap();
        assert!(!running_view_retained(&rows));
        assert_eq!(RESTART_FIRST, "Restart to finish the previous update first");
    }

    #[test]
    fn package_file_listing_excludes_backup_metadata() {
        let desc = "%FILES%\nusr/\nusr/bin/app\n\n%BACKUP%\netc/app.conf\tchecksum\n";
        assert_eq!(
            listed_files(desc).collect::<Vec<_>>(),
            ["usr/", "usr/bin/app"]
        );
    }

    #[test]
    fn only_admission_refuses_a_busy_policy_lock() {
        let busy = || Err::<&str, _>(Error(operation::BUSY.into()));
        assert!(gate_lock("begin", busy, || Ok("waited")).is_err());
        for action in ["enter", "complete", "uncertain"] {
            assert_eq!(gate_lock(action, busy, || Ok("waited")).unwrap(), "waited");
        }
    }
}

#[cfg(test)]
mod component_admission_tests {
    use super::*;

    #[test]
    fn admission_requires_the_exact_archive_and_removal_census() {
        let review = value!({"packages":[{"name":"ai","version":"1","repo":"enzimos-os","sha256":"signed"}],"removals":[]});
        let good = review["packages"].as_array().unwrap().clone();
        assert!(effect_rows_match(&review, &good, &[]));
        let bad = [value!({"name":"ai","version":"1","repo":"enzimos-os","sha256":"changed"})];
        assert!(!effect_rows_match(&review, &bad, &[]));
        assert!(!effect_rows_match(
            &review,
            &good,
            &[value!({"name":"existing","version":"1"})]
        ));
    }

    #[test]
    fn only_optional_prewrite_receipts_are_reconciled_automatically() {
        for phase in ["intent", "snapshot-verified", "boot-ready", "boot-selected"] {
            assert!(component_prewrite(
                &value!({"phase":phase,"component":"enzimos-openvino"})
            ));
            assert!(!component_prewrite(
                &value!({"phase":phase,"component":null})
            ));
        }
        for phase in ["commit-entered", "packages-observed", "applied"] {
            assert!(!component_prewrite(
                &value!({"phase":phase,"component":"enzimos-openvino"})
            ));
        }
    }
}
