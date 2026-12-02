// SPDX-License-Identifier: MIT
//! Opt-in live ALPM preflight, Btrfs restore capture and durable status.
mod boot;
mod payloads;
mod restore;
mod retention;
mod running;
mod trust;
mod wire;
mod worker;
pub use worker::{apply, check, enqueue, verify_review};

use crate::{generation_stage, operation, storage_runtime, subvolume, update_resources};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use wire::{Add, Transaction};

const LIMIT: usize = 8 * 1024 * 1024;
const MODE: &str = "/var/lib/enzimos-control/live-update-mode";
const STATE: &str = "/var/lib/enzimos-control/live-update-v1";
const CURRENT: &str = "transaction.json";
const LOCK: &str = "/var/lib/pacman/db.lck";
const MIB: u64 = 1024 * 1024;

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    json::string(&v[key])
}

fn clock() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error("system clock precedes epoch".into()))
}

pub(crate) fn enabled() -> Result<bool> {
    match fs::symlink_metadata(MODE) {
        Ok(_) => {
            require(
                files::read(Path::new(MODE), 64, Some(0), true)? == b"qualification-v1\n",
                "unrecognized managed live update mode",
            )?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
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

pub(crate) fn external_writer_idle() -> Result<()> {
    if !enabled()? {
        return Ok(());
    }
    require(
        !lock_present()?,
        "managed Pacman transaction is active or its lock requires review",
    )?;
    if let Some(state) = State::optional()? {
        restore::idle(&state)?;
        retention::idle(&state)?;
        require(
            !state.read(CURRENT, LIMIT)?.is_some_and(|r| pending(&r)),
            "unfinished managed live update requires review",
        )?;
    }
    Ok(())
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
    Ok(value!({"device":m.dev(),"inode":m.ino(),"offset":m.len()}))
}

fn log_observation(before: &Value) -> Result<Value> {
    let after = log_identity()?;
    let offset = before["offset"]
        .as_u64()
        .ok_or_else(|| Error("missing Pacman log offset".into()))?;
    let end = after["offset"].as_u64().unwrap_or_default();
    require(
        before["device"] == after["device"]
            && before["inode"] == after["inode"]
            && end >= offset
            && end - offset <= LIMIT as u64,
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
    let text = String::from_utf8_lossy(&bytes);
    Ok(value!({"tail_sha256":json::sha256(&bytes), "end":end,
        "started":text.lines().any(|line| line.ends_with("[ALPM] transaction started")),
        "completed":text.lines().any(|line| line.ends_with("[ALPM] transaction completed")),
        "changed":text.lines().any(|line| ["installed", "upgraded", "downgraded", "reinstalled", "removed"]
            .iter().any(|operation| line.contains(&format!("[ALPM] {operation} "))))}))
}

fn require_layout(guard: &storage_runtime::Guard, t: &Transaction) -> Result<()> {
    let root = guard.root_descriptor()?;
    let root_id = subvolume::containing_identity(root.as_fd())?;
    for path in [
        "usr",
        "etc",
        "var/lib/pacman/local",
        "var/cache/pacman",
        "usr/lib/modules",
        "usr/lib/firmware",
    ] {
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

    require(
        !rows.iter().any(|row| {
            row.target.starts_with("/usr/") || row.target.starts_with("/var/lib/pacman/")
        }),
        "nested package tree mount",
    )?;
    let needed = t
        .add
        .iter()
        .try_fold(512 * MIB, |sum, a| sum.checked_add(a.installed_bytes))
        .ok_or_else(|| Error("live update space overflow".into()))?;
    require(
        update_resources::available(root)? >= needed,
        "insufficient Btrfs space for live update",
    )?;
    let report = operation::query(
        "/usr/bin/btrfs",
        &["filesystem", "usage", "-b", "/"],
        Duration::from_secs(10),
        65536,
        &[0],
    )?;
    let usage = std::str::from_utf8(&report).map_err(|_| Error("Btrfs usage encoding".into()))?;
    let unallocated = usage
        .lines()
        .find_map(|line| line.trim().strip_prefix("Device unallocated:"))
        .and_then(|v| v.trim().parse::<u64>().ok());
    require(
        unallocated.is_some_and(|n| n >= 512 * MIB),
        "insufficient unallocated Btrfs metadata reserve",
    )?;

    require(
        rows.iter()
            .any(|row| row.target == "/boot" && row.filesystem == "vfat"),
        "managed live update requires an independently mounted ESP",
    )?;
    let esp = files::directory(Path::new("/boot"), Some(0))?;
    require(
        update_resources::available(&esp)? >= 128 * MIB,
        "insufficient ESP reserve for managed live update",
    )
}

fn affected(t: &Transaction) -> u64 {
    t.add
        .iter()
        .map(|a| a.affected)
        .chain(t.remove.iter().map(|r| r.affected))
        .fold(0, |previous, next| previous | u64::from(next))
}

fn begin(t: &Transaction, state: &State, lock: &files::Lock) -> Result<()> {
    restore::idle(state)?;
    retention::idle(state)?;
    let guard = storage_runtime::Guard::observe()?;
    let root = guard.root_descriptor()?;
    let binding = guard.backup_root_binding()?;
    crate::update_apply_pending::entry()?;
    crate::signed_entry::enable::pending_entry()?;
    let idle = crate::transition_idle::Snapshot::online()?;
    require_layout(&guard, t)?;
    let live = inventory(root)?;
    let expected = transaction_state(t, &live)?;
    let databases = trust::databases(&t.repositories)?;
    let epoch = trust::epoch(state, &databases)?;
    let additions = t
        .add
        .iter()
        .map(|a| trust::archive(a, &epoch["manifest"]))
        .collect::<Result<Vec<_>>>()?;
    let removals = t
        .remove
        .iter()
        .map(|r| value!({"name":r.name,"version":r.version,"affected":r.affected}))
        .collect::<Vec<_>>();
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
        "pid":t.pid,"review_sha256":t.review,"old_sha256":json::sha256(&json::canonical(&value!(live))?),
        "expected":expected,"databases":databases,"epoch":epoch["manifest_sha256"],
        "packages":additions,"removals":removals,"log":log_identity()?,
        "control":{"device":state.dir.metadata()?.dev(),"inode":state.dir.metadata()?.ino()},
        "pending_activation":stored_action,"bootable":false});
    record["boot"] = boot::intent()?;
    if retention::make_room(state, field(&guard.configuration, "control_subvol")?, lock)? {
        record["boot"] = boot::intent()?;
    }
    record["affected"] = value!(affected(t));
    if affected(t) & 4 != 0 {
        record["live_anchors"] = boot::live_intent(&record["boot"])?;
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
    record["publication"] = boot::publish(&record, &saved, lock)?;
    record["phase"] = value!("boot-ready");
    record["bootable"] = value!(true);
    state.write(CURRENT, &record)?;
    package_owner(t)?;
    idle.recheck()?;
    guard.recheck()?;
    boot::select_safe(&record, lock)?;
    if affected(t) & 4 != 0 {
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
    boot::restore_selector(&record, lock, allow_original)?;
    record["phase"] = value!("applied");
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
    // The update is complete. A retained payload is retried after the next one.
    if let Err(error) = payloads::retire(state, &record, lock) {
        eprintln!("managed live update: superseded boot files retained: {error}");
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
        if affected(t) & 4 != 0 {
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
    if action != "complete" || !consistent {
        r["phase"] = value!("repair-required");
        r["result"] = value!("interrupted-repair-required");
        state.write(&format!("{}.json", field(&r, "id")?), &r)?;
        state.write(CURRENT, &r)?;
        return Err(Error(
            "live transaction needs repair or a verified restore".into(),
        ));
    }
    r["phase"] = value!("packages-observed");
    state.write(CURRENT, &r)?;
    let staged = if affected(t) & 4 != 0 {
        Some(boot::Stage::live(&root, &lock)?)
    } else {
        None
    };
    // A lock witness is relative to its mount namespace. The real ALPM lock
    // remains held, and the durable intent fences independent mutators.
    drop(lock);
    publisher_namespace()?;
    package_owner(t)?;
    let lock = operation::lock_for_live_publication()?;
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
        r["live_publication"] = boot::publish_live(&r, &stage, &lock)?;
        boot::verify_publication(
            &crate::boot_volume::Volume::observe()?,
            &r["boot"],
            &r["live_publication"],
        )?;
    }
    r["phase"] = value!("live-boot-ready");
    state.write(CURRENT, &r)?;
    finish_ready(&state, r, &lock, false)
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
                affected(&t) & 4 == 0,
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
        begin(&t, &state, &lock)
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

/// Close a provably pre-commit interruption after package lock ownership was resolved.
///
/// # Errors
///
/// Refuses a remaining Pacman lock, an ambiguous write boundary or a changed root.
pub fn reconcile() -> Result<Value> {
    operation::root_only()?;
    require(enabled()?, "managed live update mode disabled")?;
    crate::recovery_bootstrap::protect_credentials()?;
    let operation_lock = operation::lock_for_live_update()?;
    let guard = storage_runtime::Guard::observe()?;
    // Own the normal Pacman lock while inspecting the previous transaction.
    // Creating it is nonblocking, so the opposite ordering cannot deadlock.
    let mut pacman_lock = crate::pacman_lock::PacmanLock::acquire()?;
    let state = State::open(false)?;
    let mut r = state
        .read(CURRENT, LIMIT)?
        .ok_or_else(|| Error("no live transaction to reconcile".into()))?;
    let unchanged_boot = r["phase"] == "packages-observed"
        && r["affected"]
            .as_u64()
            .is_some_and(|affected| affected & 4 == 0);
    if r["phase"] == "live-boot-ready" || unchanged_boot {
        require(
            guard.backup_root_binding()?["root"] == r["root"]
                && inventory_digest(guard.root_descriptor()?)? == r["actual_sha256"]
                && log_observation(&r["log"])? == r["log_observation"],
            "live root, package inventory or log changed since verified publication",
        )?;
        guard.recheck()?;
        pacman_lock.recheck()?;
        if unchanged_boot {
            r["phase"] = value!("live-boot-ready");
            state.write(CURRENT, &r)?;
        }
        finish_ready(&state, r, &operation_lock, true)?;
        pacman_lock.close()?;
        return status();
    }
    require(
        matches!(
            r["phase"].as_str(),
            Some("intent" | "snapshot-verified" | "boot-ready" | "boot-selected")
        ),
        "commit may have written packages; retain evidence for repair or restore",
    )?;
    require(
        guard.backup_root_binding()?["root"] == r["root"]
            && inventory_digest(guard.root_descriptor()?)? == r["old_sha256"],
        "running root or local inventory differs from the original intent",
    )?;
    let log = log_observation(&r["log"])?;
    require(
        log["started"] == false && log["changed"] == false,
        "Pacman log contains transaction writes",
    )?;
    guard.recheck()?;
    pacman_lock.recheck()?;
    if r["bootable"] == true {
        boot::restore_selector(&r, &operation_lock, true)?;
    }
    r["phase"] = value!("abandoned");
    r["result"] = value!("failed-before-writes");
    state.write(&format!("{}.json", field(&r, "id")?), &r)?;
    state.write(CURRENT, &r)?;
    pacman_lock.close()?;
    status()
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
    crate::recovery_bootstrap::protect_credentials()?;
    let lock = operation::lock()?;
    let guard = storage_runtime::Guard::observe()?;
    let state = State::open(false)?;
    let (record, _snapshot) = restore::point(&state, id)?;
    lock.recheck()?;
    guard.recheck()?;
    boot::try_once(&record, flavor, &lock)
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
    let owner = r["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok());
    let device = r["lock"]["device"].as_u64();
    let inode = r["lock"]["inode"].as_u64();
    let owner_active = matches!((owner, device, inode), (Some(pid), Some(dev), Some(ino))
        if holds_lock(pid, dev, ino));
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
    fn only_admission_refuses_a_busy_policy_lock() {
        let busy = || Err::<&str, _>(Error(operation::BUSY.into()));
        assert!(gate_lock("begin", busy, || Ok("waited")).is_err());
        for action in ["enter", "complete", "uncertain"] {
            assert_eq!(gate_lock(action, busy, || Ok("waited")).unwrap(), "waited");
        }
    }
}
