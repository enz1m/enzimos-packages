// SPDX-License-Identifier: MIT
//! Restores one file or folder of a person's own home folder from a backup.
//!
//! Root reads the backup and pipes the item into [`crate::restore_helper`],
//! which writes it with the person's rights below a new hidden folder and gives
//! it its real name only once it is complete.
use crate::{
    backup_destination_attach, backup_points, operation,
    restore_helper::{self, Helper, Task},
    restore_source::{self, Query},
    restore_unpack::{self as unpack, Item, Time},
    storage_runtime::Guard,
};
use enzimos_platform::{
    Error, Result, accounts, files, home_path, json,
    local_restic::{SelectedFile, SelectiveTask},
    process::Stdout,
    require,
};
use serde_json::{Value, json as value};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    fs::File,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};
/// Home history and similar short jobs hold the lock for a moment.
const LOCK_WAIT: Duration = Duration::from_secs(8);

/// Names the hidden folder of a restore that is under way.
const RECORD: &str = "restore-stage.json";
const RECORD_LIMIT: usize = 16 * 1024;
/// The registries of the private copies earlier versions made.
const RETIRED: [&str; 4] = [
    "restore-exports",
    "restore-delivery-grants",
    "selective-export-launches",
    "selective-export-workers",
];
/// The first byte may wait for a sleeping drive or a slow repository.
const FIRST_STALL: Duration = Duration::from_secs(600);
const STALL: Duration = Duration::from_secs(180);
/// Writing everything to a slow disk after the last byte arrived.
const SETTLE: Duration = Duration::from_secs(3600);
const LINE_LIMIT: usize = 1024 * 1024;

const STOPPED: &str = "restore-stopped";
const NOT_IN_BACKUP: &str = "restore-not-in-backup";
const KIND_UNSUPPORTED: &str = "restore-kind-unsupported";
const HOME_UNSUPPORTED: &str = "restore-home-unsupported";
const FAILED: &str = "restore-failed";
/// Why a restore failed, beside the backup drive and share codes.
pub const CODES: [&str; 12] = [
    STOPPED,
    NOT_IN_BACKUP,
    KIND_UNSUPPORTED,
    HOME_UNSUPPORTED,
    unpack::DISK_FULL,
    unpack::DAMAGED,
    unpack::WRITE_FAILED,
    restore_source::STOPPED,
    restore_source::UNREADABLE,
    restore_helper::LOST,
    FAILED,
    operation::BUSY,
];
/// The public code of a failed restore.
pub fn code(error: &Error) -> &'static str {
    use crate::backup_restic_runtime::remote_share;
    let head = error.0.split(':').next().unwrap_or_default();
    CODES
        .iter()
        .chain(&[
            backup_destination_attach::ABSENT,
            backup_destination_attach::NOT_CONFIGURED,
        ])
        .copied()
        .find(|code| *code == head)
        .or_else(|| remote_share::code(error))
        .unwrap_or(FAILED)
}

/// What a running restore shares with the requests about it.
pub trait Live {
    /// Whether the person asked to stop.
    fn stopped(&self) -> bool;
    /// How far the restore is.
    fn report(&self, progress: Value);
}

/// The selected item, and where it goes.
struct Selection {
    account: accounts::Account,
    source: SelectedFile,
    snapshot: String,
    /// Path in the backup, without the leading `/`.
    path: Vec<u8>,
    /// Relative to the home folder; empty for the home folder itself.
    folder: Vec<u8>,
    name: Vec<u8>,
}
impl Selection {
    fn open(selection: &Value, uid: u32) -> Result<Self> {
        operation::root_only()?;
        crate::namespaces::initial()?;
        if let Some(token) = selection.get("source") {
            json::fields(selection, "id snapshot path source")?;
            crate::identity::sha(json::string(token)?)?;
        } else {
            json::fields(selection, "id snapshot path")?;
        }
        let account = accounts::lookup_uid(uid)?;
        require(
            uid >= 1000
                && account.gid != 0
                && account
                    .home
                    .strip_prefix("/home/")
                    .is_some_and(|name| home_path::name(name.as_bytes())),
            HOME_UNSUPPORTED,
        )?;
        let snapshot = json::string(&selection["snapshot"])?;
        let text = json::string(&selection["path"])?;
        let path = home_path::selected(text)?;
        let own = format!("/backup-source{}/", account.home);
        let inside = path
            .strip_prefix(own.as_bytes())
            .ok_or_else(|| Error("job-plan-invalid".into()))?;
        let split = inside.iter().rposition(|b| *b == b'/');
        Ok(Self {
            source: SelectedFile::new(snapshot, text)?,
            snapshot: snapshot.into(),
            folder: split.map_or_else(Vec::new, |at| inside[..at].into()),
            name: inside[split.map_or(0, |at| at + 1)..].into(),
            path: path[1..].into(),
            account,
        })
    }
    fn start(&self, item: &Item, stage: &str, data: Option<File>) -> Result<Helper> {
        Helper::start(
            &self.account,
            &Task::Restore {
                item,
                folder: &self.folder,
                name: &self.name,
            },
            stage,
            data,
        )
    }
    fn list(&self, task: SelectiveTask, query: &mut Query<'_>) -> Result<Item> {
        let mut listing = Listing {
            snapshot: &self.snapshot,
            path: String::from_utf8_lossy(&self.path).into(),
            line: Vec::new(),
            identified: false,
            item: None,
        };
        query(task, Stdout::Passed(&mut |bytes| listing.feed(bytes)))?;
        listing.finish()
    }
}
/// What restic lists of the item: a line for the snapshot, one for the item and
/// one for each entry in it. Bytes that aren't UTF-8 arrive as U+FFFD.
struct Listing<'a> {
    snapshot: &'a str,
    path: String,
    line: Vec<u8>,
    identified: bool,
    item: Option<Item>,
}
impl Listing<'_> {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            self.line.extend_from_slice(part);
            require(self.line.len() <= LINE_LIMIT, unpack::DAMAGED)?;
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                self.row(&line)?;
            }
        }
        Ok(())
    }
    fn row(&mut self, line: &[u8]) -> Result<()> {
        if line.trim_ascii().is_empty() {
            return Ok(());
        }
        let row: Value = serde_json::from_slice(line)
            .map_err(|e| Error(format!("{}: listing: {e}", unpack::DAMAGED)))?;
        match row["struct_type"]
            .as_str()
            .or_else(|| row["message_type"].as_str())
        {
            Some("snapshot") => {
                backup_points::scope(&row, self.snapshot)?;
                self.identified = true;
                return Ok(());
            }
            Some("node") => (),
            _ => return Ok(()),
        }
        let path = json::string(&row["path"])?.trim_start_matches('/');
        let kind = json::string(&row["type"])?;
        let Some(item) = &mut self.item else {
            require(path == self.path, NOT_IN_BACKUP)?;
            require(matches!(kind, "file" | "dir"), KIND_UNSUPPORTED)?;
            let time =
                chrono::DateTime::parse_from_rfc3339(row["mtime"].as_str().unwrap_or_default())
                    .map(|time| Time {
                        seconds: time.timestamp(),
                        nanoseconds: i64::from(time.timestamp_subsec_nanos()),
                    })
                    .unwrap_or_default();
            self.item = Some(Item {
                folder: kind == "dir",
                path: Vec::new(),
                bytes: row["size"].as_u64().unwrap_or(0),
                entries: 1,
                mode: row["mode"].as_u64().unwrap_or(0) as u32 & 0o777,
                time,
                left_out: BTreeSet::new(),
            });
            return Ok(());
        };
        match kind {
            "file" => {
                item.bytes = item.bytes.saturating_add(row["size"].as_u64().unwrap_or(0));
                item.entries += 1;
            }
            "dir" | "symlink" => item.entries += 1,
            _ => {
                item.left_out.insert(path.into());
            }
        }
        Ok(())
    }
    fn finish(self) -> Result<Item> {
        require(self.identified && self.line.is_empty(), unpack::DAMAGED)?;
        self.item.ok_or_else(|| Error(NOT_IN_BACKUP.into()))
    }
}

/// Find the item and its place; nothing is written yet.
///
/// # Errors
///
/// Fails with one of [`CODES`], or a backup drive or share code.
pub fn plan(guard: &Guard, selection: &Value, uid: u32) -> Result<Value> {
    look(guard, selection, uid).map_err(|error| {
        eprintln!(
            "enzimos-backup: restore can't start: {}",
            crate::diagnostic::bounded(&error.0)
        );
        Error(code(&error).into())
    })
}
fn look(guard: &Guard, selection: &Value, uid: u32) -> Result<Value> {
    let selected = Selection::open(selection, uid)?;
    let lock = operation::lock_wait(LOCK_WAIT)?;
    clear(guard, &lock);
    let mut item = restore_source::read(
        guard,
        &lock,
        selection["source"].as_str().map(|token| (uid, token)),
        &selected.source,
        &|| Ok(()),
        |query| selected.list(SelectiveTask::Item, query),
    )?;
    item.path.clone_from(&selected.path);
    if item.folder {
        // Only a full listing knows the size; the restore makes one first.
        item.bytes = 0;
    }
    let mut helper = selected.start(&item, "none", None)?;
    let place = place(&mut helper)?;
    Ok(value!({"kind":if item.folder {"folder"} else {"file"},
        "bytes":if item.folder {Value::Null} else {value!(item.bytes)},
        "original":home_path::encode(&selected.folder),"folder":place["folder"],"name":place["name"]}))
}
fn place(helper: &mut Helper) -> Result<Value> {
    helper
        .reply(Duration::from_secs(60))?
        .filter(|place| {
            json::fields(place, "folder name").is_ok()
                && place["folder"].is_string()
                && place["name"].is_string()
        })
        .ok_or_else(|| Error(restore_helper::LOST.into()))
}

/// Watches a restore while restic runs.
struct Watch<'a> {
    live: &'a dyn Live,
    helper: RefCell<Option<Helper>>,
    /// Keeps the data pipe readable for [`waiting`] only.
    pipe: RefCell<Option<File>>,
    seen: Cell<(u64, u64)>,
    moved: Cell<Instant>,
    total: Cell<(u64, u64)>,
    /// The data ended early; restic says why.
    cut_short: Cell<bool>,
    unpacked: Cell<bool>,
    /// The helper said why it failed, and says nothing after that.
    failed: Cell<bool>,
}
impl Watch<'_> {
    fn check(&self) -> Result<()> {
        require(!self.live.stopped(), STOPPED)?;
        let mut helper = self.helper.borrow_mut();
        let Some(helper) = helper.as_mut() else {
            return Ok(());
        };
        if !self.cut_short.get() && !self.unpacked.get() {
            match helper.reply(Duration::ZERO) {
                Ok(Some(reply)) if reply["unpacked"] == true => self.unpacked.set(true),
                Ok(Some(_)) => return Err(Error(restore_helper::LOST.into())),
                Ok(None) => (),
                Err(error) if restore_helper::cut_short(&error) => self.cut_short.set(true),
                Err(error) => {
                    self.failed.set(true);
                    return Err(error);
                }
            }
        }
        if helper.written != self.seen.get() {
            self.seen.set(helper.written);
            self.moved.set(Instant::now());
            let (bytes, entries) = helper.written;
            let (all_bytes, all_entries) = self.total.get();
            self.live
                .report(value!({"bytes":bytes,"total_bytes":all_bytes,
                "entries":entries,"total_entries":all_entries}));
        }
        Ok(())
    }
    /// Like [`Self::check`], and nothing may stand still for too long.
    fn tick(&self) -> Result<()> {
        self.check()?;
        let Some(pipe) = &*self.pipe.borrow() else {
            return Ok(());
        };
        if waiting(pipe) {
            // Data is there: the person's disk is slow, not the backup.
            self.moved.set(Instant::now());
        }
        let limit = if self.seen.get() == (0, 0) {
            FIRST_STALL
        } else {
            STALL
        };
        require(self.moved.get().elapsed() < limit, restore_source::STOPPED)
    }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
fn waiting(pipe: &File) -> bool {
    let mut bytes: libc::c_int = 0;
    // SAFETY: FIONREAD writes one integer to `bytes`, and `pipe` stays open.
    unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut bytes) == 0 && bytes > 0 }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (fcntl).")]
fn data_pipe() -> Result<(File, File)> {
    let (reader, writer) = std::io::pipe()?;
    let (reader, writer) = (OwnedFd::from(reader), OwnedFd::from(writer));
    // SAFETY: F_SETPIPE_SZ takes no pointers; a smaller pipe only is slower.
    unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 1024 * 1024) };
    Ok((reader.into(), writer.into()))
}

/// Restore the item. A failure is a completed job that says why; only a restore
/// whose end nobody saw is an error.
///
/// # Errors
///
/// Fails when it is unknown whether the item got its real name.
pub fn run(
    guard: &Guard,
    selection: &Value,
    uid: u32,
    live: &dyn Live,
    authorize: &dyn Fn() -> Result<()>,
    progress: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<Value> {
    let mut committed = false;
    attempt(
        guard,
        selection,
        uid,
        live,
        authorize,
        progress,
        &mut committed,
    )
    .or_else(|error| {
        eprintln!(
            "enzimos-backup: restore ended: {}",
            crate::diagnostic::bounded(&error.0)
        );
        if committed {
            return Err(error);
        }
        Ok(value!({"status":"failed","code":code(&error)}))
    })
}
fn attempt(
    guard: &Guard,
    selection: &Value,
    uid: u32,
    live: &dyn Live,
    authorize: &dyn Fn() -> Result<()>,
    progress: &mut dyn FnMut(&str) -> Result<()>,
    committed: &mut bool,
) -> Result<Value> {
    authorize()?;
    let selected = Selection::open(selection, uid)?;
    let lock = operation::lock_wait(LOCK_WAIT)?;
    clear(guard, &lock);
    let watch = Watch {
        live,
        helper: RefCell::new(None),
        pipe: RefCell::new(None),
        seen: Cell::new((0, 0)),
        moved: Cell::new(Instant::now()),
        total: Cell::new((0, 0)),
        cut_short: Cell::new(false),
        unpacked: Cell::new(false),
        failed: Cell::new(false),
    };
    progress("capturing")?;
    let tick = || {
        authorize()?;
        watch.tick()
    };
    let result = restore_source::read(
        guard,
        &lock,
        selection["source"].as_str().map(|token| (uid, token)),
        &selected.source,
        &tick,
        |query| {
            let mut item = selected.list(SelectiveTask::Listing, query)?;
            item.path.clone_from(&selected.path);
            watch.total.set((item.bytes, item.entries));
            let stage = format!(".enzimos-restore-{}", files::random_hex(16)?);
            let (reader, writer) = data_pipe()?;
            *watch.pipe.borrow_mut() = Some(reader.try_clone()?);
            let mut helper = selected.start(&item, &stage, Some(reader))?;
            let place = place(&mut helper)?;
            record(guard, uid, json::string(&place["folder"])?, &stage)?;
            helper.tell("go")?;
            *watch.helper.borrow_mut() = Some(helper);
            watch.moved.set(Instant::now());
            progress("transferring")?;
            let sent = query(SelectiveTask::Dump, Stdout::Pipe(writer));
            *watch.pipe.borrow_mut() = None;
            if let Err(error) = sent {
                // The helper may have ended first, for example on a full disk.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !(watch.cut_short.get() || watch.failed.get()) && Instant::now() < deadline {
                    watch.check()?;
                    std::thread::sleep(Duration::from_millis(20));
                }
                return Err(error);
            }
            progress("finishing")?;
            let deadline = Instant::now() + SETTLE;
            while !watch.unpacked.get() {
                watch.check()?;
                require(!watch.cut_short.get(), unpack::DAMAGED)?;
                require(Instant::now() < deadline, unpack::WRITE_FAILED)?;
                std::thread::sleep(Duration::from_millis(20));
            }
            authorize()?;
            let mut helper = watch.helper.borrow_mut();
            let helper = helper
                .as_mut()
                .ok_or_else(|| Error(restore_helper::LOST.into()))?;
            *committed = true;
            helper.tell("commit")?;
            let done = match helper.reply(Duration::from_secs(600)) {
                Ok(done) => done,
                // The helper says itself that the item didn't get its name.
                Err(error) if error.0 != restore_helper::LOST => {
                    *committed = false;
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            let name = done
                .as_ref()
                .and_then(|done| done["done"].as_str())
                .ok_or_else(|| Error(restore_helper::LOST.into()))?;
            Ok(
                value!({"status":"restored","folder":place["folder"],"name":name,
            "original":home_path::encode(&selected.folder),
            "bytes":item.bytes,"entries":item.entries}),
            )
        },
    );
    let tidy = watch.helper.into_inner().is_none_or(Helper::finish);
    if tidy {
        forget(guard);
    } else {
        clear(guard, &lock);
    }
    result
}

fn record(guard: &Guard, uid: u32, folder: &str, stage: &str) -> Result<()> {
    files::atomic_relative(
        guard.control(),
        Path::new(RECORD),
        &json::canonical(&value!({"uid":uid,"folder":folder,"stage":stage}))?,
        0o600,
        Some(0),
        true,
        RECORD_LIMIT,
    )
}
fn forget(guard: &Guard) {
    let _ = files::remove_tree(guard.control(), RECORD.as_ref(), 1);
}
/// Remove what a restore that never ended left in a home folder. A place that
/// can't be cleaned now is not tried again.
fn clear(guard: &Guard, lock: &files::Lock) {
    let left = (|| -> Result<()> {
        lock.recheck()?;
        if files::optional_relative(guard.control(), Path::new(RECORD))?.is_none() {
            return Ok(());
        }
        let record = crate::control_record::read(
            guard.control(),
            Path::new(RECORD),
            RECORD_LIMIT,
            guard.control_mount_id(),
        )?;
        let uid = record["uid"]
            .as_u64()
            .and_then(|uid| u32::try_from(uid).ok())
            .ok_or_else(|| Error("restore record account".into()))?;
        let folder = home_path::decode(json::string(&record["folder"])?)?;
        let helper = Helper::start(
            &accounts::lookup_uid(uid)?,
            &Task::Clear { folder: &folder },
            json::string(&record["stage"])?,
            None,
        )?;
        require(helper.finish(), "an interrupted restore was not removed")
    })();
    if let Err(error) = left {
        eprintln!("enzimos-backup: {}", crate::diagnostic::bounded(&error.0));
    }
    forget(guard);
}
/// Clean up at the backend's start: an interrupted restore, and the private
/// copies and registries earlier versions kept.
///
/// # Errors
///
/// Fails when the operation lock is held or a registry can't be removed.
pub fn settle(guard: &Guard) -> Result<()> {
    let mut left = false;
    for name in RETIRED.iter().chain(&[RECORD]) {
        left |= std::fs::symlink_metadata(Path::new(operation::CONTROL).join(name)).is_ok();
    }
    if !left {
        return Ok(());
    }
    let lock = operation::lock()?;
    clear(guard, &lock);
    for name in RETIRED {
        files::remove_tree(guard.control(), name.as_ref(), 65536)?;
    }
    Ok(())
}
