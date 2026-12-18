// SPDX-License-Identifier: MIT
//! Stored records a ledger cannot read never stop the service.
//!
//! - A record that fails validation on two identical reads is invalid. A
//!   history or backup setup record is then moved with one rename into the
//!   `backend-quarantine` folder beside the ledger, only while its name still
//!   has the identity that was validated.
//! - Operation records stay in place, because boot and Root retirement read
//!   that folder themselves. The service holds the row: it serves no request
//!   for it and writes only a note into the quarantine folder.
//! - A record that cannot be read right now (an I/O error, or bytes that change
//!   between reads) is held in place for this run only and read again at the
//!   next start.
//!
//! Every request ID a set-aside or held record names, by file name or by its
//! decoded `request_id`, is fenced, so its request is never planned again. A
//! moved record leaves one marker per ID; removing the marker after review
//! lifts the fence.
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    ffi::{CString, OsStr},
    fs::File,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

pub(crate) const FOLDER: &str = "backend-quarantine";
const NOTE_LIMIT: usize = 8192;
/// At most this many notes are listed by the status query.
const LISTED: usize = 64;
/// The status query stops counting notes beyond this many entries.
const COUNTED: usize = 131_072;

/// A record left in place but not served.
pub(super) struct Held {
    pub(super) identity: files::FileIdentity,
    /// The descriptor the evidence was read through, kept with the evidence.
    pub(super) file: Option<File>,
    /// The decoded row, only when retirement may judge it: trusted file
    /// metadata and a row the independent retirement reader accepts.
    pub(super) evidence: Option<Value>,
}

/// Why a member was not admitted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Reason {
    /// Stable: the same bytes failed validation twice.
    Invalid,
    /// Stable: wrong type, owner, mode, link count or size.
    Unsafe,
    /// Valid, but another record names the same request.
    Ambiguous,
    /// Not readable right now; read again at the next start.
    Unavailable,
}
impl Reason {
    pub(super) fn code(self) -> &'static str {
        match self {
            Reason::Invalid => "invalid",
            Reason::Unsafe => "unsafe",
            Reason::Ambiguous => "ambiguous",
            Reason::Unavailable => "unavailable",
        }
    }
}

fn hex(s: &str) -> bool {
    super::hex(s, 32)
}

/// The request ID a ledger member name carries, when it has one.
pub(super) fn request_id(name: &OsStr) -> Option<&str> {
    name.to_str()?.strip_suffix(".json").filter(|id| hex(id))
}

/// The request ID a decoded body names, when it is a well-formed one.
pub(super) fn decoded_id(body: Option<&Value>) -> Option<String> {
    body.and_then(|b| b["request_id"].as_str())
        .filter(|id| hex(id))
        .map(str::to_owned)
}

fn folder(store: &Path, owner: u32, create: bool) -> Result<Option<File>> {
    let parent = store
        .parent()
        .ok_or_else(|| Error("job-storage-unsafe".into()))?;
    let path = parent.join(FOLDER);
    if create {
        return files::ensure_directory(&path, 0o700, owner).map(Some);
    }
    let parent = files::directory(parent, Some(owner))?;
    files::optional_directory_relative(&parent, Path::new(FOLDER), Some(owner))
}

/// Whether `leaf` exists in `folder`, without listing the folder.
fn exists(folder: &File, leaf: &str) -> Result<bool> {
    match std::fs::symlink_metadata(format!("/proc/self/fd/{}/{leaf}", folder.as_raw_fd())) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn fence_leaf(label: &str, id: &str) -> String {
    format!("{label}.{id}.fence")
}

/// Whether a moved record fenced `id`. One lookup, however many records moved.
pub(super) fn fenced(store: &Path, owner: u32, label: &str, id: &str) -> Result<bool> {
    require(hex(id), "job-request-invalid")?;
    match folder(store, owner, false)? {
        Some(folder) => exists(&folder, &fence_leaf(label, id)),
        None => Ok(false),
    }
}

fn held_leaf(label: &str, name: &OsStr) -> String {
    match request_id(name) {
        Some(id) => format!("{label}.{id}.held.json"),
        None => format!(
            "{label}.unknown.held-{}.json",
            json::sha256(name.as_bytes())
                .chars()
                .take(16)
                .collect::<String>()
        ),
    }
}

#[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
fn remove(folder: &File, leaf: &str) -> Result<()> {
    let c_leaf = CString::new(leaf).map_err(|_| Error("job-storage-unsafe".into()))?;
    require(
        // SAFETY: `c_leaf` is a NUL-terminated CString and `folder` keeps the descriptor open.
        unsafe { libc::unlinkat(folder.as_raw_fd(), c_leaf.as_ptr(), 0) } == 0,
        "job-storage-unsafe",
    )?;
    folder.sync_all()?;
    Ok(())
}

/// Drop the note of a held row that a later release reads again.
pub(super) fn clear_held(store: &Path, owner: u32, label: &str, name: &OsStr) -> Result<()> {
    let Some(folder) = folder(store, owner, false)? else {
        return Ok(());
    };
    let leaf = held_leaf(label, name);
    if exists(&folder, &leaf)? {
        remove(&folder, &leaf)?;
    }
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Bounded, single-line text for the root-only note.
fn bounded(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

fn note(
    label: &str,
    name: &OsStr,
    reason: Reason,
    detail: &str,
    held: bool,
    body: Option<&Value>,
) -> Value {
    let field = |key: &str| {
        body.and_then(|b| b[key].as_str())
            .map(|s| s.chars().take(64).collect::<String>())
    };
    value!({
        "schema": 2,
        "ledger": label,
        "name": name.to_string_lossy().chars().take(128).collect::<String>(),
        "request_id": request_id(name),
        "decoded_request_id": decoded_id(body),
        "owner_uid": body
            .and_then(|b| b["owner_uid"].as_u64())
            .filter(|uid| *uid < u64::from(u32::MAX)),
        "operation": field("operation"),
        "state": field("state"),
        "reason": reason.code(),
        "detail": bounded(detail),
        "held_in_place": held,
        "set_aside_seconds": now(),
    })
}

fn write(folder: &File, leaf: &str, body: &[u8], owner: u32) -> Result<()> {
    files::atomic_relative(
        folder,
        Path::new(leaf),
        body,
        0o600,
        Some(owner),
        false,
        NOTE_LIMIT,
    )
}

fn write_note(folder: &File, leaf: &str, note: &Value, owner: u32) -> Result<()> {
    let mut bytes = json::canonical(note)?;
    bytes.push(b'\n');
    write(folder, leaf, &bytes, owner)
}

/// Durable fence markers, written before the record leaves the ledger.
fn write_fences(folder: &File, owner: u32, label: &str, ids: &[String]) -> Result<()> {
    for id in ids {
        let leaf = fence_leaf(label, id);
        if !exists(folder, &leaf)? {
            write(folder, &leaf, b"", owner)?;
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Runs once just before the move checks the source, to model a replacement.
    pub(super) static BEFORE_MOVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// Where a set-aside request went.
pub(super) enum Moved {
    Moved,
    /// The name no longer refers to the inode that failed validation.
    Replaced,
}

/// Move an invalid member out of `directory` into the quarantine folder, but
/// only while its name still refers to the inode that failed validation.
#[allow(unsafe_code, reason = "Linux syscall ABI (renameat2).")]
#[allow(
    clippy::too_many_arguments,
    reason = "One call site; each value is distinct."
)]
pub(super) fn set_aside(
    store: &Path,
    directory: &File,
    owner: u32,
    label: &str,
    name: &OsStr,
    identity: files::FileIdentity,
    reason: Reason,
    detail: &str,
    body: Option<&Value>,
    ids: &[String],
) -> Result<Moved> {
    let folder = folder(store, owner, true)?.ok_or_else(|| Error("job-storage-unsafe".into()))?;
    let tag = request_id(name).unwrap_or("unknown");
    let stem = format!("{label}.{tag}.{}-{}", now(), files::random_hex(4)?);
    // Fences and the note go first: a record moved without them could be
    // replayed or lose its reason, while a fence without a record only refuses.
    write_fences(&folder, owner, label, ids)?;
    write_note(
        &folder,
        &format!("{stem}.json"),
        &note(label, name, reason, detail, false, body),
        owner,
    )?;
    #[cfg(test)]
    BEFORE_MOVE.with(|hook| hook.borrow_mut().take().map(|f| f()));
    let mut current = std::ffi::OsString::from(format!("/proc/self/fd/{}/", directory.as_raw_fd()));
    current.push(name);
    if files::identity(&std::fs::symlink_metadata(&current)?) != identity {
        return Ok(Moved::Replaced);
    }
    let from = CString::new(name.as_bytes()).map_err(|_| Error("job-storage-unsafe".into()))?;
    let to =
        CString::new(format!("{stem}.record")).map_err(|_| Error("job-storage-unsafe".into()))?;
    require(
        // SAFETY: both names are NUL-terminated CStrings and both descriptors stay open.
        unsafe {
            libc::renameat2(
                directory.as_raw_fd(),
                from.as_ptr(),
                folder.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0,
        "job-storage-unsafe",
    )?;
    folder.sync_all()?;
    directory.sync_all()?;
    eprintln!(
        "enzimos-system-backend: set aside {} {label} record {} ({detail})",
        reason.code(),
        name.to_string_lossy()
    );
    Ok(Moved::Moved)
}

/// Record that an invalid row is held in place. The note is written once, so
/// a later start keeps the first time it was seen.
pub(super) fn note_held(
    store: &Path,
    owner: u32,
    label: &str,
    name: &OsStr,
    reason: Reason,
    detail: &str,
    body: Option<&Value>,
) -> Result<()> {
    let folder = folder(store, owner, true)?.ok_or_else(|| Error("job-storage-unsafe".into()))?;
    let leaf = held_leaf(label, name);
    if !exists(&folder, &leaf)? {
        write_note(
            &folder,
            &leaf,
            &note(label, name, reason, detail, true, body),
            owner,
        )?;
    }
    Ok(())
}

fn allowed_operation(operation: &str) -> bool {
    enzimos_platform::system_contract::OPERATIONS.contains(&operation)
        || matches!(
            operation,
            "home-history-create" | "backup-device-review" | "backup-initial-setup"
        )
}

fn allowed_state(state: &str) -> bool {
    matches!(
        state,
        "planned"
            | "prepared"
            | "queued"
            | "running"
            | "reviewing"
            | "review-awaiting-approval"
            | "awaiting-approval"
            | "password-retry"
            | "completed"
            | "cancelled"
            | "refused"
            | "rolled-back"
            | "uncertain"
    )
}

/// The public form of one note: allowlisted fields and codes only.
fn public(note: &Value) -> Value {
    let text = |key: &str, allowed: fn(&str) -> bool| {
        note[key].as_str().filter(|s| allowed(s)).map(str::to_owned)
    };
    value!({
        "ledger": text("ledger", |s| matches!(s, "operations" | "history" | "backup-setup")),
        "request_id": text("request_id", hex),
        "operation": text("operation", allowed_operation),
        "state": text("state", allowed_state),
        "reason": text("reason", |s| matches!(s, "invalid" | "unsafe" | "ambiguous")),
        "held_in_place": note["held_in_place"].as_bool(),
        "set_aside_seconds": note["set_aside_seconds"].as_u64(),
    })
}

/// Notes in the quarantine folder for the status query. Only root sees the
/// records: a rejected record's owner cannot be verified, so every other
/// caller gets counts. An unreadable note, or a folder too large to count,
/// never fails the query.
pub(crate) fn report(control: &Path, owner: u32, caller: u32) -> Result<Value> {
    let parent = files::directory(control, Some(owner))?;
    let Some(folder) = files::optional_directory_relative(&parent, Path::new(FOLDER), Some(owner))?
    else {
        return Ok(value!({"schema":2,"records":[],"other_records":0,"complete":true}));
    };
    let (names, complete) = match files::directory_names(&folder, COUNTED) {
        Ok(names) => (names, true),
        Err(_) => (Vec::new(), false),
    };
    let mut notes = names
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .collect::<Vec<_>>();
    notes.sort();
    let mut records = Vec::new();
    let mut other = 0u64;
    for leaf in notes.iter().rev() {
        let note = files::open_relative(&folder, Path::new(leaf))
            .and_then(|file| files::read_file(&file, NOTE_LIMIT, Some(owner), true))
            .and_then(|bytes| json::decode(&bytes, NOTE_LIMIT))
            .unwrap_or(Value::Null);
        let mine = caller == 0;
        if mine && records.len() < LISTED {
            records.push(public(&note));
        } else if !mine {
            other += 1;
        }
    }
    Ok(value!({"schema":2,"records":records,"other_records":other,"complete":complete}))
}
