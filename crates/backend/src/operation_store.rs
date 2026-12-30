// SPDX-License-Identifier: MIT
//! Original ledger inodes and exclusion survive every owned record transition.
use super::{operation_record as record, system_wire::hex};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    fs::File,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};
const CAPACITY: usize = 128;
/// Finished rows kept as history once the ledger fills; older ones are retired.
const RETAINED_FINISHED: usize = 48;
const RETAINED_UNCERTAIN: usize = 32;
/// Unsubmitted plans older than this are abandoned and may be retired.
const ABANDONED_PLAN_SECONDS: i64 = 3600;
/// One caller can hold at most this many unsubmitted plans at a time. A new
/// plan replaces the oldest ones, so unused plans never keep the caller out.
const PLANS_PER_OWNER: usize = 16;
/// Closed set of providers whose own server-created row changes during retirement.
#[cfg(feature = "update-worker")]
pub(crate) fn retirement_operation(operation: &str) -> bool {
    matches!(
        operation,
        "boot-retire" | "root-retire-prepare" | "root-retire-stage" | "root-retire-finish"
    )
}

#[cfg(test)]
thread_local! {
    /// Storage errors to inject into the next member reads.
    pub(super) static READ_FAULTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Fail only the read with this number (counted from 1); 0 disables it.
    pub(super) static FAIL_READ: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Member reads so far, for `FAIL_READ`.
    pub(super) static READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Runs once before a held member's identity is taken, to model a replacement.
    pub(super) static BEFORE_HOLD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}
/// A held operation row counts for retirement only as the independent
/// retirement reader would read it; anything else refuses retirement.
#[cfg(feature = "update-worker")]
fn retirement_evidence(body: Option<Value>, id: Option<&str>) -> Option<Value> {
    let body = body?;
    enzimos_policy::boot_backend_references::validate(&body, id?).ok()?;
    Some(body)
}
#[cfg(not(feature = "update-worker"))]
fn retirement_evidence(_: Option<Value>, _: Option<&str>) -> Option<Value> {
    None
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Operations,
    History,
    #[cfg(feature = "update-worker")]
    Backup,
}
struct Epoch {
    file: File,
    identity: files::FileIdentity,
    body: Value,
}
pub struct Store<G> {
    path: PathBuf,
    directory: File,
    shape: (u64, u64, u32, u32, u32),
    mount: u64,
    lock: files::Lock,
    lock_identity: files::FileIdentity,
    owner: u32,
    epochs: BTreeMap<String, Epoch>,
    /// Unreadable operation records kept in place (see [`quarantine`]).
    held: BTreeMap<std::ffi::OsString, quarantine::Held>,
    /// Request IDs of held records, never served or planned while held. Moved
    /// records are fenced durably by markers in the quarantine folder.
    fenced: std::collections::BTreeSet<String>,
    guard: G,
    kind: Kind,
}
impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Operations => "operations",
            Kind::History => "history",
            #[cfg(feature = "update-worker")]
            Kind::Backup => "backup-setup",
        }
    }
}
fn shape(file: &File, owner: u32) -> Result<(u64, u64, u32, u32, u32)> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == owner && m.gid() == owner && m.mode() & 0o7777 == 0o700,
        "job-storage-unsafe",
    )?;
    Ok((m.dev(), m.ino(), m.mode(), m.uid(), m.gid()))
}
impl<G: Fn() -> Result<()>> Store<G> {
    pub fn open(path: &Path, guard: G) -> Result<Self> {
        Self::open_owned(path, 0, guard)
    }
    pub(crate) fn open_owned(path: &Path, owner: u32, guard: G) -> Result<Self> {
        Self::open_kind(path, owner, guard, Kind::Operations)
    }
    pub(crate) fn open_history(path: &Path, owner: u32, guard: G) -> Result<Self> {
        Self::open_kind(path, owner, guard, Kind::History)
    }
    #[cfg(feature = "update-worker")]
    pub(crate) fn open_backup(path: &Path, owner: u32, guard: G) -> Result<Self> {
        Self::open_kind(path, owner, guard, Kind::Backup)
    }
    fn open_kind(path: &Path, owner: u32, guard: G, kind: Kind) -> Result<Self> {
        guard()?;
        let directory = files::ensure_directory(path, 0o700, owner)?;
        let mount = mount_identity::id(directory.as_fd(), true)?;
        let lock = files::Lock::try_acquire(&path.join("lock"), owner)?
            .ok_or_else(|| Error("job-store-busy".into()))?;
        let lock_identity = files::identity(&lock.as_file().metadata()?);
        let mut store = Self {
            path: path.into(),
            shape: shape(&directory, owner)?,
            directory,
            mount,
            lock,
            lock_identity,
            owner,
            epochs: BTreeMap::new(),
            held: BTreeMap::new(),
            fenced: std::collections::BTreeSet::new(),
            guard,
            kind,
        };
        store.recheck()?;
        // Enumeration stays on the retained directory description. Startup may
        // observe historical receipts; a live service never adopts a new epoch.
        // Members are admitted in name order, so start-up does not depend on
        // the order the filesystem lists them in.
        let mut names =
            std::fs::read_dir(format!("/proc/self/fd/{}", store.directory.as_raw_fd()))?
                .map(|entry| entry.map(|e| e.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        for name in names {
            if name == "lock" {
                continue;
            }
            require(
                store.epochs.len() + store.held.len() < CAPACITY,
                "job-capacity",
            )?;
            store.admit(&name)?;
        }
        store.hold_ambiguous()?;
        store.recheck_all()?;
        let active = store
            .epochs
            .iter()
            .filter(|(_, e)| match kind {
                Kind::Operations => matches!(e.body["state"].as_str(), Some("queued" | "running")),
                Kind::History => matches!(e.body["state"].as_str(), Some("prepared" | "running")),
                #[cfg(feature = "update-worker")]
                Kind::Backup => matches!(
                    e.body["state"].as_str(),
                    Some(
                        "review-awaiting-approval" | "reviewing" | "awaiting-approval" | "running"
                    )
                ),
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in active {
            let mut next = store.epochs[&id].body.clone();
            next["state"] = value!("uncertain");
            store.publish(&id, next)?;
        }
        Ok(store)
    }
    /// One read of a member: its retained file, identity and bytes. Unsafe
    /// metadata is a stable property; anything else that fails is a storage
    /// error that may pass on the next read.
    fn read_member(
        &self,
        name: &std::ffi::OsStr,
    ) -> std::result::Result<(File, files::FileIdentity, Vec<u8>), (quarantine::Reason, String)>
    {
        use quarantine::Reason::{Unavailable, Unsafe};
        let storage = |e: Error| (Unavailable, e.0);
        let m = self.member(name).map_err(storage)?;
        if !(m.is_file()
            && m.uid() == self.owner
            && m.gid() == self.owner
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= record::MAX_DOCUMENT as u64)
        {
            return Err((Unsafe, "job-record-unsafe".into()));
        }
        #[cfg(test)]
        if READ_FAULTS.with(|n| n.replace(n.get().saturating_sub(1))) > 0
            || READS.with(|n| {
                n.set(n.get() + 1);
                n.get() == FAIL_READ.with(std::cell::Cell::get)
            })
        {
            return Err((Unavailable, "injected read error".into()));
        }
        let file = files::open_relative(&self.directory, Path::new(name)).map_err(storage)?;
        let identity = files::identity(&file.metadata().map_err(|e| storage(e.into()))?);
        if identity != files::identity(&m) {
            return Err((Unavailable, "job-record-changed".into()));
        }
        let bytes = files::read_file(&file, record::MAX_DOCUMENT, Some(self.owner), true)
            .map_err(storage)?;
        Ok((file, identity, bytes))
    }
    /// Read with a short retry, so a passing storage error does not count.
    fn read_retrying(
        &self,
        name: &std::ffi::OsStr,
    ) -> std::result::Result<(File, files::FileIdentity, Vec<u8>), (quarantine::Reason, String)>
    {
        let mut attempt = 0;
        loop {
            match self.read_member(name) {
                Err((quarantine::Reason::Unavailable, _)) if attempt < 2 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }
    /// The body of a read member, when it is a valid record under its name.
    fn decode_member(&self, name: &std::ffi::OsStr, bytes: &[u8]) -> Result<Value> {
        let id =
            quarantine::request_id(name).ok_or_else(|| Error("job-store-needs-review".into()))?;
        let body = json::decode(bytes, record::MAX_DOCUMENT)?;
        self.validate(&body)?;
        require(body["request_id"] == id, "job-record-invalid")?;
        Ok(body)
    }
    /// Read one stored member at startup and admit, hold or set it aside.
    fn admit(&mut self, name: &std::ffi::OsStr) -> Result<()> {
        use quarantine::Reason;
        // Only the atomic writer's own unpublished temporary inode is removed;
        // any other member, whatever its name, goes through admission.
        if let Some(temporary) = name.to_str().filter(|n| {
            n.strip_prefix(".enzimos-write-")
                .is_some_and(|id| hex(id, 32))
        }) && self.remove_interrupted_write(temporary).is_ok()
        {
            return Ok(());
        }
        let read = self.read_retrying(name);
        let (reason, detail, identity, body, validated) = match read {
            Ok((file, identity, bytes)) => match self.decode_member(name, &bytes) {
                Ok(body) => {
                    let id = body["request_id"].as_str().unwrap_or_default().to_owned();
                    if quarantine::fenced(&self.path, self.owner, self.kind.label(), &id)? {
                        let ids = vec![id];
                        return self.hold(
                            name,
                            Reason::Ambiguous,
                            "job-record-quarantined",
                            Some(body),
                            Some((file, identity)),
                            ids,
                        );
                    }
                    if self.kind == Kind::Operations {
                        quarantine::clear_held(&self.path, self.owner, self.kind.label(), name)?;
                    }
                    self.epochs.insert(
                        id,
                        Epoch {
                            file,
                            identity,
                            body,
                        },
                    );
                    return Ok(());
                }
                Err(error) => {
                    let decoded = json::decode(&bytes, record::MAX_DOCUMENT)
                        .ok()
                        .filter(Value::is_object);
                    // Invalid only when a second read sees the same inode and bytes.
                    // Either way, every ID the first read named stays fenced.
                    match self.read_member(name) {
                        Ok((_, again, repeat)) if again == identity && repeat == bytes => (
                            Reason::Invalid,
                            error.0,
                            identity,
                            decoded,
                            Some((file, identity)),
                        ),
                        _ => (
                            Reason::Unavailable,
                            "job-record-changed".into(),
                            identity,
                            decoded,
                            None,
                        ),
                    }
                }
            },
            Err((reason, detail)) => {
                let metadata = self.member(name)?;
                // Decoded only to learn which request IDs to fence; never served.
                let decoded = (reason == Reason::Unsafe
                    && metadata.is_file()
                    && metadata.len() <= record::MAX_DOCUMENT as u64)
                    .then(|| files::open_relative(&self.directory, Path::new(name)).ok())
                    .flatten()
                    .and_then(|file| files::read_file(&file, record::MAX_DOCUMENT, None, true).ok())
                    .and_then(|bytes| json::decode(&bytes, record::MAX_DOCUMENT).ok())
                    .filter(Value::is_object);
                (reason, detail, files::identity(&metadata), decoded, None)
            }
        };
        let mut ids = quarantine::request_id(name)
            .map(str::to_owned)
            .into_iter()
            .chain(quarantine::decoded_id(body.as_ref()))
            .collect::<Vec<_>>();
        ids.dedup();
        if reason == Reason::Unavailable || self.kind == Kind::Operations {
            return self.hold(name, reason, &detail, body, validated, ids);
        }
        // A moved record's IDs are also fenced for this run, so a valid row
        // admitted earlier under one of them is held too.
        self.fenced.extend(ids.iter().cloned());
        match quarantine::set_aside(
            &self.path,
            &self.directory,
            self.owner,
            self.kind.label(),
            name,
            identity,
            reason,
            &detail,
            body.as_ref(),
            &ids,
        )? {
            quarantine::Moved::Moved => Ok(()),
            quarantine::Moved::Replaced => self.hold(
                name,
                Reason::Unavailable,
                "job-record-changed",
                None,
                None,
                ids,
            ),
        }
    }
    /// Keep a member in place without serving it, fencing every ID it names.
    /// Only an operation row read through `validated`, whose descriptor still
    /// names the same inode on the ledger's mount, and which the independent
    /// retirement reader accepts, becomes retirement evidence.
    fn hold(
        &mut self,
        name: &std::ffi::OsStr,
        reason: quarantine::Reason,
        detail: &str,
        body: Option<Value>,
        validated: Option<(File, files::FileIdentity)>,
        ids: Vec<String>,
    ) -> Result<()> {
        if reason != quarantine::Reason::Unavailable {
            quarantine::note_held(
                &self.path,
                self.owner,
                self.kind.label(),
                name,
                reason,
                detail,
                body.as_ref(),
            )?;
        }
        eprintln!(
            "enzimos-system-backend: holding {} {} record {} in place ({detail})",
            reason.code(),
            self.kind.label(),
            name.to_string_lossy()
        );
        #[cfg(test)]
        BEFORE_HOLD.with(|hook| hook.borrow_mut().take().map(|f| f()));
        self.fenced.extend(ids);
        let identity = files::identity(&self.member(name)?);
        let file = validated
            .filter(|_| self.kind == Kind::Operations)
            .and_then(|(file, read)| self.still_named(name, file, read, identity).ok().flatten());
        let evidence = file
            .is_some()
            .then(|| retirement_evidence(body, quarantine::request_id(name)))
            .flatten();
        self.held.insert(
            name.to_owned(),
            quarantine::Held {
                identity,
                file: evidence.as_ref().and(file),
                evidence,
            },
        );
        Ok(())
    }
    /// The validated descriptor, when it and the name still refer to the same
    /// unchanged inode on the ledger's mount.
    fn still_named(
        &self,
        name: &std::ffi::OsStr,
        file: File,
        read: files::FileIdentity,
        named: files::FileIdentity,
    ) -> Result<Option<File>> {
        let current = files::open_relative(&self.directory, Path::new(name))?;
        Ok((files::identity(&file.metadata()?) == read
            && named == read
            && files::identity(&current.metadata()?) == read
            && mount_identity::id(file.as_fd(), true)? == self.mount
            && mount_identity::id(current.as_fd(), true)? == self.mount)
            .then_some(file))
    }
    /// A valid row whose request another held record also names is held too,
    /// so neither copy is served.
    fn hold_ambiguous(&mut self) -> Result<()> {
        let ambiguous = self
            .epochs
            .keys()
            .filter(|id| {
                self.fenced.contains(*id)
                    || quarantine::fenced(&self.path, self.owner, self.kind.label(), id)
                        .unwrap_or(true)
            })
            .cloned()
            .collect::<Vec<_>>();
        for id in ambiguous {
            let epoch = self
                .epochs
                .remove(&id)
                .ok_or_else(|| Error("job-not-found".into()))?;
            let name = std::ffi::OsString::from(format!("{id}.json"));
            self.hold(
                &name,
                quarantine::Reason::Ambiguous,
                "job-record-ambiguous",
                Some(epoch.body),
                Some((epoch.file, epoch.identity)),
                vec![id],
            )?;
        }
        Ok(())
    }
    /// Metadata of a member of any type, without following a link.
    fn member(&self, name: &std::ffi::OsStr) -> Result<std::fs::Metadata> {
        let mut full =
            std::ffi::OsString::from(format!("/proc/self/fd/{}/", self.directory.as_raw_fd()));
        full.push(name);
        Ok(std::fs::symlink_metadata(&full)?)
    }
    /// Refuse a request whose stored record was set aside or is held.
    fn require_unfenced(&self, id: &str) -> Result<()> {
        require(
            !self.fenced.contains(id)
                && !quarantine::fenced(&self.path, self.owner, self.kind.label(), id)?,
            "job-record-quarantined",
        )
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
    fn remove_interrupted_write(&self, name: &str) -> Result<()> {
        let file = files::open_relative(&self.directory, Path::new(name))?;
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.uid() == self.owner
                && m.gid() == self.owner
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && m.len() <= record::MAX_DOCUMENT as u64,
            "job-store-needs-review",
        )?;
        let c_name =
            std::ffi::CString::new(name).map_err(|_| Error("job-store-needs-review".into()))?;
        require(
            // SAFETY: `c_name` is a NUL-terminated CString and `self.directory` keeps the
            // descriptor open.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), c_name.as_ptr(), 0) } == 0,
            "job-store-needs-review",
        )?;
        self.directory.sync_all()?;
        Ok(())
    }
    fn validate(&self, body: &Value) -> Result<()> {
        match self.kind {
            Kind::Operations => record::validate(body),
            Kind::History => super::jobs::validate(
                body,
                body["request_id"]
                    .as_str()
                    .ok_or_else(|| Error("job-record-invalid".into()))?,
            ),
            #[cfg(feature = "update-worker")]
            Kind::Backup => super::backup_setup_record::validate(body),
        }
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (flock).")]
    fn recheck(&self) -> Result<()> {
        (self.guard)()?;
        let named = files::directory(&self.path, Some(self.owner))?;
        require(
            shape(&self.directory, self.owner)? == self.shape
                && shape(&named, self.owner)? == self.shape
                && mount_identity::id(self.directory.as_fd(), true)? == self.mount
                && mount_identity::id(named.as_fd(), true)? == self.mount,
            "job-storage-unsafe",
        )?;
        let named = files::open_relative(&self.directory, Path::new("lock"))?;
        let held = self.lock.as_file();
        require(
            files::identity(&held.metadata()?) == self.lock_identity
                && files::identity(&named.metadata()?) == self.lock_identity
                && self.lock_identity.2 == 0
                && self.lock_identity.7 & 0o7777 == 0o600
                && self.lock_identity.8 == self.owner
                && self.lock_identity.9 == self.owner
                && self.lock_identity.10 == 1
                && mount_identity::id(held.as_fd(), true)? == self.mount
                && mount_identity::id(named.as_fd(), true)? == self.mount,
            "job-storage-unsafe",
        )?;
        enzimos_platform::flock_identity::exclusive(held)?;
        // SAFETY: flock takes no pointers and `named` keeps the descriptor open.
        let rc = unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        let error = std::io::Error::last_os_error();
        require(
            rc == -1 && error.raw_os_error() == Some(libc::EWOULDBLOCK),
            "job-storage-unsafe",
        )?;
        enzimos_platform::flock_identity::exclusive(held)
    }
    fn recheck_epoch(&self, id: &str) -> Result<()> {
        self.recheck()?;
        let e = self
            .epochs
            .get(id)
            .ok_or_else(|| Error("job-not-found".into()))?;
        let named = files::open_relative(&self.directory, Path::new(&format!("{id}.json")))?;
        require(
            files::identity(&e.file.metadata()?) == e.identity
                && files::identity(&named.metadata()?) == e.identity
                && e.identity.7 & 0o7777 == 0o600
                && e.identity.8 == self.owner
                && e.identity.9 == self.owner
                && e.identity.10 == 1
                && mount_identity::id(e.file.as_fd(), true)? == self.mount
                && mount_identity::id(named.as_fd(), true)? == self.mount
                && json::decode(
                    &files::read_file(&e.file, record::MAX_DOCUMENT, Some(self.owner), true)?,
                    record::MAX_DOCUMENT,
                )? == e.body,
            "job-storage-unsafe",
        )
    }
    fn recheck_all(&self) -> Result<()> {
        self.recheck()?;
        let mut seen = 0;
        let mut held = 0;
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))? {
            let name = entry?.file_name();
            if name == "lock" {
                continue;
            }
            if let Some(original) = self.held.get(&name) {
                require(
                    files::identity(&self.member(&name)?) == original.identity
                        && original.file.as_ref().map_or(Ok(true), |file| {
                            Ok::<_, Error>(
                                files::identity(&file.metadata()?) == original.identity
                                    && mount_identity::id(file.as_fd(), true)? == self.mount,
                            )
                        })?,
                    "job-storage-unsafe",
                )?;
                held += 1;
                continue;
            }
            let name = name
                .to_str()
                .ok_or_else(|| Error("job-store-needs-review".into()))?;
            let id = name
                .strip_suffix(".json")
                .ok_or_else(|| Error("job-store-needs-review".into()))?;
            require(self.epochs.contains_key(id), "job-store-needs-review")?;
            self.recheck_epoch(id)?;
            seen += 1;
        }
        require(
            seen == self.epochs.len() && held == self.held.len(),
            "job-store-needs-review",
        )
    }
    /// Finished rows never change again.
    fn finished(&self, body: &Value) -> bool {
        match self.kind {
            Kind::Operations => matches!(body["state"].as_str(), Some("completed" | "cancelled")),
            Kind::History => body["state"] == "completed",
            #[cfg(feature = "update-worker")]
            Kind::Backup => matches!(
                body["state"].as_str(),
                Some("completed" | "cancelled" | "rolled-back")
            ),
        }
    }
    /// An uncertain row that nothing settles later. Staged updates and boot or
    /// Root retirements still read theirs.
    fn unsettled(&self, body: &Value) -> bool {
        self.kind == Kind::Operations
            && body["state"] == "uncertain"
            && body["operation"].as_str().is_some_and(|operation| {
                !retirement_operation(operation)
                    && !matches!(operation, "update-apply" | "update-recovery" | "live-adopt")
            })
    }
    fn unsubmitted(&self, body: &Value) -> bool {
        match self.kind {
            Kind::Operations => body["state"] == "planned",
            Kind::History => false,
            #[cfg(feature = "update-worker")]
            Kind::Backup => matches!(
                body["state"].as_str(),
                Some("planned" | "review-awaiting-approval")
            ),
        }
    }
    /// Make room before a new row: retire finished and uncertain rows beyond a
    /// recent history and plans abandoned for an hour, each by its exact retained inode.
    fn retire(&mut self) -> Result<()> {
        if self.epochs.len() + self.held.len() + 8 < CAPACITY {
            return Ok(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let mut finished = Vec::new();
        let mut uncertain = Vec::new();
        let mut abandoned = Vec::new();
        for (id, epoch) in &self.epochs {
            let modified = epoch.identity.3;
            if self.finished(&epoch.body) {
                finished.push((modified, id.clone()));
            } else if self.unsettled(&epoch.body) {
                uncertain.push((modified, id.clone()));
            } else if self.unsubmitted(&epoch.body) && now - modified > ABANDONED_PLAN_SECONDS {
                abandoned.push(id.clone());
            }
        }
        let mut victims = abandoned;
        for (mut rows, retained) in [
            (finished, RETAINED_FINISHED),
            (uncertain, RETAINED_UNCERTAIN),
        ] {
            rows.sort();
            let excess = rows.len().saturating_sub(retained);
            victims.extend(rows.into_iter().take(excess).map(|(_, id)| id));
        }
        self.remove(victims)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
    fn remove(&mut self, victims: Vec<String>) -> Result<()> {
        for id in victims {
            self.recheck_epoch(&id)?;
            let name = std::ffi::CString::new(format!("{id}.json"))
                .map_err(|_| Error("job-record-invalid".into()))?;
            require(
                // SAFETY: `name` is a NUL-terminated CString and `self.directory` keeps the
                // descriptor open.
                unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } == 0,
                "job-storage-unsafe",
            )?;
            self.epochs.remove(&id);
        }
        self.directory.sync_all()?;
        self.recheck_all()
    }
    pub(crate) fn publish(&mut self, id: &str, next: Value) -> Result<()> {
        self.publish_with_transition(id, next, record::transition)
    }
    fn publish_with_transition(
        &mut self,
        id: &str,
        next: Value,
        operation_transition: impl FnOnce(&Value, &Value) -> Result<()>,
    ) -> Result<()> {
        self.recheck_all()?;
        self.validate(&next)?;
        require(
            next["request_id"] == id && hex(id, 32),
            "job-request-invalid",
        )?;
        let name = format!("{id}.json");
        let bytes = record::canonical(&next)?;
        let file = if let Some(previous) = self.epochs.get(id) {
            match self.kind {
                Kind::Operations => operation_transition(&previous.body, &next)?,
                Kind::History => super::jobs::transition(&previous.body, &next)?,
                #[cfg(feature = "update-worker")]
                Kind::Backup => super::backup_setup_record::transition(&previous.body, &next)?,
            }
            files::atomic_replace_original(
                &self.directory,
                Path::new(&name),
                &bytes,
                0o600,
                Some(self.owner),
                record::MAX_DOCUMENT,
                &previous.file,
            )?
        } else {
            self.require_unfenced(id)?;
            self.retire()?;
            let mut plans = self
                .epochs
                .iter()
                .filter(|(_, e)| {
                    e.body["owner_uid"] == next["owner_uid"] && self.unsubmitted(&e.body)
                })
                .map(|(id, e)| (e.identity.3, e.identity.4, id.clone()))
                .collect::<Vec<_>>();
            plans.sort();
            let excess = (plans.len() + 1).saturating_sub(PLANS_PER_OWNER);
            self.remove(
                plans
                    .into_iter()
                    .take(excess)
                    .map(|(_, _, id)| id)
                    .collect(),
            )?;
            require(
                self.epochs.len() + self.held.len() < CAPACITY
                    && match self.kind {
                        Kind::Operations => next["state"] == "planned",
                        Kind::History => next["state"] == "prepared",
                        #[cfg(feature = "update-worker")]
                        Kind::Backup => {
                            matches!(
                                next["state"].as_str(),
                                Some("planned" | "review-awaiting-approval")
                            ) && next["attempts"] == 0
                        }
                    },
                "job-capacity",
            )?;
            files::atomic_relative_retained(
                &self.directory,
                Path::new(&name),
                &bytes,
                0o600,
                Some(self.owner),
                false,
                record::MAX_DOCUMENT,
            )?
        };
        self.epochs.insert(
            id.into(),
            Epoch {
                identity: files::identity(&file.metadata()?),
                file,
                body: next,
            },
        );
        self.recheck_all()
    }
    /// Notes in the quarantine folder shared by the ledgers beside this one.
    /// Only the caller's own records are detailed; others are counted.
    pub(crate) fn set_aside_records(&self, caller: u32) -> Result<Value> {
        let control = self
            .path
            .parent()
            .ok_or_else(|| Error("job-storage-unsafe".into()))?;
        quarantine::report(control, self.owner, caller)
    }
    pub(crate) fn active_update(&self) -> Result<Option<Value>> {
        self.recheck_all()?;
        Ok(self.epochs.values().find_map(|entry| {
            let body = &entry.body;
            if !matches!(body["state"].as_str(), Some("queued" | "running")) {
                return None;
            }
            let (kind, stage) = match body["operation"].as_str()? {
                "live-update-check" => ("check", None::<&str>),
                "live-update-apply" | "update-apply"
                    if body["plan"]["observation"]["boot_management"] == "depthcharge-android-v4" =>
                {
                    // Querying the publisher here would compete with its own operation.
                    let stage = match body["progress"].as_str() {
                        Some("capturing") => Some("saving"),
                        Some("transferring") => Some("installing"),
                        Some("finishing") => Some("finishing"),
                        _ => None,
                    };
                    ("install", stage)
                }
                _ => return None,
            };
            Some(serde_json::json!({"schema":1,"mode":"managed","stage":stage,
                "job":{"phase":body["state"],"request_id":body["request_id"],"kind":kind}}))
        }))
    }
    pub(crate) fn update_in_progress(&self) -> Result<bool> {
        self.recheck_all()?;
        Ok(self.epochs.values().any(|entry| {
            let update = entry.body["operation"] == "update-apply";
            #[cfg(feature = "update-worker")]
            let update = update || interrupted_update::depthcharge_live(&entry.body);
            update && matches!(entry.body["state"].as_str(), Some("queued" | "running"))
        }))
    }
    pub fn status(&self, id: &str, uid: u32) -> Result<Value> {
        require(hex(id, 32) && uid < u32::MAX, "job-request-invalid")?;
        self.recheck_all()?;
        self.require_unfenced(id)?;
        let e = self
            .epochs
            .get(id)
            .ok_or_else(|| Error("job-not-found".into()))?;
        require(e.body["owner_uid"] == uid, "job-owner-mismatch")?;
        Ok(e.body.clone())
    }
    #[cfg(feature = "update-worker")]
    pub(crate) fn optional_status(&self, id: &str, uid: u32) -> Result<Option<Value>> {
        self.recheck_all()?;
        self.require_unfenced(id)?;
        if self.epochs.contains_key(id) {
            self.status(id, uid).map(Some)
        } else {
            Ok(None)
        }
    }
    pub fn plan<F: FnOnce() -> Result<Value>>(
        &mut self,
        id: &str,
        uid: u32,
        operation: &str,
        make: F,
    ) -> Result<Value> {
        require(self.kind == Kind::Operations, "job-record-invalid")?;
        require(hex(id, 32) && uid < u32::MAX, "job-request-invalid")?;
        self.recheck_all()?;
        self.require_unfenced(id)?;
        if self.epochs.contains_key(id) {
            let e = self.status(id, uid)?;
            require(e["operation"] == operation, "job-request-invalid")?;
            return Ok(e);
        }
        self.retire()?;
        require(
            self.epochs.len() + self.held.len() < CAPACITY,
            "job-capacity",
        )?;
        let body = record::initial(id, uid, operation, make()?)?;
        self.publish(id, body.clone())?;
        Ok(body)
    }
    pub fn advance(
        &mut self,
        id: &str,
        uid: u32,
        digest: &str,
        state: &str,
        progress: &str,
        result: Value,
    ) -> Result<Value> {
        require(self.kind == Kind::Operations, "job-record-invalid")?;
        let mut next = self.status(id, uid)?;
        require(
            hex(digest, 64) && next["plan_sha256"] == digest,
            "job-plan-changed",
        )?;
        next["state"] = value!(state);
        next["progress"] = value!(progress);
        next["result"] = result;
        self.publish(id, next.clone())?;
        Ok(next)
    }
}

#[cfg(feature = "update-worker")]
mod interrupted_update;
#[cfg(feature = "update-worker")]
mod legacy_tuf;
pub(crate) mod quarantine;
#[cfg(test)]
mod tests;

/// Only the original held ledger creates this observation. Decoded records do
/// not grant exemption, mutation, receipt completion or filesystem retirement.
#[cfg(feature = "update-worker")]
pub(crate) struct References {
    directory: File,
    shape: (u64, u64, u32, u32, u32),
    mount: u64,
    lock: File,
    lock_identity: files::FileIdentity,
    owner: u32,
    names: std::collections::BTreeSet<String>,
    epochs: BTreeMap<String, Epoch>,
    /// Held rows: identity and retirement evidence, if any.
    held: BTreeMap<std::ffi::OsString, (files::FileIdentity, Option<Value>)>,
    own: Option<(String, Value)>,
}
#[cfg(feature = "update-worker")]
impl References {
    pub(crate) fn recheck<G: Fn() -> Result<()>>(&self, store: &Store<G>) -> Result<()> {
        store.recheck_all()?;
        require(
            store.kind == Kind::Operations
                && store.owner == self.owner
                && shape(&self.directory, self.owner)? == self.shape
                && store.shape == self.shape
                && store.mount == self.mount
                && mount_identity::id(self.directory.as_fd(), true)? == self.mount
                && files::identity(&self.lock.metadata()?) == self.lock_identity
                && store.lock_identity == self.lock_identity,
            "original retirement ledger changed",
        )?;
        enzimos_platform::flock_identity::exclusive(&self.lock)?;
        require(
            store
                .epochs
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                == self.names,
            "original retirement ledger membership changed",
        )?;
        require(
            store.held.len() == self.held.len()
                && store.held.iter().all(|(name, held)| {
                    self.held
                        .get(name)
                        .is_some_and(|(identity, _)| *identity == held.identity)
                }),
            "original retirement ledger held rows changed",
        )?;
        for (id, original) in &self.epochs {
            let current = &store.epochs[id];
            require(
                files::identity(&original.file.metadata()?) == original.identity
                    && current.identity == original.identity
                    && current.body == original.body
                    && json::decode(
                        &files::read_file(
                            &original.file,
                            record::MAX_DOCUMENT,
                            Some(self.owner),
                            true,
                        )?,
                        record::MAX_DOCUMENT,
                    )? == original.body
                    && mount_identity::id(original.file.as_fd(), true)? == self.mount,
                "original retirement ledger record replaced/changed",
            )?;
        }
        if let Some((id, before)) = &self.own {
            let current = &store.epochs[id].body;
            require(
                current["operation"]
                    .as_str()
                    .is_some_and(retirement_operation)
                    && matches!(
                        current["state"].as_str(),
                        Some("planned" | "queued" | "running")
                    )
                    && (before["state"] == "planned" || current["state"] != "planned")
                    && (before["state"] != "running" || current["state"] == "running")
                    && [
                        "request_id",
                        "owner_uid",
                        "operation",
                        "plan",
                        "plan_sha256",
                    ]
                    .iter()
                    .all(|k| current[*k] == before[*k])
                    && current["result"].is_null(),
                "original retirement own job exemption changed",
            )?;
        }
        Ok(())
    }
    /// Return observed data only, after rechecking actual original ledger actors.
    /// Held rows are included only as retirement evidence, so the caller's own
    /// checks still see them; any other held row refuses instead.
    pub(crate) fn records<G: Fn() -> Result<()>>(&self, store: &Store<G>) -> Result<Value> {
        self.recheck(store)?;
        let mut records = self
            .epochs
            .iter()
            .map(|(id, epoch)| (id.clone(), epoch.body.clone()))
            .collect::<BTreeMap<_, _>>();
        for (name, (_, body)) in &self.held {
            let id = quarantine::request_id(name)
                .filter(|id| !records.contains_key(*id))
                .ok_or_else(|| Error("held backend record requires review".into()))?;
            let body = body
                .clone()
                .ok_or_else(|| Error("held backend record requires review".into()))?;
            records.insert(id.to_owned(), body);
        }
        Ok(value!(records))
    }
    pub(crate) fn evidence<G: Fn() -> Result<()>>(&self, store: &Store<G>) -> Result<Value> {
        self.recheck(store)?;
        Ok(
            value!({"directory":self.shape,"mount":self.mount,"lock":self.lock_identity,"epochs":self.epochs.iter().map(|(id,e)| (id.clone(),e.identity)).collect::<BTreeMap<_,_>>(),"held":self.held.iter().map(|(name,(identity,_))| (name.to_string_lossy().into_owned(),*identity)).collect::<BTreeMap<_,_>>(),"own_request":self.own.as_ref().map(|(id,_)| id)}),
        )
    }

    /// Compare a Root target against the actual immutable server-owned request.
    /// This supplies no deletion authority and does not exempt any other row.
    pub(crate) fn require_root_target<G: Fn() -> Result<()>>(
        &self,
        store: &Store<G>,
        filesystem_uuid: &str,
        root_uuid: &str,
        plan_sha256: &str,
    ) -> Result<()> {
        enzimos_policy::identity::uuid(filesystem_uuid)?;
        enzimos_policy::identity::uuid(root_uuid)?;
        enzimos_policy::identity::sha(plan_sha256)?;
        self.recheck(store)?;
        if let Some((_, own)) = &self.own {
            let selection = &own["plan"]["selection"];
            let matched = match own["operation"].as_str() {
                Some("root-retire-prepare") => {
                    selection["root_uuid"] == root_uuid && selection["plan_sha256"] == plan_sha256
                }
                Some("root-retire-stage" | "root-retire-finish") => {
                    selection["id"] == format!("root-{}", root_uuid.replace('-', ""))
                }
                _ => false,
            };
            require(
                matched
                    && own["plan"]["observation"]["filesystem_uuid"] == filesystem_uuid
                    && own["plan"]["observation"]["plan_sha256"] == plan_sha256,
                "original job exemption is for another Root retirement target",
            )?;
        }
        self.recheck(store)
    }
    pub(crate) fn require_unmentioned<G: Fn() -> Result<()>>(
        &self,
        store: &Store<G>,
        generation: &str,
    ) -> Result<()> {
        self.require_unmentioned_inner(store, generation, None)
    }
    pub(crate) fn require_unmentioned_with_conclusions<G: Fn() -> Result<()>>(
        &self,
        store: &Store<G>,
        generation: &str,
        conclusions: &enzimos_policy::recovery_conclusions::Observation<'_>,
    ) -> Result<()> {
        conclusions.recheck()?;
        self.require_unmentioned_inner(store, generation, Some(conclusions))?;
        conclusions.recheck()
    }
    fn require_unmentioned_inner<G: Fn() -> Result<()>>(
        &self,
        store: &Store<G>,
        generation: &str,
        conclusions: Option<&enzimos_policy::recovery_conclusions::Observation<'_>>,
    ) -> Result<()> {
        enzimos_policy::identity::safe_id(generation)?;
        self.recheck(store)?;
        if let Some((_, own)) = &self.own {
            require(
                own["operation"] == "boot-retire"
                    && own["plan"]["selection"]["generation"] == generation,
                "original job exemption is for another generation",
            )?;
        }
        // A held row is judged like any other row only when the independent
        // retirement reader accepts it; otherwise it protects every generation.
        let held = self
            .held
            .values()
            .map(|(_, body)| {
                body.as_ref()
                    .ok_or_else(|| Error("held backend record protects boot generation".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        for body in self.epochs.values().map(|e| &e.body).chain(held) {
            require(
                matches!(
                    body["state"].as_str(),
                    Some("planned" | "completed" | "cancelled")
                ),
                "unfinished backend operation prevents boot retirement",
            )?;
            if body["state"] != "cancelled" {
                require(
                    !enzimos_policy::boot_retirement_plan::backend_mentions(body, generation)?
                        || conclusions
                            .map(|c| c.historical_backend_record(body))
                            .transpose()?
                            .unwrap_or(false),
                    "original backend record protects boot generation",
                )?;
            }
        }
        self.recheck(store)
    }
}
#[cfg(feature = "update-worker")]
impl<G: Fn() -> Result<()>> Store<G> {
    pub(crate) fn reconcile_legacy_tuf(&mut self) -> Result<()> {
        use enzimos_policy::{control_registry, operation, rolling_update, storage_runtime};
        if !self
            .epochs
            .values()
            .any(|entry| legacy_tuf::candidate(&entry.body))
            || rolling_update::source()? != rolling_update::Source::Rolling
        {
            return Ok(());
        }

        let lock = operation::lock_wait(std::time::Duration::from_secs(8))?;
        let guard = storage_runtime::Guard::observe()?;
        let receipts = control_registry::read(
            &guard,
            "update-applies",
            128,
            enzimos_policy::update_apply_record::validate,
        )?;
        for (id, receipt) in receipts {
            let Some(request_id) = id.strip_prefix("api-") else {
                continue;
            };
            if self.epochs.contains_key(request_id) {
                guard.recheck()?;
                lock.recheck()?;
                self.reconcile_legacy_tuf_receipt(
                    request_id,
                    &receipt,
                    &guard.configuration["filesystem_uuid"],
                )?;
            }
        }
        Ok(())
    }

    /// Complete uncertain rolling update jobs whose outcome is now known, since
    /// an uncertain row refuses every boot and Root retirement. Rows stay while
    /// another operation holds the lock.
    pub(crate) fn settle_interrupted_updates(&mut self) -> Result<()> {
        use enzimos_policy::{operation, update_interruption};
        let candidates = self
            .epochs
            .iter()
            .filter(|(_, entry)| interrupted_update::candidate(&entry.body))
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return Ok(());
        }
        let Some(lock) = operation::try_lock()? else {
            return Ok(());
        };
        for id in candidates {
            let observation = &self.epochs[&id].body["plan"]["observation"];
            let Some(settled) = update_interruption::settle_locked(
                &lock,
                &format!("api-{id}"),
                json::string(&observation["boot_id"])?,
                json::string(&observation["source"])?,
            )?
            else {
                continue;
            };
            lock.recheck()?;
            self.settle_interrupted_update(&id, settled)?;
            eprintln!("enzimos-system-backend: interrupted update job {id} ended as {settled:?}");
        }
        Ok(())
    }

    fn settle_interrupted_update(
        &mut self,
        id: &str,
        settled: enzimos_policy::update_interruption::Settled,
    ) -> Result<()> {
        let before = self.epochs[id].body.clone();
        let Some(next) = interrupted_update::resolved(&before, settled)? else {
            return Ok(());
        };
        self.publish_with_transition(id, next, |original, _| {
            require(original == &before, "interrupted update job changed")
        })
    }

    fn reconcile_legacy_tuf_receipt(
        &mut self,
        id: &str,
        receipt: &Value,
        filesystem_uuid: &Value,
    ) -> Result<()> {
        let before = self.epochs[id].body.clone();
        let Some(next) = legacy_tuf::resolved(&before, receipt, filesystem_uuid)? else {
            return Ok(());
        };
        self.publish_with_transition(id, next, |original, _| {
            require(original == &before, "legacy TUF operation changed")
        })
    }

    pub(crate) fn reference_snapshot(&self, exempt: Option<&str>) -> Result<References> {
        self.recheck_all()?;
        require(
            self.kind == Kind::Operations,
            "original operation ledger required",
        )?;
        let own = exempt
            .map(|id| {
                let row = self
                    .epochs
                    .get(id)
                    .ok_or_else(|| Error("original retirement own request missing".into()))?;
                require(
                    row.body["operation"]
                        .as_str()
                        .is_some_and(retirement_operation)
                        && matches!(
                            row.body["state"].as_str(),
                            Some("planned" | "queued" | "running")
                        ),
                    "only original server-owned retirement job may be exempted",
                )?;
                Ok::<_, Error>((id.to_owned(), row.body.clone()))
            })
            .transpose()?;
        let epochs = self
            .epochs
            .iter()
            .filter(|(id, _)| Some(id.as_str()) != exempt)
            .map(|(id, e)| {
                Ok((
                    id.clone(),
                    Epoch {
                        file: e.file.try_clone()?,
                        identity: e.identity,
                        body: e.body.clone(),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let snapshot = References {
            directory: self.directory.try_clone()?,
            shape: self.shape,
            mount: self.mount,
            lock: self.lock.as_file().try_clone()?,
            lock_identity: self.lock_identity,
            owner: self.owner,
            names: self.epochs.keys().cloned().collect(),
            epochs,
            held: self
                .held
                .iter()
                .map(|(name, held)| (name.clone(), (held.identity, held.evidence.clone())))
                .collect(),
            own,
        };
        snapshot.recheck(self)?;
        Ok(snapshot)
    }
}
