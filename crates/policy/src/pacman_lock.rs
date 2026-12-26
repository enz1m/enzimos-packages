// SPDX-License-Identifier: MIT
//! Exclusive package-manager admission. Cleanup can unlink only our held inode.
use enzimos_platform::{Result, files, mount_identity, require};
use std::{
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};
pub(crate) struct PacmanLock {
    parent: File,
    file: Option<File>,
    mount: u64,
    owner: u32,
    retain_on_drop: bool,
    reconcile: bool,
}
const LIMIT: usize = 8 * 1024 * 1024;
/// Names the lock the last backup took, so that a backup stopped at any point can be
/// told apart from another package manager.
const BACKUP: &str = "backup-package-lock.json";
/// Record the lock file a backup just took.
pub(crate) fn record_backup(lock: files::FileIdentity) -> Result<()> {
    files::atomic_bounded(
        &Path::new(crate::operation::CONTROL).join(BACKUP),
        &enzimos_platform::json::canonical(&serde_json::json!({"schema": 1, "lock": lock}))?,
        0o600,
        Some(0),
        true,
        LIMIT,
    )
}
/// A recorded file identity without its device number, which changes between boots.
fn identity_across_boots(identity: &serde_json::Value) -> Option<&[serde_json::Value]> {
    identity
        .as_array()
        .filter(|fields| fields.len() == 11)?
        .get(1..)
}
impl PacmanLock {
    pub(crate) fn acquire() -> Result<Self> {
        crate::storage_runtime::initial_namespace()?;
        Self::under(Path::new("/var/lib/pacman"), 0)
    }
    // A crash between acquiring db.lck and writing a receipt must not
    // leave an unidentifiable lock. Publish an exclusive hard link to a
    // durable private inode. Only reconciliation and the keyring refresh use it,
    // always under the operation lock. Never infer ownership from a lock's age or mode.
    pub(crate) fn reconcile(lock: &files::Lock) -> Result<Self> {
        crate::storage_runtime::initial_namespace()?;
        lock.recheck()?;
        Self::retire_backup(lock)?;
        Self::recover(lock)?;
        Self::linked(Path::new("/var/lib/pacman"), 0, true)?
            .ok_or_else(|| enzimos_platform::Error("missing reconciliation lock".into()))
    }

    pub(crate) fn retire_reconcile(lock: &files::Lock) -> Result<()> {
        crate::storage_runtime::initial_namespace()?;
        lock.recheck()?;
        Self::retire_backup(lock)?;
        Self::recover(lock)?;
        Self::linked(Path::new("/var/lib/pacman"), 0, false)?;
        Ok(())
    }

    /// Remove the lock of a backup that was interrupted while it read the packages. The
    /// caller holds the operation lock, as every backup does, so that backup is gone. Only
    /// the very lock file that backup recorded is removed: in its own note, or in its
    /// capture receipt when it ran before there was a note.
    pub(crate) fn retire_backup(lock: &files::Lock) -> Result<()> {
        lock.recheck()?;
        let control = Path::new(crate::operation::CONTROL);
        Self::retire_recorded(Path::new("/var/lib/pacman"), control, 0)
    }

    #[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
    fn retire_recorded(path: &Path, control: &Path, owner: u32) -> Result<()> {
        let parent = files::directory(path, Some(owner))?;
        let name = format!("/proc/self/fd/{}/db.lck", parent.as_raw_fd());
        let held = match std::fs::symlink_metadata(name) {
            Ok(m) => serde_json::json!(files::identity(&m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let held = identity_across_boots(&held);
        let read = |file: &Path| {
            files::read(file, LIMIT, Some(owner), true)
                .and_then(|bytes| enzimos_platform::json::decode(&bytes, LIMIT))
                .unwrap_or_default()
        };
        let ours = |lock: &serde_json::Value| held.is_some() && identity_across_boots(lock) == held;
        let recorded = ours(&read(&control.join(BACKUP))["lock"])
            || std::fs::read_dir(control.join("backup-source-captures"))
                .into_iter()
                .flatten()
                .flatten()
                .any(|receipt| ours(&read(&receipt.path())["package_capture"]["lock"]));
        if recorded {
            require(
                // SAFETY: The name is a NUL-terminated literal and `parent` keeps the descriptor
                // open.
                unsafe { libc::unlinkat(parent.as_raw_fd(), c"db.lck".as_ptr(), 0) } == 0,
                "interrupted backup's package lock removal failed",
            )?;
            parent.sync_all()?;
            eprintln!("enzimos-backup: released the package lock of an interrupted backup");
        }
        Ok(())
    }

    /// Finish what an interrupted refresh of the trusted keys left, with or without its
    /// lock. While it is repaired Pacman cannot start.
    fn recover(lock: &files::Lock) -> Result<()> {
        if !crate::authority_publish::interrupted() {
            return Ok(());
        }
        let link_count = |name: &str| match std::fs::symlink_metadata(name) {
            Ok(m) => Ok(m.nlink()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        };
        let ours = link_count("/var/lib/pacman/.enzimos-reconcile")? == 2;
        if !ours && link_count("/var/lib/pacman/db.lck")? != 0 {
            return Ok(()); // Someone else's lock: the caller refuses it.
        }
        let mut keys_touched = false;
        let repaired = (|| {
            let mut held = Self::linked(Path::new("/var/lib/pacman"), 0, true)?
                .ok_or_else(|| enzimos_platform::Error("missing reconciliation lock".into()))?;
            let result = crate::authority_publish::recover_locked(lock, &mut held);
            keys_touched = held.retain_on_drop;
            result?;
            held.close()
        })();
        match repaired {
            Err(error) if keys_touched => Err(error),
            // No key was touched. The record still refuses package changes, and other
            // work, such as making room, stays possible.
            Err(error) => {
                eprintln!("trusted package keys not repaired yet: {}", error.0);
                Ok(())
            }
            done => done,
        }
    }

    fn linked(path: &Path, owner: u32, acquire: bool) -> Result<Option<Self>> {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = files::directory(path, Some(owner))?;
        let base = format!("/proc/self/fd/{}", parent.as_raw_fd());
        let anchor = Path::new(&base).join(".enzimos-reconcile");
        let target = Path::new(&base).join("db.lck");
        let file = match File::options()
            .read(true)
            .write(true)
            .create(acquire)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&anchor)
        {
            Ok(file) => file,
            Err(e) if !acquire && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.uid() == owner
                && m.mode() & 0o7777 == 0o600
                && m.len() == 0
                && matches!(m.nlink(), 1 | 2),
            "invalid reconciliation lock",
        )?;
        if m.nlink() == 2 {
            let named = std::fs::symlink_metadata(&target)?;
            require(
                files::identity(&named) == files::identity(&m),
                "unrelated package lock",
            )?;
            std::fs::remove_file(&target)?;
            parent.sync_all()?;
        }
        if !acquire {
            return Ok(None);
        }
        file.sync_all()?;
        parent.sync_all()?;
        std::fs::hard_link(&anchor, &target)?;
        let this = Self {
            mount: mount_identity::id(file.as_fd(), true)?,
            parent,
            file: Some(file),
            owner,
            retain_on_drop: false,
            reconcile: true,
        };
        this.parent.sync_all()?;
        this.recheck()?;
        Ok(Some(this))
    }

    #[allow(unsafe_code, reason = "Linux syscall ABI (fchmod, openat).")]
    fn under(path: &Path, owner: u32) -> Result<Self> {
        require(
            enzimos_platform::process_identity::effective_uid() == owner,
            "package lock owner mismatch",
        )?;
        let parent = files::directory(path, Some(owner))?;
        // SAFETY: The name is a NUL-terminated literal and `parent` keeps the descriptor open.
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c"db.lck".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        require(
            raw >= 0,
            "pacman already running or its lock cannot be created",
        )?;
        // SAFETY: `raw` was just returned by openat and is owned by nothing else.
        let file = unsafe { File::from_raw_fd(raw) };
        require(
            // SAFETY: fchmod takes no pointers and `file` keeps the descriptor open.
            unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == 0,
            "package lock mode uncertain",
        )?;
        file.sync_all()?;
        parent.sync_all()?;
        let this = Self {
            mount: mount_identity::id(file.as_fd(), true)?,
            parent,
            file: Some(file),
            owner,
            retain_on_drop: false,
            reconcile: false,
        };
        this.recheck()?;
        Ok(this)
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| enzimos_platform::Error("package lock already released".into()))?;
        let m = file.metadata()?;
        let named = files::open_relative(&self.parent, Path::new("db.lck"))?;
        require(
            m.is_file()
                && m.uid() == self.owner
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == if self.reconcile { 2 } else { 1 }
                && m.len() == 0
                && files::identity(&named.metadata()?) == files::identity(&m)
                && mount_identity::id(named.as_fd(), true)? == self.mount
                && mount_identity::id(file.as_fd(), true)? == self.mount,
            "package lock identity changed",
        )
    }
    /// Once the caller changes something, an interruption leaves the lock present
    /// until the next holder of the operation lock has recovered.
    pub(crate) fn retain_on_failure(&mut self) -> Result<()> {
        self.recheck()?;
        self.retain_on_drop = true;
        Ok(())
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
    pub(crate) fn close(&mut self) -> Result<()> {
        if self.file.is_none() {
            return Ok(());
        }
        self.recheck()?;
        require(
            // SAFETY: The name is a NUL-terminated literal and `self.parent` keeps the descriptor
            // open.
            unsafe { libc::unlinkat(self.parent.as_raw_fd(), c"db.lck".as_ptr(), 0) } == 0,
            "owned package lock removal failed",
        )?;
        self.parent.sync_all()?;
        self.file.take();
        Ok(())
    }
}
impl Drop for PacmanLock {
    fn drop(&mut self) {
        if !self.retain_on_drop {
            let _ = self.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_reconciliation_retires_only_its_own_link() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let owner = enzimos_platform::process_identity::effective_uid();
        let path = dir.path();
        let db = path.join("db.lck");
        let mut held = PacmanLock::linked(path, owner, true).unwrap().unwrap();
        held.retain_on_failure().unwrap();
        drop(held);
        assert!(db.exists());
        PacmanLock::linked(path, owner, false).unwrap();
        assert!(!db.exists());
        let other = PacmanLock::under(path, owner).unwrap();
        PacmanLock::linked(path, owner, false).unwrap();
        assert!(PacmanLock::linked(path, owner, true).is_err());
        other.recheck().unwrap();
        drop(other);
        drop(PacmanLock::linked(path, owner, true).unwrap());
        assert!(!db.exists());
    }

    #[test]
    fn only_the_lock_a_backup_recorded_is_retired() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let owner = enzimos_platform::process_identity::effective_uid();
        let (path, db) = (dir.path(), dir.path().join("db.lck"));
        let captures = path.join("backup-source-captures");
        std::fs::create_dir(&captures).unwrap();
        std::fs::set_permissions(&captures, PermissionsExt::from_mode(0o700)).unwrap();
        let receipt = captures.join("one.json");
        for record in [&receipt, &path.join(BACKUP)] {
            std::fs::write(&db, b"").unwrap();
            let mut lock = serde_json::json!(files::identity(&std::fs::metadata(&db).unwrap()));
            lock[0] = serde_json::json!(0); // The device of an earlier boot.
            let mut other = lock.clone();
            other[6] = serde_json::json!(1); // Another file that reused the inode.
            for (lock, kept) in [(other, true), (lock, false)] {
                let value = serde_json::json!({"lock": lock, "package_capture": {"lock": lock}});
                std::fs::write(record, value.to_string()).unwrap();
                PacmanLock::retire_recorded(path, path, owner).unwrap();
                assert_eq!(db.exists(), kept);
            }
        }
    }
}
