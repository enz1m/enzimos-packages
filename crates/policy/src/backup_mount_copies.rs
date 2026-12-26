// SPDX-License-Identifier: MIT
//! Copies of the backup mount that other mount namespaces kept.
//!
//! An app sandbox binds every directory of `/` into its own namespace. Such a
//! bind is not below the backup area's peer group, so the normal unmount never
//! reaches it and the drive would stay in use until the app closes. Only mounts
//! at the fixed target whose open directory is the named filesystem's top level
//! are detached; the target is never looked up again after that check.
use enzimos_platform::{Error, Result, mountinfo, require};
use std::{
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    time::Duration,
};
const TARGET: &str = "/backup-repository";
/// A path lookup in a sandbox can hang on a file system that program serves.
const ENTER_LIMIT: Duration = Duration::from_secs(2);

fn copied(rows: &[mountinfo::Row]) -> bool {
    // The last row at the target is the visible one.
    rows.iter()
        .rfind(|row| row.target == TARGET)
        .is_some_and(|row| row.filesystem == "btrfs" && row.root == "/")
}
/// Detach every copy of filesystem `uuid`. The caller has already unmounted its
/// own mount, so nothing in this namespace is touched. Namespaces that end
/// meanwhile are skipped; the caller observes whether the filesystem closed.
pub(crate) fn release(uuid: &str) -> Result<()> {
    crate::storage_runtime::initial_namespace()?;
    let own = std::fs::metadata("/proc/self/ns/mnt")?;
    let mut seen = std::collections::BTreeSet::from([(own.dev(), own.ino())]);
    for entry in std::fs::read_dir("/proc")?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let process = Path::new("/proc").join(pid.to_string());
        let Ok(namespace) = File::open(process.join("ns/mnt")) else {
            continue;
        };
        let identity = namespace.metadata()?;
        if !seen.insert((identity.dev(), identity.ino())) {
            continue;
        }
        let rows = std::fs::read_to_string(process.join("mountinfo"))
            .map_err(Error::from)
            .and_then(|body| mountinfo::parse(&body));
        if !rows.is_ok_and(|rows| copied(&rows)) {
            continue;
        }
        // A copy that cannot be detached is reported once, by the caller.
        if enter(namespace, uuid).is_ok() {
            eprintln!("enzimos-backup: released the drive from a running app ({pid})");
        }
    }
    Ok(())
}
/// Only a thread of its own can join another mount namespace; it ends there.
fn enter(namespace: File, uuid: &str) -> Result<()> {
    let (done, result) = std::sync::mpsc::channel();
    let uuid = uuid.to_owned();
    std::thread::Builder::new()
        .name("backup-release".into())
        .spawn(move || {
            let _ = done.send(detach(&namespace, &uuid));
        })?;
    result
        .recv_timeout(ENTER_LIMIT)
        .map_err(|_| Error("app namespace did not answer".into()))?
}
#[allow(
    unsafe_code,
    reason = "Linux syscall ABI (unshare, setns, open, fchdir, umount2)."
)]
fn detach(namespace: &File, uuid: &str) -> Result<()> {
    require(
        // SAFETY: Neither call takes a pointer and `namespace` stays open. The
        // unshared working directory and the namespace belong to this thread.
        unsafe {
            libc::unshare(libc::CLONE_FS) == 0
                && libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) == 0
        },
        "app namespace cannot be joined",
    )?;
    // SAFETY: The path is a NUL-terminated literal.
    let raw = unsafe {
        libc::open(
            c"/backup-repository".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    require(raw >= 0, "copied backup mount cannot be opened")?;
    // SAFETY: `raw` was just returned by open and is owned by nothing else.
    let root = unsafe { File::from_raw_fd(raw) };
    require(
        crate::filesystem::observe(root.as_fd())?["filesystem_uuid"] == uuid,
        "another filesystem is mounted there",
    )?;
    require(
        // SAFETY: `root` stays open and the path is a NUL-terminated literal.
        // The kernel refuses "." unless it is the root of a mount.
        unsafe {
            libc::fchdir(root.as_raw_fd()) == 0
                && libc::umount2(c".".as_ptr(), libc::MNT_DETACH) == 0
        },
        "copied backup mount cannot be detached",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_visible_top_level_at_the_backup_target_is_a_copy() {
        let rows = |body: &str| mountinfo::parse(body).unwrap();
        let drive = "9 1 0:50 / /backup-repository rw - btrfs /dev/sdb rw\n";
        assert!(copied(&rows(drive)));
        assert!(!copied(&rows(
            "9 1 0:50 / /run/media/drive rw - btrfs /dev/sdb rw"
        )));
        assert!(!copied(&rows(
            "9 1 0:30 /@/backup-repository /backup-repository rw - btrfs /dev/sda rw"
        )));
        assert!(!copied(&rows(&format!(
            "{drive}10 9 0:60 / /backup-repository rw - tmpfs tmpfs rw"
        ))));
    }
}
