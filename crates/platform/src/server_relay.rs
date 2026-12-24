// SPDX-License-Identifier: MIT
//! The backup relay for one remote workflow to a paired enzimOS Server.
//!
//! Restic children have no network. Root creates a private directory with a
//! listening Unix socket and starts Server Link's relay as `nobody` with that
//! socket, the server's certificate authority and the device identity as
//! inherited descriptors. The relay forwards only Restic's REST requests to
//! this computer's repository on the server, over TLS pinned to that
//! authority. Each Restic child sees the directory at `/backup-remote`.
use crate::remote_restic::{Endpoint, RELAY_SOCKET};
use crate::{Error, Result, files, require};
use std::{
    ffi::CString,
    fs::File,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            net::UnixListener,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
};
/// Server Link, from the `enzimos-server-link` package.
pub const EXECUTABLE: &str = "/usr/bin/enzimos-server-link";
/// Root-only parent of each workflow's relay directory.
const PARENT: &str = "/run/enzimos-backup-relay";
/// The unprivileged account the relay runs as.
const NOBODY: libc::uid_t = 65534;
/// The relay's descriptors: listening socket, authority, identity.
const DESCRIPTORS: [i32; 3] = [3, 4, 5];
/// A PEM document passed to the relay is at most this large.
pub const PEM_LIMIT: usize = 16 * 1024;
/// Whether `text` is printable PEM within [`PEM_LIMIT`] holding at least one
/// certificate and, with `key`, a private key.
pub fn pem(text: &[u8], key: bool) -> bool {
    let Ok(text) = std::str::from_utf8(text) else {
        return false;
    };
    (1..=PEM_LIMIT).contains(&text.len())
        && text.contains("-----BEGIN CERTIFICATE-----")
        && text.contains("-----END CERTIFICATE-----")
        && (!key || (text.contains("PRIVATE KEY-----") && text.matches("-----BEGIN").count() >= 2))
        && text
            .bytes()
            .all(|b| b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b))
}
fn parent() -> Result<File> {
    match std::fs::DirBuilder::new().mode(0o700).create(PARENT) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let dir = files::directory(Path::new(PARENT), Some(0))?;
    let m = dir.metadata()?;
    require(
        m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o700,
        "Root-only backup relay directory",
    )?;
    Ok(dir)
}
/// A running relay and its socket directory, removed when dropped.
pub(crate) struct Relay {
    path: PathBuf,
    path_c: CString,
    epoch: files::FileIdentity,
    directory: File,
    child: Mutex<Child>,
}
impl Relay {
    /// Start the relay for `endpoint`.
    ///
    /// # Errors
    /// No relay executable, a malformed authority or identity, or a failure
    /// to create the socket or start the relay.
    #[allow(
        unsafe_code,
        reason = "Linux syscall ABI (close_range, dup2, prctl, setgroups, setresgid, setresuid)."
    )]
    pub(crate) fn start(endpoint: &Endpoint, ca_pem: &[u8], identity: &[u8]) -> Result<Self> {
        let (host, port, repository) = endpoint
            .relay()
            .ok_or_else(|| Error("server endpoint required".into()))?;
        require(
            pem(ca_pem, false),
            "remote-share-invalid: the server's certificate authority is malformed",
        )?;
        require(
            pem(identity, true),
            "remote-share-secret-refused: the device identity is malformed",
        )?;
        let executable = File::open(EXECUTABLE)
            .map_err(|_| Error("remote-share-unavailable: Server Link is not installed".into()))?;
        let m = executable.metadata()?;
        require(
            m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "Root-owned Server Link executable",
        )?;
        let _parent = parent()?;
        let path = Path::new(PARENT).join(files::random_hex(16)?);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let cleanup = |path: &Path| {
            let _ = std::fs::remove_file(path.join(RELAY_SOCKET));
            let _ = std::fs::remove_dir(path);
        };
        let started = (|| {
            let listener = UnixListener::bind(path.join(RELAY_SOCKET))?;
            let directory = files::directory(&path, Some(0))?;
            let epoch = files::identity(&directory.metadata()?);
            let ca = crate::memfile::sealed("server-ca", ca_pem)?;
            let identity = crate::memfile::sealed("device-identity", identity)?;
            let sources = [listener.as_raw_fd(), ca.as_raw_fd(), identity.as_raw_fd()];
            let creator = std::process::id() as libc::pid_t;
            let mut command = Command::new(EXECUTABLE);
            command
                .args(["relay", host, &port.to_string(), repository])
                .env_clear()
                .env("PATH", "/usr/bin")
                .env("LANG", "C.UTF-8")
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit());
            // SAFETY: The closure runs between fork and exec and uses only
            // async-signal-safe system calls on values copied before fork.
            unsafe {
                command.pre_exec(move || {
                    let fail = || Err(std::io::Error::last_os_error());
                    // Move the sources above the targets first so no target
                    // overwrites a source still to be placed.
                    let mut high = [0; 3];
                    for (slot, source) in high.iter_mut().zip(sources) {
                        *slot = libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 64);
                        if *slot < 0 {
                            return fail();
                        }
                    }
                    for (source, target) in high.into_iter().zip(DESCRIPTORS) {
                        if libc::dup2(source, target) < 0 {
                            return fail();
                        }
                    }
                    if libc::syscall(libc::SYS_close_range, 6u32, u32::MAX, 0u32) != 0
                        || libc::setgroups(0, std::ptr::null()) != 0
                        || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
                        || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
                        || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    {
                        return fail();
                    }
                    // Changing the user clears the parent-death signal, so it
                    // is set only now; a creator already gone ends the relay.
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                        || libc::getppid() != creator
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                    }
                    Ok(())
                });
            }
            let child = command.spawn()?;
            drop((listener, ca, identity, executable));
            Ok::<_, Error>((directory, epoch, child))
        })();
        let (directory, epoch, child) = match started {
            Ok(found) => found,
            Err(error) => {
                cleanup(&path);
                return Err(error);
            }
        };
        let path_c = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| Error("relay path encoding".into()))?;
        Ok(Self {
            path,
            path_c,
            epoch,
            directory,
            child: Mutex::new(child),
        })
    }
    /// The relay is still running and its directory is the one created.
    ///
    /// # Errors
    /// The relay ended or the directory changed.
    pub(crate) fn recheck(&self) -> Result<()> {
        let running = self
            .child
            .lock()
            .map_err(|_| Error("backup relay lock".into()))?
            .try_wait()?
            .is_none();
        require(
            running,
            "remote-share-unavailable: the backup relay to the server stopped",
        )?;
        let named = files::directory(&self.path, Some(0))?;
        require(
            files::identity(&named.metadata()?) == self.epoch
                && files::identity(&self.directory.metadata()?) == self.epoch,
            "original backup relay directory changed",
        )
    }
    /// Bind the relay directory over `target` (the child's `/backup-remote`).
    ///
    /// # Safety
    /// Only from a pre_exec child that has already entered its own private
    /// mount namespace; no allocation happens here.
    #[allow(unsafe_code, reason = "Linux syscall ABI (mount, open, close).")]
    pub(crate) unsafe fn bind_child(&self) -> std::io::Result<()> {
        // SAFETY: Both paths are NUL-terminated and outlive the call.
        if unsafe {
            libc::mount(
                self.path_c.as_ptr(),
                c"/backup-remote".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: As above.
        if unsafe {
            libc::mount(
                std::ptr::null(),
                c"/backup-remote".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: The path is a NUL-terminated C string literal.
        let root = unsafe {
            libc::open(
                c"/backup-remote".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if root < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `root` was just opened.
        let same = unsafe { crate::backup_mount_child::exact(root, self.epoch, None) };
        // SAFETY: `root` is owned here and closed exactly once.
        unsafe { libc::close(root) };
        if same {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        if let Ok(child) = self.child.get_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(self.path.join(RELAY_SOCKET));
        let _ = std::fs::remove_dir(&self.path);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_certificate_and_key_documents_reach_the_relay() {
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";
        assert!(pem(cert.as_bytes(), false));
        assert!(!pem(cert.as_bytes(), true));
        assert!(pem(format!("{cert}{key}").as_bytes(), true));
        assert!(!pem(b"", false));
        assert!(!pem(format!("{cert}\0").as_bytes(), false));
        assert!(!pem("x".repeat(PEM_LIMIT + 1).as_bytes(), false));
    }
}
