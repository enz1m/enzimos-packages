// SPDX-License-Identifier: MIT
//! Keep the local package database stable while capturing the backup.
use crate::{backup_attempt::Attempt, namespaces, operation};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CStr,
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};
type Shape = (u64, u64, u32, u32, u32, u64);
fn shape(file: &File) -> Result<Shape> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0,
        "original package capture directory required",
    )?;
    Ok((
        m.dev(),
        m.ino(),
        m.uid(),
        m.gid(),
        m.mode(),
        mount_identity::id(file.as_fd(), true)?,
    ))
}
#[allow(
    unsafe_code,
    reason = "Linux syscall ABI (__errno_location, close, closedir, fcntl and others)."
)]
pub(crate) fn descriptors(directory: &File) -> Result<BTreeSet<i32>> {
    // procfs fd-directory size changes as descriptors open. Keep its stable
    // inode/owner/mode/mount, with a fresh cursor; ordinary directory scans keep
    // their stricter full metadata guarantee.
    let metadata = directory.metadata()?;
    let owner = enzimos_platform::process_identity::effective_uid();
    require(
        metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "original own-process descriptor directory required",
    )?;
    let shape_proc = |f: &File| -> Result<Shape> {
        let m = f.metadata()?;
        Ok((
            m.dev(),
            m.ino(),
            m.uid(),
            m.gid(),
            m.mode(),
            mount_identity::id(f.as_fd(), true)?,
        ))
    };
    let expected = shape_proc(directory)?;
    // SAFETY: `libc::statfs` is a plain C struct, for which all-zero bytes are a valid value.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    require(
        // SAFETY: `fs` is a writable `libc::statfs` and `directory` keeps the descriptor open.
        unsafe { libc::fstatfs(directory.as_raw_fd(), &mut fs) } == 0 && fs.f_type == 0x9fa0,
        "actual procfs descriptor inventory required",
    )?;
    // SAFETY: The name is a NUL-terminated literal and `directory` keeps the descriptor open.
    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `raw` was just returned by openat and is owned by nothing else.
    let cursor = unsafe { File::from_raw_fd(raw) };
    require(
        shape_proc(&cursor)? == expected,
        "procfs descriptor inventory changed",
    )?;
    let raw = cursor.into_raw_fd();
    // SAFETY: `raw` came from `into_raw_fd`, so ownership passes to the DIR stream on success.
    let pointer = unsafe { libc::fdopendir(raw) };
    if pointer.is_null() {
        // SAFETY: fdopendir failed, so `raw` is still owned here and closed exactly once.
        unsafe { libc::close(raw) };
        return Err(std::io::Error::last_os_error().into());
    }
    struct Cursor(*mut libc::DIR);
    impl Drop for Cursor {
        #[allow(unsafe_code, reason = "Linux syscall ABI (closedir).")]
        fn drop(&mut self) {
            // SAFETY: The pointer came from a successful fdopendir and is closed only by this drop.
            unsafe { libc::closedir(self.0) };
        }
    }
    let cursor = Cursor(pointer);
    let mut names = Vec::new();
    let mut complete = false;
    for _ in 0..4099 {
        // SAFETY: errno is thread-local and always writable.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `cursor.0` is a live DIR stream owned by `cursor`.
        let entry = unsafe { libc::readdir(cursor.0) };
        if entry.is_null() {
            require(
                // SAFETY: errno is thread-local and always readable.
                unsafe { *libc::__errno_location() } == 0,
                "procfs descriptor enumeration failed",
            )?;
            complete = true;
            break;
        }
        // SAFETY: readdir returned a non-null entry whose `d_name` is NUL-terminated and valid
        // until the next readdir.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        require(names.len() < 4096, "procfs descriptor inventory bound")?;
        let text = std::str::from_utf8(name)
            .map_err(|_| Error("package descriptor inventory encoding".into()))?;
        let fd = text
            .parse::<i32>()
            .map_err(|_| Error("package descriptor inventory number".into()))?;
        require(
            (0..1_048_576).contains(&fd) && fd.to_string() == text,
            "canonical package descriptor inventory required",
        )?;
        names.push(fd);
    }
    require(
        complete && shape_proc(directory)? == expected,
        "procfs descriptor inventory incomplete or changed",
    )?;
    drop(cursor);
    Ok(names
        .into_iter()
        // SAFETY: F_GETFL takes no pointers; it only probes whether the number is open.
        .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFL) } >= 0)
        .collect())
}
/// Before-call regular-file identities, rather than reusable descriptor numbers.
pub(crate) struct DescriptorSnapshot(BTreeMap<i32, (i32, files::FileIdentity)>);
impl DescriptorSnapshot {
    #[allow(unsafe_code, reason = "Linux syscall ABI (fcntl).")]
    pub(crate) fn capture(directory: &File) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for fd in descriptors(directory)? {
            // SAFETY: F_DUPFD_CLOEXEC takes no pointers and only duplicates a descriptor of this
            // process.
            let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 64) };
            if raw < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EBADF) {
                    continue;
                }
                return Err(error.into());
            }
            // SAFETY: `raw` is a fresh F_DUPFD_CLOEXEC duplicate owned by nothing else.
            let held = unsafe { File::from_raw_fd(raw) };
            let metadata = held.metadata()?;
            let flags = enzimos_platform::files::status_flags(&held);
            require(flags >= 0, "original descriptor flags unavailable")?;
            if metadata.is_file() {
                entries.insert(fd, (flags & libc::O_ACCMODE, files::identity(&metadata)));
            }
        }
        Ok(Self(entries))
    }
    pub(crate) fn existed(&self, fd: i32, file: &File, access: i32) -> Result<bool> {
        let epoch = files::identity(&file.metadata()?);
        // Conservatively exclude an earlier alias of the same inode even if
        // its mutable timestamps changed. An unrelated reused number is new.
        Ok(self
            .0
            .get(&fd)
            .is_some_and(|(flags, old)| *flags == access && old.0 == epoch.0 && old.1 == epoch.1))
    }
}
fn package_row(name: &str, version: &str) -> Result<()> {
    require(
        !name.is_empty()
            && name.len() <= 128
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
            && !version.is_empty()
            && version.len() <= 256
            && version.bytes().all(|b| b.is_ascii_graphic()),
        "installed package name or version cannot form an inventory line",
    )
}
pub(crate) struct Capture<'a, 'g> {
    attempt: &'a Attempt<'g>,
    operation: &'a files::Lock,

    directory: File,
    directory_shape: Shape,
    lock: crate::pacman_lock::PacmanLock,
    lock_epoch: files::FileIdentity,
}
impl<'a, 'g> Capture<'a, 'g> {
    pub(crate) fn acquire(
        attempt: &'a Attempt<'g>,
        operation_lock: &'a files::Lock,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Self> {
        operation::root_only()?;
        namespaces::initial()?;
        authorize()?;
        attempt.evidence()?;
        attempt.require_lock(operation_lock)?;
        operation_lock.recheck()?;
        let directory = files::directory(Path::new("/var/lib/pacman"), Some(0))?;
        let directory_shape = shape(&directory)?;

        let lock = crate::pacman_lock::PacmanLock::acquire()?;
        let lock_epoch = lock.record_backup()?;
        let this = Self {
            attempt,
            operation: operation_lock,
            directory,
            directory_shape,
            lock,
            lock_epoch,
        };
        this.recheck()?;
        authorize()?;
        this.recheck()?;
        Ok(this)
    }
    pub(crate) fn require_original(&self, attempt: &Attempt<'_>, lock: &files::Lock) -> Result<()> {
        require(
            self.attempt.same_actor(attempt) && std::ptr::eq(self.operation, lock),
            "package barrier requires original running attempt and operation lock",
        )?;
        self.recheck()
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        namespaces::initial()?;
        self.attempt.evidence()?;
        self.operation.recheck()?;
        self.lock.recheck()?;
        let named = files::directory(Path::new("/var/lib/pacman"), Some(0))?;
        let lock = files::open_relative(&self.directory, Path::new("db.lck"))?;
        require(
            shape(&named)? == self.directory_shape
                && shape(&self.directory)? == self.directory_shape
                && files::identity(&lock.metadata()?) == self.lock_epoch
                && mount_identity::id(lock.as_fd(), true)? == self.directory_shape.5,
            "original package capture database or lock changed",
        )
    }

    pub(crate) fn installed_packages(&self) -> Result<BTreeMap<String, String>> {
        self.recheck()?;
        let local = files::directory_relative(&self.directory, Path::new("local"), Some(0))?;
        let packages = inventory(&local)?;
        self.recheck()?;
        Ok(packages)
    }

    pub(crate) fn evidence(&self) -> Result<Value> {
        self.recheck()?;
        Ok(
            value!({"kind":"pacman-database-lock","database":self.directory_shape,"lock":self.lock_epoch,"lock_bytes_sha256":json::sha256(&[]),"package_changes":false}),
        )
    }

    pub(crate) fn close(mut self) -> Result<()> {
        self.recheck()?;
        self.lock.close()?;
        self.attempt.evidence()?;
        self.operation.recheck()
    }
}

fn inventory(local: &File) -> Result<BTreeMap<String, String>> {
    let mut packages = BTreeMap::new();
    let mut bytes = 0;
    for item in files::directory_names(local, 16385)? {
        if item == "ALPM_DB_VERSION" {
            continue;
        }
        let directory = files::directory_relative(local, Path::new(&item), Some(0))?;
        let desc = files::open_relative(&directory, Path::new("desc"))?;
        let body = files::read_file(&desc, 512 * 1024, Some(0), false)?;
        let (name, version) = package_identity(Path::new(&item), &body)?;
        bytes += name.len() + version.len() + 2;
        require(
            packages.len() < 16384
                && bytes <= 256 * 1024
                && packages
                    .insert(name.to_owned(), version.to_owned())
                    .is_none(),
            "installed package inventory bound or duplicate",
        )?;
    }
    require(!packages.is_empty(), "installed package inventory empty")?;
    Ok(packages)
}

fn package_identity<'a>(directory: &Path, body: &'a [u8]) -> Result<(&'a str, &'a str)> {
    let fields = enzimos_platform::alpm_sections::parse(body)?;
    let single = |key| match fields.get(key).map(Vec::as_slice) {
        Some([value]) => Ok(*value),
        _ => Err(Error(
            "missing or ambiguous installed package identity".into(),
        )),
    };
    let name = single("%NAME%")?;
    let version = single("%VERSION%")?;
    package_row(name, version)?;
    require(
        directory.to_str() == Some(&format!("{name}-{version}")),
        "installed package directory differs from record",
    )?;
    Ok((name, version))
}

#[test]
fn inventory_checks_the_full_package_identity_including_epoch() {
    let body = b"%NAME%\nexample-app\n\n%VERSION%\n2:1.0-3\n";
    assert_eq!(
        package_identity(Path::new("example-app-2:1.0-3"), body).unwrap(),
        ("example-app", "2:1.0-3")
    );
    assert!(package_identity(Path::new("example-app-1.0-3"), body).is_err());
}
