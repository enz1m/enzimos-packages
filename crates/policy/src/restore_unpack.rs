// SPDX-License-Identifier: MIT
//! Unpacks one backed-up file or folder with only the person's rights.
//!
//! The data isn't trusted. Everything is written below one new hidden folder:
//! each entry is created by its single name inside a folder this process made
//! and still holds open, so no name, link or order of entries leads outside.
use enzimos_platform::{Error, Result, home_path, require};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, OsStr},
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::Path,
};

pub(crate) const DISK_FULL: &str = "restore-disk-full";
pub(crate) const DAMAGED: &str = "restore-damaged";
/// The data ended before the item was complete; the sender knows why.
pub(crate) const CUT_SHORT: &str = "restore-cut-short";
pub(crate) const WRITE_FAILED: &str = "restore-write-failed";

const BLOCK: usize = 512;
/// Longest extended header (names, link targets and attributes).
const EXTENDED: u64 = 4 * 1024 * 1024;
/// Folders inside folders; a path in a backup can't be deeper.
const DEPTH: usize = 2048;
/// Free space left alone, and what one item may need beside its content.
const RESERVE: u64 = 64 * 1024 * 1024;
const ITEM_OVERHEAD: u64 = 4096;
/// The item inside the hidden folder until it is complete.
const ITEM: &CStr = c"item";

fn damaged<T>(detail: &str) -> Result<T> {
    Err(Error(format!("{DAMAGED}: {detail}")))
}
fn write_error(error: &std::io::Error) -> Error {
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => Error(format!("{DISK_FULL}: {error}")),
        // Every entry is created in a folder made here, so only a repeated one exists.
        Some(libc::EEXIST) => Error(format!("{DAMAGED}: repeated entry")),
        _ => Error(format!("{WRITE_FAILED}: {error}")),
    }
}
fn written(result: libc::c_int) -> Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(write_error(&std::io::Error::last_os_error()))
    }
}
fn c_name(name: &[u8]) -> Result<CString> {
    if !home_path::name(name) {
        return damaged("entry name");
    }
    CString::new(name).or_else(|_| damaged("entry name"))
}
#[allow(unsafe_code, reason = "Linux syscall ABI (openat).")]
fn open_at(parent: &File, name: &CStr, flags: libc::c_int) -> std::io::Result<File> {
    // SAFETY: `name` is NUL-terminated and `parent` keeps its descriptor open.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by openat and is owned by nothing else.
    Ok(unsafe { File::from_raw_fd(fd) })
}
#[allow(unsafe_code, reason = "Linux syscall ABI (mkdirat).")]
fn make_folder(parent: &File, name: &CStr) -> Result<File> {
    // SAFETY: `name` is NUL-terminated and `parent` keeps its descriptor open.
    written(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) })?;
    open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|e| write_error(&e))
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Time {
    pub seconds: i64,
    pub nanoseconds: i64,
}
impl Time {
    fn pair(self) -> [libc::timespec; 2] {
        [libc::timespec {
            tv_sec: self.seconds,
            tv_nsec: self.nanoseconds,
        }; 2]
    }
}
#[allow(unsafe_code, reason = "Linux syscall ABI (futimens).")]
fn set_time(file: &File, time: Time) -> Result<()> {
    // SAFETY: The two timespec values outlive the call and `file` keeps its descriptor open.
    written(unsafe { libc::futimens(file.as_raw_fd(), time.pair().as_ptr()) })
}
/// Only the ordinary permission bits; never setuid, setgid or sticky.
#[allow(unsafe_code, reason = "Linux syscall ABI (fchmod).")]
fn set_mode(file: &File, mode: u32) -> Result<()> {
    // SAFETY: fchmod takes no pointers and `file` keeps its descriptor open.
    written(unsafe { libc::fchmod(file.as_raw_fd(), mode & 0o777) })
}

/// What the backup's own listing says about the selected item.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Item {
    pub folder: bool,
    /// Path of the item in the backup, without the leading `/`.
    pub path: Vec<u8>,
    pub bytes: u64,
    /// Files, folders and links, the item itself included.
    pub entries: u64,
    pub mode: u32,
    pub time: Time,
    /// Sockets, pipes and devices, which arrive as empty files.
    pub left_out: BTreeSet<String>,
}

/// The folder a restored item goes to.
pub(crate) struct Place {
    directory: File,
    /// Relative to the home folder; empty for the home folder itself.
    pub folder: Vec<u8>,
}
impl Place {
    /// `folder` inside `home`, or `home` itself when it is gone or refuses new files.
    #[allow(unsafe_code, reason = "Linux syscall ABI (faccessat).")]
    pub(crate) fn find(home: &Path, folder: &[u8]) -> Result<Self> {
        let open = |path: &Path| -> std::io::Result<File> {
            let directory = File::open(path)?;
            // SAFETY: The name is a NUL-terminated literal and `directory` stays open.
            let writable = unsafe {
                libc::faccessat(
                    directory.as_raw_fd(),
                    c".".as_ptr(),
                    libc::W_OK | libc::X_OK,
                    0,
                )
            } == 0;
            if writable {
                Ok(directory)
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
        if let Ok(directory) = open(&home.join(OsStr::from_bytes(folder))) {
            return Ok(Self {
                directory,
                folder: folder.into(),
            });
        }
        Ok(Self {
            directory: open(home).map_err(|e| write_error(&e))?,
            folder: Vec::new(),
        })
    }
    /// Refuse an item that can't fit.
    #[allow(unsafe_code, reason = "Linux syscall ABI (fstatvfs).")]
    pub(crate) fn require_space(&self, item: &Item) -> Result<()> {
        // SAFETY: `libc::statvfs` is a plain C struct, for which all-zero bytes are a valid value.
        let mut space: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `space` is writable and `directory` keeps its descriptor open.
        written(unsafe { libc::fstatvfs(self.directory.as_raw_fd(), &mut space) })?;
        let needed = item
            .entries
            .saturating_mul(ITEM_OVERHEAD)
            .saturating_add(item.bytes)
            .saturating_add(RESERVE);
        require(
            space.f_bavail.saturating_mul(space.f_frsize) >= needed,
            DISK_FULL,
        )
    }
    /// The first free name for the item, for display: [`Stage::publish`] decides.
    #[allow(unsafe_code, reason = "Linux syscall ABI (fstatat).")]
    pub(crate) fn free_name(&self, name: &[u8], folder: bool) -> Result<Vec<u8>> {
        for attempt in 0..ATTEMPTS {
            let candidate = candidate(name, folder, attempt);
            let c = c_name(&candidate)?;
            // SAFETY: `libc::stat` is a plain C struct, for which all-zero bytes are a valid value.
            let mut status: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `c` is NUL-terminated, `status` is writable and `directory` stays open.
            let taken = unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    c.as_ptr(),
                    &mut status,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0;
            if !taken {
                return Ok(candidate);
            }
        }
        Err(Error(format!("{WRITE_FAILED}: no free name")))
    }
    /// Remove what an interrupted restore left behind.
    pub(crate) fn clear(&self, stage: &str) -> Result<()> {
        remove(&self.directory, &c_name(stage.as_bytes())?).map_err(|e| write_error(&e))
    }
}
const ATTEMPTS: u32 = 1000;
/// `Trip`, `Trip (restored)`, `Trip (restored 2)`, …; a file keeps its extension.
fn candidate(name: &[u8], folder: bool, attempt: u32) -> Vec<u8> {
    let addition = match attempt {
        0 => return name.into(),
        1 => " (restored)".to_owned(),
        n => format!(" (restored {n})"),
    };
    let split = name
        .iter()
        .rposition(|b| *b == b'.')
        .filter(|dot| {
            let extension = &name[dot + 1..];
            !folder
                && name[..*dot].iter().any(|b| *b != b'.')
                && (1..=16).contains(&extension.len())
                && extension.iter().all(u8::is_ascii_alphanumeric)
        })
        .unwrap_or(name.len());
    let (stem, extension) = name.split_at(split);
    let mut cut = stem.len().min(255 - extension.len() - addition.len());
    while cut < stem.len() && cut > 0 && stem[cut] & 0xC0 == 0x80 {
        cut -= 1;
    }
    [&stem[..cut], addition.as_bytes(), extension].concat()
}

/// The hidden folder that holds an item until it is complete.
pub(crate) struct Stage<'a> {
    place: &'a Place,
    name: CString,
    directory: File,
}
impl<'a> Stage<'a> {
    pub(crate) fn create(place: &'a Place, name: &str) -> Result<Self> {
        let name = c_name(name.as_bytes())?;
        Ok(Self {
            directory: make_folder(&place.directory, &name)?,
            place,
            name,
        })
    }
    /// Unpack `data` completely; `progress` gets the bytes and entries so far.
    pub(crate) fn unpack(
        &self,
        item: &Item,
        data: &mut dyn Read,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> Result<()> {
        if item.folder {
            unpack_folder(&self.directory, item, data, progress)
        } else {
            let mut content = Content {
                bytes: 0,
                entries: 1,
                item,
                progress,
            };
            let mut file = create_file(&self.directory, ITEM)?;
            content.copy(data, &mut file, item.bytes)?;
            require_end(data)?;
            set_mode(&file, item.mode)?;
            set_time(&file, item.time)
        }
    }
    /// Make the item durable, so its real name never shows incomplete data.
    #[allow(unsafe_code, reason = "Linux syscall ABI (syncfs).")]
    pub(crate) fn settle(&self) -> Result<()> {
        // SAFETY: syncfs takes no pointers and `directory` keeps its descriptor open.
        written(unsafe { libc::syncfs(self.directory.as_raw_fd()) })
    }
    /// Give the complete item its real name, or the next free one. Nothing is
    /// ever replaced. Returns the name.
    #[allow(unsafe_code, reason = "Linux syscall ABI (renameat2, unlinkat).")]
    pub(crate) fn publish(&self, item: &Item, name: &[u8]) -> Result<Vec<u8>> {
        for attempt in 0..ATTEMPTS {
            let candidate = candidate(name, item.folder, attempt);
            let target = c_name(&candidate)?;
            let root = if item.folder {
                Some(
                    open_at(&self.directory, ITEM, libc::O_RDONLY | libc::O_DIRECTORY)
                        .map_err(|e| write_error(&e))?,
                )
            } else {
                None
            };
            // SAFETY: Both names are NUL-terminated and both directories stay open.
            let renamed = unsafe {
                libc::renameat2(
                    self.directory.as_raw_fd(),
                    ITEM.as_ptr(),
                    self.place.directory.as_raw_fd(),
                    target.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if renamed != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err(write_error(&error));
            }
            // From here on the item is restored. A read-only folder can't be
            // renamed, so its own permissions come last.
            if let Some(root) = root {
                let _ = set_mode(&root, item.mode);
            }
            // SAFETY: `name` is NUL-terminated and the directory stays open.
            unsafe {
                libc::unlinkat(
                    self.place.directory.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::AT_REMOVEDIR,
                );
            }
            let _ = self.place.directory.sync_all();
            return Ok(candidate);
        }
        Err(Error(format!("{WRITE_FAILED}: no free name")))
    }
    /// Remove an item that won't be completed.
    pub(crate) fn discard(&self) -> Result<()> {
        remove(&self.place.directory, &self.name).map_err(|e| write_error(&e))
    }
}
fn create_file(parent: &File, name: &CStr) -> Result<File> {
    open_at(parent, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        .map_err(|e| write_error(&e))
}
/// Remove `name` and everything in it without following links.
#[allow(unsafe_code, reason = "Linux syscall ABI (fchmodat, unlinkat).")]
fn remove(parent: &File, name: &CStr) -> std::io::Result<()> {
    let unlink = |flags| {
        // SAFETY: `name` is NUL-terminated and `parent` keeps its descriptor open.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    match unlink(0) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EISDIR) => (),
        other => return other,
    }
    // A restored folder may already have permissions that refuse changes in it.
    // SAFETY: `name` is NUL-terminated and `parent` keeps its descriptor open.
    unsafe { libc::fchmodat(parent.as_raw_fd(), name.as_ptr(), 0o700, 0) };
    let folder = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", folder.as_raw_fd()))? {
        let entry = CString::new(entry?.file_name().into_vec())?;
        remove(&folder, &entry)?;
    }
    unlink(libc::AT_REMOVEDIR)
}

/// Counts what was written against what the listing promised.
struct Content<'a> {
    bytes: u64,
    entries: u64,
    item: &'a Item,
    progress: &'a mut dyn FnMut(u64, u64) -> Result<()>,
}
impl Content<'_> {
    fn entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.item.entries {
            return damaged("more entries than listed");
        }
        (self.progress)(self.bytes, self.entries)
    }
    fn copy(&mut self, data: &mut dyn Read, file: &mut File, size: u64) -> Result<()> {
        if size > self.item.bytes - self.bytes {
            return damaged("more data than listed");
        }
        let mut buffer = vec![0u8; 256 * 1024];
        let mut left = size;
        while left > 0 {
            let part = buffer
                .len()
                .min(usize::try_from(left).unwrap_or(usize::MAX));
            let read = read_some(data, &mut buffer[..part])?;
            require(read > 0, CUT_SHORT)?;
            file.write_all(&buffer[..read])
                .map_err(|e| write_error(&e))?;
            left -= read as u64;
            self.bytes += read as u64;
            (self.progress)(self.bytes, self.entries)?;
        }
        Ok(())
    }
}
fn read_some(data: &mut dyn Read, buffer: &mut [u8]) -> Result<usize> {
    loop {
        match data.read(buffer) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(e) => return Err(Error(format!("{CUT_SHORT}: {e}"))),
            Ok(n) => return Ok(n),
        }
    }
}
fn read_exact(data: &mut dyn Read, buffer: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = read_some(data, &mut buffer[filled..])?;
        require(read > 0, CUT_SHORT)?;
        filled += read;
    }
    Ok(())
}
fn require_end(data: &mut dyn Read) -> Result<()> {
    if read_some(data, &mut [0; 1])? == 0 {
        Ok(())
    } else {
        damaged("data after the end")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    Link,
}
struct Entry {
    kind: Kind,
    path: Vec<u8>,
    link: Vec<u8>,
    size: u64,
    mode: u32,
    time: Time,
}
/// One NUL- or space-terminated octal field.
fn octal(field: &[u8]) -> Result<u64> {
    let text = field
        .split(|b| matches!(b, 0 | b' '))
        .find(|part| !part.is_empty())
        .unwrap_or(b"0");
    std::str::from_utf8(text)
        .ok()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| u64::from_str_radix(text, 8).ok())
        .map_or_else(|| damaged("number field"), Ok)
}
fn until_nul(field: &[u8]) -> &[u8] {
    field.split(|b| *b == 0).next().unwrap_or_default()
}
/// `1741064767.123456789`, possibly negative.
fn pax_time(value: &str) -> Option<Time> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let seconds = whole.parse::<i64>().ok()?;
    if fraction.len() > 32 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanoseconds = format!("{fraction:0<9}").get(..9)?.parse::<i64>().ok()?;
    if whole.starts_with('-') && nanoseconds > 0 {
        return Some(Time {
            seconds: seconds.checked_sub(1)?,
            nanoseconds: 1_000_000_000 - nanoseconds,
        });
    }
    Some(Time {
        seconds,
        nanoseconds,
    })
}
#[derive(Default)]
struct Extended {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    time: Option<Time>,
}
impl Extended {
    /// `<length> <key>=<value>\n` records; other keys are of no use here.
    fn parse(mut records: &[u8]) -> Option<Self> {
        let mut this = Self::default();
        while !records.is_empty() {
            let space = records.iter().take(12).position(|b| *b == b' ')?;
            let length = std::str::from_utf8(&records[..space])
                .ok()?
                .parse::<usize>()
                .ok()?;
            let record = records.get(space + 1..length)?.strip_suffix(b"\n")?;
            records = &records[length..];
            let equals = record.iter().position(|b| *b == b'=')?;
            let value = &record[equals + 1..];
            let text = || std::str::from_utf8(value).ok();
            match &record[..equals] {
                b"path" => this.path = Some(value.into()),
                b"linkpath" => this.link = Some(value.into()),
                b"size" => this.size = Some(text()?.parse().ok()?),
                b"mtime" => this.time = Some(pax_time(text()?)?),
                _ => (),
            }
        }
        Some(this)
    }
}
/// The next entry, or `None` at the archive's end.
fn next_entry(data: &mut dyn Read) -> Result<Option<Entry>> {
    let mut extended = Extended::default();
    let mut described = false;
    loop {
        let mut header = [0u8; BLOCK];
        read_exact(data, &mut header)?;
        if header == [0; BLOCK] {
            read_exact(data, &mut header)?;
            return if header == [0; BLOCK] && !described {
                Ok(None)
            } else {
                damaged("archive end")
            };
        }
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(at, b)| u64::from(if (148..156).contains(&at) { b' ' } else { *b }))
            .sum();
        if octal(&header[148..156])? != sum || &header[257..262] != b"ustar" {
            return damaged("entry header");
        }
        let size = octal(&header[124..136])?;
        let kind = match header[156] {
            b'x' if !described && size <= EXTENDED => {
                let mut records = vec![0; size as usize];
                read_exact(data, &mut records)?;
                skip_padding(data, size)?;
                extended = match Extended::parse(&records) {
                    Some(extended) => extended,
                    None => return damaged("extended header"),
                };
                described = true;
                continue;
            }
            b'0' | 0 => Kind::File,
            b'5' => Kind::Folder,
            b'2' => Kind::Link,
            // Hard links, devices and pipes have no place in a home backup.
            _ => return damaged("entry type"),
        };
        let prefix = until_nul(&header[345..500]);
        let name = until_nul(&header[..100]);
        let path = extended.path.unwrap_or_else(|| {
            if prefix.is_empty() {
                name.into()
            } else {
                [prefix, b"/", name].concat()
            }
        });
        return Ok(Some(Entry {
            kind,
            path,
            link: extended
                .link
                .unwrap_or_else(|| until_nul(&header[157..257]).into()),
            size: extended.size.unwrap_or(size),
            mode: octal(&header[100..108])? as u32,
            time: match extended.time {
                Some(time) => time,
                None => Time {
                    seconds: octal(&header[136..148])? as i64,
                    nanoseconds: 0,
                },
            },
        }));
    }
}
fn skip_padding(data: &mut dyn Read, size: u64) -> Result<()> {
    let padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
    read_exact(data, &mut [0; BLOCK][..padding as usize])
}

/// A folder whose entries are still arriving.
struct Open {
    name: Vec<u8>,
    file: File,
    mode: u32,
    time: Time,
}
/// A complete folder gets its own date and permissions.
fn close(folder: &Open) -> Result<()> {
    set_time(&folder.file, folder.time)?;
    set_mode(&folder.file, folder.mode)
}
#[allow(unsafe_code, reason = "Linux syscall ABI (symlinkat, utimensat).")]
fn unpack_folder(
    stage: &File,
    item: &Item,
    data: &mut dyn Read,
    progress: &mut dyn FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    let root = make_folder(stage, ITEM)?;
    let mut content = Content {
        bytes: 0,
        entries: 1,
        item,
        progress,
    };
    // An archive lists a folder before its entries and finishes it before the
    // next one, so an entry's parent is always one of the open folders.
    let mut open: Vec<Open> = Vec::new();
    while let Some(entry) = next_entry(data)? {
        let Some(path) = entry
            .path
            .strip_prefix(item.path.as_slice())
            .and_then(|path| path.strip_prefix(b"/"))
        else {
            return damaged("entry outside the folder");
        };
        let path = match entry.kind {
            Kind::Folder => path.strip_suffix(b"/").unwrap_or(path),
            _ => path,
        };
        let mut parts = path.split(|b| *b == b'/').collect::<Vec<_>>();
        let name = parts.pop().unwrap_or_default();
        let c = c_name(name)?;
        if parts.len() > open.len()
            || parts.len() >= DEPTH
            || parts
                .iter()
                .zip(&open)
                .any(|(part, open)| open.name != *part)
        {
            return damaged("entry outside its folder");
        }
        while open.len() > parts.len() {
            if let Some(folder) = open.pop() {
                close(&folder)?;
            }
        }
        if entry.kind != Kind::File && entry.size != 0 {
            return damaged("folder or link with data");
        }
        if entry.kind == Kind::File
            && entry.size == 0
            && item
                .left_out
                .contains(String::from_utf8_lossy(&entry.path).as_ref())
        {
            continue;
        }
        content.entry()?;
        let parent = open.last().map_or(&root, |folder| &folder.file);
        match entry.kind {
            Kind::File => {
                let mut file = create_file(parent, &c)?;
                content.copy(data, &mut file, entry.size)?;
                skip_padding(data, entry.size)?;
                set_mode(&file, entry.mode)?;
                set_time(&file, entry.time)?;
            }
            Kind::Folder => {
                let file = make_folder(parent, &c)?;
                open.push(Open {
                    name: name.into(),
                    file,
                    mode: entry.mode,
                    time: entry.time,
                });
            }
            Kind::Link => {
                let Some(target) = CString::new(entry.link)
                    .ok()
                    .filter(|target| !target.is_empty())
                else {
                    return damaged("link target");
                };
                // SAFETY: Both strings are NUL-terminated and `parent` stays open.
                written(unsafe {
                    libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), c.as_ptr())
                })?;
                // SAFETY: `c` is NUL-terminated, the times outlive the call, `parent` stays open.
                written(unsafe {
                    libc::utimensat(
                        parent.as_raw_fd(),
                        c.as_ptr(),
                        entry.time.pair().as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                })?;
            }
        }
    }
    require_end(data)?;
    while let Some(folder) = open.pop() {
        close(&folder)?;
    }
    if content.entries != item.entries || content.bytes != item.bytes {
        return damaged("fewer entries than listed");
    }
    set_time(&root, item.time)
}

#[cfg(test)]
#[path = "restore_unpack_tests.rs"]
mod tests;
