// SPDX-License-Identifier: MIT
//! Btrfs identities and creation use retained descriptors, never tool pathnames.
use crate::{identity, operation, storage_runtime};
use enzimos_platform::{Error, Result, require};
use serde_json::{Value, json};
use std::os::fd::{AsRawFd, BorrowedFd};

// Linux btrfs.h: GET_SUBVOL_INFO (504 bytes), VOL_ARGS_V2 (4096 bytes).
const INFO: libc::c_ulong = 0x81f8943c;
const SNAPSHOT: libc::c_ulong = 0x50009417;
const CREATE: libc::c_ulong = 0x50009418;
fn uuid(bytes: &[u8]) -> String {
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            format!(
                "{}{b:02x}",
                if matches!(i, 4 | 6 | 8 | 10) { "-" } else { "" }
            )
        })
        .collect()
}
pub(crate) fn decode_info(bytes: &[u8], path: &str) -> Result<(Value, bool)> {
    require(bytes.len() == 504, "Btrfs subvolume info size")?;
    let number = |offset: usize| {
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_ne_bytes(word)
    };
    let id = number(0);
    require(
        id >= 256 && bytes[296..312].iter().any(|b| *b != 0),
        "Btrfs subvolume identity unavailable",
    )?;
    let parent = if bytes[312..328].iter().all(|b| *b == 0) {
        Value::Null
    } else {
        json!(uuid(&bytes[312..328]))
    };
    Ok((
        json!({"path":path,"id":id,"uuid":uuid(&bytes[296..312]),"parent_uuid":parent}),
        // GET_SUBVOL_INFO copies root-item flags (BTRFS_ROOT_SUBVOL_RDONLY,
        // bit0), not the creation/GETFLAGS BTRFS_SUBVOL_RDONLY bit1.
        // https://github.com/torvalds/linux/blob/master/include/uapi/linux/btrfs_tree.h
        number(288) & 1 != 0,
    ))
}
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
fn read_info(fd: BorrowedFd<'_>, error: &str) -> Result<[u64; 63]> {
    let mut buffer = [0u64; 63];
    // BTRFS_IOC_GET_SUBVOL_INFO can return a positive value on success.
    require(
        // SAFETY: `buffer` is 504 bytes, the size encoded in the Btrfs ioctl number, and `fd` stays
        // open.
        unsafe { libc::ioctl(fd.as_raw_fd(), INFO, buffer.as_mut_ptr()) } >= 0,
        error,
    )?;
    Ok(buffer)
}
/// Subvolume identity of `fd` at `path`, and whether it is read-only.
///
/// # Errors
///
/// Fails when `fd` is not a Btrfs subvolume.
#[allow(
    unsafe_code,
    reason = "Interpret the initialized Btrfs ioctl buffer as bytes."
)]
pub fn observe(fd: BorrowedFd<'_>, path: &str) -> Result<(Value, bool)> {
    let buffer = read_info(fd, "Btrfs subvolume identity unavailable")?;
    // The aligned buffer has the exact UAPI size; decoding does not borrow beyond it.
    decode_info(
        // SAFETY: `buffer` is 504 initialized bytes.
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), 504) },
        path,
    )
}
/// Kernel identity of the containing root, including top-level ID5. Directory
/// inode256 alone does not distinguish different Btrfs subvolumes.
#[allow(
    unsafe_code,
    reason = "Interpret the initialized Btrfs ioctl buffer as bytes."
)]
pub(crate) fn containing_identity(fd: BorrowedFd<'_>) -> Result<Value> {
    let buffer = read_info(fd, "Btrfs containing root identity unavailable")?;
    // SAFETY: `buffer` is 504 initialized bytes.
    decode_containing_info(unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), 504) })
}
pub(crate) fn decode_containing_info(bytes: &[u8]) -> Result<Value> {
    require(bytes.len() == 504, "Btrfs containing info size")?;
    let id = u64::from_ne_bytes(
        bytes[0..8]
            .try_into()
            .map_err(|_| enzimos_platform::Error("value out of range".into()))?,
    );
    let flags = u64::from_ne_bytes(
        bytes[288..296]
            .try_into()
            .map_err(|_| enzimos_platform::Error("value out of range".into()))?,
    );
    let present = bytes[296..312].iter().any(|byte| *byte != 0);
    require(
        (id == 5 || id >= 256) && (id == 5 || present) && flags & !1 == 0,
        "live Btrfs containing root ID/UUID/flags required",
    )?;
    Ok(
        json!({"id":id,"uuid":if present {Some(uuid(&bytes[296..312]))} else {None},
        "parent_uuid":if bytes[312..328].iter().any(|byte| *byte != 0) {Some(uuid(&bytes[312..328]))} else {None},"readonly":flags & 1 != 0}),
    )
}
/// Creation time of the subvolume in seconds.
///
/// # Errors
///
/// Fails when `fd` is not a subvolume or the time is out of range.
pub fn creation_time(fd: BorrowedFd<'_>) -> Result<i64> {
    let buffer = read_info(fd, "Btrfs creation time unavailable")?;
    // btrfs_ioctl_get_subvol_info_args.otime begins at byte 392.
    let seconds =
        i64::try_from(buffer[49]).map_err(|_| Error("Btrfs creation time bound".into()))?;
    require(
        (0..=253402300799).contains(&seconds),
        "Btrfs creation time bound",
    )?;
    Ok(seconds)
}
fn create(
    parent: BorrowedFd<'_>,
    source: Option<BorrowedFd<'_>>,
    name: &str,
    readonly: bool,
) -> Result<()> {
    operation::root_only()?;
    storage_runtime::initial_namespace()?;
    if name != ".snapshots" {
        identity::safe_id(name)?;
    }
    require(
        name.len() <= 255 && (!readonly || source.is_some()),
        "invalid subvolume creation request",
    )?;
    request(parent, source, name, readonly)?;
    sync(parent)
}
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
fn request(
    parent: BorrowedFd<'_>,
    source: Option<BorrowedFd<'_>>,
    name: &str,
    readonly: bool,
) -> Result<()> {
    let mut buffer = [0u64; 512];
    buffer[0] = source.map_or(-1i64, |fd| i64::from(fd.as_raw_fd())) as u64;
    buffer[2] = if readonly { 2 } else { 0 };
    // SAFETY: `buffer` is 4096 initialized bytes, uniquely borrowed here.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), 4096) };
    bytes[56..56 + name.len()].copy_from_slice(name.as_bytes());
    let request = if source.is_some() { SNAPSHOT } else { CREATE };
    // SAFETY: `buffer` is the 4096-byte btrfs_ioctl_vol_args_v2 the request expects, and `parent`
    // stays open.
    if unsafe { libc::ioctl(parent.as_raw_fd(), request, buffer.as_mut_ptr()) } != 0 {
        return Err(Error(
            "new Btrfs subvolume creation refused; retain transaction for review".into(),
        ));
    }
    Ok(())
}
/// Snapshot `source`, which people may have named, as `name` in `parent`. The
/// caller syncs.
pub(crate) fn snapshot_nested(
    parent: BorrowedFd<'_>,
    source: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> Result<()> {
    operation::root_only()?;
    let name = name
        .to_str()
        .filter(|name| name.len() <= 255 && !name.contains('/'))
        .ok_or_else(|| Error("nested subvolume name".into()))?;
    request(parent, Some(source), name, false)
}

const NO_COPY_ON_WRITE: libc::c_long = 0x0080_0000;

#[allow(unsafe_code, reason = "Linux ioctl ABI (FS_IOC_GETFLAGS).")]
fn inode_flags(fd: BorrowedFd<'_>) -> Result<libc::c_long> {
    let mut flags: libc::c_long = 0;
    // SAFETY: the ioctl writes at most one long into `flags`, and `fd` stays open.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    require(result == 0, "file flags unavailable")?;
    Ok(flags)
}
/// Whether the file or folder `fd` has copy-on-write switched off.
///
/// # Errors
///
/// Fails when the flags cannot be read.
pub(crate) fn writes_in_place(fd: BorrowedFd<'_>) -> Result<bool> {
    Ok(inode_flags(fd)? & NO_COPY_ON_WRITE != 0)
}
/// Switch copy-on-write off for files created in the folder `fd`.
///
/// # Errors
///
/// Fails when the flags cannot be changed.
#[allow(unsafe_code, reason = "Linux ioctl ABI (FS_IOC_SETFLAGS).")]
pub(crate) fn write_in_place(fd: BorrowedFd<'_>) -> Result<()> {
    let flags = inode_flags(fd)? | NO_COPY_ON_WRITE;
    // SAFETY: the ioctl reads one integer from `flags`, and `fd` stays open.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) };
    require(result == 0, "copy-on-write could not be switched off")
}
/// Sync the Btrfs filesystem of `fd`.
///
/// # Errors
///
/// Fails when the sync fails.
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
pub fn sync(fd: BorrowedFd<'_>) -> Result<()> {
    require(
        // SAFETY: BTRFS_IOC_SYNC takes no argument, and `fd` stays open.
        unsafe { libc::ioctl(fd.as_raw_fd(), 0x9408 as libc::c_ulong) } == 0,
        "Btrfs filesystem durability uncertain",
    )
}
/// Snapshot `source` as `name` in `parent`, optionally read-only.
///
/// # Errors
///
/// Fails when the name is invalid or the snapshot is refused.
/// Caller must hold the global operation lock and publish its intent first.
pub fn snapshot(
    parent: BorrowedFd<'_>,
    source: BorrowedFd<'_>,
    name: &str,
    readonly: bool,
) -> Result<()> {
    create(parent, Some(source), name, readonly)
}
/// Create an empty subvolume `name` in `parent`.
///
/// # Errors
///
/// Fails when the name is invalid or creation is refused.
/// Caller must hold the global operation lock and publish its intent first.
pub fn new(parent: BorrowedFd<'_>, name: &str) -> Result<()> {
    create(parent, None, name, false)
}

// Linux Btrfs UAPI SPEC_BY_ID selects a subvolume independently of its path.
fn destruction_arguments(id: u64) -> Result<[u64; 512]> {
    require(
        (256..1u64 << 63).contains(&id),
        "refuse top-level or invalid snapshot subvolume",
    )?;
    let mut arguments = [0u64; 512];
    arguments[2] = 1 << 4; // flags: BTRFS_SUBVOL_SPEC_BY_ID
    arguments[7] = id; // union at byte56: subvolid
    Ok(arguments)
}
/// Private primitive: owning snapshot actor must enter durable cleanup first.
pub(crate) fn destroy_readonly_original(
    parent: BorrowedFd<'_>,
    original: BorrowedFd<'_>,
    expected: &Value,
) -> Result<()> {
    destroy_original(parent, original, expected, Some(true))
}
/// Private primitive for a retired writable root. The caller proves it unreferenced first.
pub(crate) fn destroy_writable_original(
    parent: BorrowedFd<'_>,
    original: BorrowedFd<'_>,
    expected: &Value,
) -> Result<()> {
    destroy_original(parent, original, expected, Some(false))
}
/// Private primitive for a retired root's own nested snapshot subvolumes.
pub(crate) fn destroy_nested_original(
    parent: BorrowedFd<'_>,
    original: BorrowedFd<'_>,
    expected: &Value,
) -> Result<()> {
    destroy_original(parent, original, expected, None)
}
#[allow(unsafe_code, reason = "Linux syscall ABI (ioctl).")]
fn destroy_original(
    parent: BorrowedFd<'_>,
    original: BorrowedFd<'_>,
    expected: &Value,
    expect_readonly: Option<bool>,
) -> Result<()> {
    operation::root_only()?;
    storage_runtime::initial_namespace()?;
    let path = expected["path"]
        .as_str()
        .ok_or_else(|| Error("original snapshot path missing".into()))?;
    let (actual, readonly) = observe(original, path)?;
    require(
        expect_readonly.is_none_or(|expected| readonly == expected) && actual == *expected,
        "original subvolume identity changed",
    )?;
    require(
        crate::filesystem::observe(parent)?["filesystem_uuid"]
            == crate::filesystem::observe(original)?["filesystem_uuid"],
        "snapshot deletion crossed filesystem",
    )?;
    let mut arguments = destruction_arguments(enzimos_platform::json::unsigned(&actual["id"])?)?;
    require(
        // SAFETY: `arguments` is the btrfs_ioctl_vol_args_v2 buffer the request expects, and
        // `parent` stays open.
        unsafe {
            libc::ioctl(
                parent.as_raw_fd(),
                0x5000943fu64 as libc::c_ulong,
                arguments.as_mut_ptr(),
            )
        } == 0,
        "original snapshot deletion refused or uncertain; no name fallback/retry",
    )?;
    sync(parent)
}
