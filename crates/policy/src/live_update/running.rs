// SPDX-License-Identifier: MIT
//! Keep the running kernel's module and firmware lookup on the immutable predecessor.
use crate::storage_runtime;
use enzimos_platform::{Error, Result, files, require};
use std::{
    ffi::CString,
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

const INPUTS: [&str; 2] = ["usr/lib/modules", "usr/lib/firmware"];

#[allow(
    unsafe_code,
    reason = "Bind retained Btrfs directories at the running kernel lookup paths."
)]
fn bind(source: &File, target: &str) -> Result<()> {
    let source = CString::new(format!("/proc/self/fd/{}", source.as_raw_fd()))
        .map_err(|_| Error("running kernel descriptor path".into()))?;
    let target = CString::new(target).map_err(|_| Error("running kernel lookup path".into()))?;
    // SAFETY: Both strings are NUL-terminated. The source descriptor stays open.
    let bound = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    require(
        bound == 0,
        "could not retain the running kernel lookup tree",
    )?;
    for flags in [
        libc::MS_PRIVATE,
        libc::MS_REMOUNT
            | libc::MS_BIND
            | libc::MS_RDONLY
            | libc::MS_NODEV
            | libc::MS_NOSUID
            | libc::MS_NOEXEC,
    ] {
        // SAFETY: The target string stays live and the selected flags need no data.
        let changed = unsafe {
            libc::mount(
                std::ptr::null(),
                target.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        };
        require(
            changed == 0,
            "could not protect the running kernel lookup tree",
        )?;
    }
    Ok(())
}

pub(super) fn hold(snapshot: &File, lock: &files::Lock) -> Result<()> {
    storage_runtime::initial_namespace()?;
    let release = crate::namespaces::kernel_release()?;
    files::directory_relative(
        snapshot,
        Path::new(&format!("usr/lib/modules/{release}")),
        Some(0),
    )?;
    for input in INPUTS {
        lock.recheck()?;
        let source = files::directory_relative(snapshot, Path::new(input), Some(0))?;
        let target = format!("/{input}");
        require(
            !storage_runtime::rows()?
                .iter()
                .any(|row| row.target == target),
            "running kernel lookup already uses a separate mount",
        )?;
        bind(&source, &target)?;
        check(input, &source)?;
    }
    Ok(())
}

fn check(input: &str, source: &File) -> Result<()> {
    let retained = source.metadata()?;
    let visible = std::fs::metadata(format!("/proc/1/root/{input}"))?;
    require(
        (retained.dev(), retained.ino()) == (visible.dev(), visible.ino()),
        "running kernel lookup differs from its retained snapshot",
    )
}

/// Stop retaining the running kernel's view when the live trees did not change.
#[allow(unsafe_code, reason = "Detach the retained bind mounts.")]
pub(super) fn release(snapshot: &File) -> Result<()> {
    storage_runtime::initial_namespace()?;
    for input in INPUTS {
        let target = format!("/{input}");
        if !storage_runtime::rows()?
            .iter()
            .any(|row| row.target == target)
        {
            continue;
        }
        let source = files::directory_relative(snapshot, Path::new(input), Some(0))?;
        check(input, &source)?;
        let path = CString::new(target.as_str())
            .map_err(|_| Error("running kernel lookup path".into()))?;
        // SAFETY: The target string is NUL-terminated and stays live.
        let detached = unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
        require(detached == 0, "could not release the running kernel view")?;
        require(
            !storage_runtime::rows()?
                .iter()
                .any(|row| row.target == target),
            "running kernel view is still retained",
        )?;
    }
    Ok(())
}

pub(super) fn verify_writer(snapshot: &File) -> Result<()> {
    for input in INPUTS {
        let saved = files::directory_relative(snapshot, Path::new(input), Some(0))?;
        check(input, &saved)?;
        let original = files::directory(Path::new("/").join(input).as_path(), Some(0))?;
        require(
            (saved.metadata()?.dev(), saved.metadata()?.ino())
                != (original.metadata()?.dev(), original.metadata()?.ino()),
            "package writer sees the retained kernel lookup tree",
        )?;
    }
    Ok(())
}
