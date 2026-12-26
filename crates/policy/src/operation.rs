// SPDX-License-Identifier: MIT
//! The global policy operation lock, Root checks and fixed command queries.
use enzimos_platform::{Result, files, require};
use std::path::Path;
/// Directory of persistent policy state.
pub const STATE: &str = "/var/lib/enzimos";
/// Directory of the control storage mount.
pub const CONTROL: &str = "/var/lib/enzimos-control";
/// Error returned when another operation holds the lock.
pub const BUSY: &str = "service-busy";
/// Error returned while Pacman runs outside an operation.
pub const PACKAGES_BUSY: &str = "another package manager is running";
/// Require the effective UID to be Root.
///
/// # Errors
///
/// Fails for any other UID.
pub fn root_only() -> Result<()> {
    require(
        enzimos_platform::process_identity::effective_uid() == 0,
        "root authorization required",
    )
}
/// Take the operation lock without waiting.
///
/// # Errors
///
/// Fails with [`BUSY`] when another process holds it, or as [`try_lock`] does.
pub fn lock() -> Result<files::Lock> {
    try_lock()?.ok_or_else(|| enzimos_platform::Error(BUSY.into()))
}
/// Wait a bounded time for other boot-time policy work to release the lock.
///
/// # Errors
///
/// Fails with [`BUSY`] when the lock is still held after `timeout`, or as [`try_lock`] does.
pub fn lock_wait(timeout: std::time::Duration) -> Result<files::Lock> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(lock) = try_lock()? {
            return Ok(lock);
        }
        require(std::time::Instant::now() < deadline, BUSY)?;
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}
/// Take the operation lock, or `None` when another process holds it.
///
/// # Errors
///
/// Fails when the lock file is unsafe or an unfinished operation needs review first.
pub fn try_lock() -> Result<Option<files::Lock>> {
    let lock = raw_lock()?;
    if let Some(lock) = &lock {
        crate::live_update::external_writer_idle(lock)?;
        if !crate::live_update::enabled()? {
            crate::update_apply_pending::entry()?;
        }
        crate::signed_entry::enable::pending_entry()?;
    }
    Ok(lock)
}

pub(crate) fn lock_for_live_update() -> Result<files::Lock> {
    raw_lock()?.ok_or_else(|| enzimos_platform::Error(BUSY.into()))
}

/// Reacquire after the writer's namespace handoff while it still owns Pacman's lock.
/// Independent contenders may briefly acquire and release the policy lock on refusal.
pub(crate) fn lock_for_live_publication() -> Result<files::Lock> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(lock) = raw_lock()? {
            return Ok(lock);
        }
        require(std::time::Instant::now() < deadline, BUSY)?;
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn raw_lock() -> Result<Option<files::Lock>> {
    root_only()?;
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    files::Lock::try_acquire(&directory.join("operation.lock"), 0)
}
pub(crate) fn lock_graphical_recovery() -> Result<files::Lock> {
    root_only()?;
    require(
        crate::graphical_recovery::requested()?,
        "graphical recovery boot required",
    )?;
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    files::Lock::try_acquire(&directory.join("operation.lock"), 0)?
        .ok_or_else(|| enzimos_platform::Error(BUSY.into()))
}
/// Whether another process holds the operation lock; a probe that never
/// keeps it and skips the pending-entry checks of [`try_lock`].
///
/// # Errors
///
/// Fails when the lock file is unsafe or cannot be probed.
pub fn busy() -> Result<bool> {
    root_only()?;
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    Ok(files::Lock::try_acquire(&directory.join("operation.lock"), 0)?.is_none())
}
/// The operation lock for `secure-boot abandon` only: it skips the refusal of
/// an unfinished owner boot enablement (which it exists to end) and the update
/// apply review, so neither pending state can lock the other out.
///
/// # Errors
///
/// Fails when the lock file is unsafe or cannot be taken.
pub fn lock_for_enable_abandon() -> Result<files::Lock> {
    root_only()?;
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    files::Lock::try_acquire(&directory.join("operation.lock"), 0)?
        .ok_or_else(|| enzimos_platform::Error(BUSY.into()))
}
/// Independent recovery uses its genuine mounted plan guard for pending work.
pub(crate) fn independent_lock(plan: &serde_json::Value) -> Result<files::Lock> {
    root_only()?;
    crate::recovery_bootstrap::quiet()?;
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    let lock = files::Lock::try_acquire(&directory.join("operation.lock"), 0)?
        .ok_or_else(|| enzimos_platform::Error(BUSY.into()))?;
    crate::update_apply_pending::independent_entry(plan)?;
    crate::signed_entry::enable::pending_entry()?;
    lock.recheck()?;
    Ok(lock)
}
/// Kernel boot ID.
///
/// # Errors
///
/// Fails when it cannot be read or is malformed.
pub fn boot_id() -> Result<String> {
    let bytes = files::read_kernel(Path::new("/proc/sys/kernel/random/boot_id"), 64)?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| enzimos_platform::Error("boot identity encoding".into()))?
        .trim();
    Ok(crate::identity::uuid(s)?.into())
}
/// Bound update probes independently of the speed of the underlying storage.
pub(crate) fn update_query(program: &str, args: &[&str], bound: usize) -> Result<Vec<u8>> {
    use enzimos_platform::process;
    use std::time::Duration;
    let output = process::run_with_inactivity(
        program,
        args,
        Duration::from_secs(3600),
        Duration::from_secs(300),
        bound,
    )?;
    require(output.status.success(), &process::refusal(program, &output))?;
    Ok(output.stdout)
}

/// Run a fixed program and return its stdout when it exits with one of `codes`.
///
/// # Errors
///
/// Fails when the program is refused, exceeds its bounds, or exits with another code.
pub fn query(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
    bound: usize,
    codes: &[i32],
) -> Result<Vec<u8>> {
    let result = enzimos_platform::process::run(program, args, &[], timeout, bound)?;
    if !result.status.code().is_some_and(|c| codes.contains(&c)) {
        return Err(enzimos_platform::Error(format!(
            "fixed command refused: {}",
            enzimos_platform::process::refusal(program, &result)
        )));
    }
    Ok(result.stdout)
}
