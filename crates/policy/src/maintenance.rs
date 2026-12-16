// SPDX-License-Identifier: MIT
//! Fixed maintenance commands against the retained configured Root description.
//! Only pre-entry lock contention creates debt; a failed entered command does not.
use crate::{
    deferred::{self, Admission},
    operation,
    settings_command::Command,
    storage_runtime::Guard,
};
use enzimos_platform::{Result, process, require};
use serde_json::{Value, json as value};
use std::{
    os::fd::{AsFd, BorrowedFd},
    time::Duration,
};
type Steps = &'static [&'static [&'static str]];
/// Data chunks below these fill levels are rewritten into fuller ones, so their
/// space returns to the unallocated pool that metadata and live updates need.
/// The lower level first: nearly empty chunks are cheap to move.
const BALANCE: Steps = &[
    &["balance", "start", "-dusage=10", "@fd-dir:0"],
    &["balance", "start", "-dusage=30", "@fd-dir:0"],
];
/// A bounded pass for an update that would otherwise be refused.
const QUICK_BALANCE: Steps = &[
    &["balance", "start", "-dusage=0", "@fd-dir:0"],
    &["balance", "start", "-dusage=20,limit=8", "@fd-dir:0"],
];
fn command(action: &str) -> Result<(&'static str, Steps)> {
    match action {
        "scrub" => Ok(("/usr/bin/btrfs", &[&["scrub", "start", "-B", "@fd-dir:0"]])),
        "trim" => Ok(("/usr/bin/fstrim", &[&["--verbose", "@fd-dir:0"]])),
        "balance" => Ok(("/usr/bin/btrfs", BALANCE)),
        _ => Err(enzimos_platform::Error(
            "unknown maintenance operation".into(),
        )),
    }
}
/// Run maintenance `action` against the configured root, or defer it while the lock is busy.
///
/// # Errors
///
/// Fails for unknown actions or when the command fails.
pub fn maintain(action: &str) -> Result<Value> {
    let (program, steps) = command(action)?;
    operation::root_only()?;
    crate::namespaces::initial()?;
    // Observe the configured Root before contention admission, matching the
    // legacy contract and refusing debt for a foreign or unobservable filesystem.
    let guard = Guard::observe()?;
    let admission = deferred::admit(action)?;
    let lock = match admission {
        Admission::Deferred(_) => {
            return Ok(
                value!({"status":"deferred","action":action,"reason":"operation-lock-busy","owed_after_reboot":true}),
            );
        }
        Admission::Entered(lock) => lock,
    };
    guard.recheck()?;
    lock.recheck()?;
    let root = guard.root_descriptor()?;
    let flags = enzimos_platform::files::status_flags(&root);
    require(
        flags >= 0 && flags & libc::O_PATH == 0,
        "actual maintenance Root descriptor status required",
    )?;
    let image = Command::open(program)?;
    let original = image.evidence()?;
    let mut boundary = || {
        operation::root_only()?;
        crate::namespaces::initial()?;
        guard.recheck()?;
        lock.recheck()?;
        require(
            enzimos_platform::files::status_flags(&root) == flags && image.evidence()? == original,
            "maintenance original Root/image status changed; no replay",
        )
    };
    for args in steps {
        boundary()?;
        let output = process::run_pinned_with_checkpoint(
            program,
            image.descriptor()?,
            args,
            &[],
            Duration::from_secs(86400),
            1024 * 1024,
            &[root.as_fd()],
            &mut boundary,
        )?;
        boundary()?;
        require(
            output.status.code() == Some(0),
            "maintenance failed or uncertain; no automatic retry/debt",
        )?;
    }
    Ok(value!({"status":"completed","action":action}))
}
/// Return partly used data chunks to the unallocated pool with a short, bounded
/// balance of the Root behind `root`. The caller holds the operation lock.
///
/// # Errors
///
/// Fails when the balance cannot run or exits unsuccessfully.
pub(crate) fn quick_balance(root: BorrowedFd<'_>) -> Result<()> {
    let image = Command::open("/usr/bin/btrfs")?;
    let original = image.evidence()?;
    let mut boundary = || {
        require(
            image.evidence()? == original,
            "maintenance image changed; no replay",
        )
    };
    for args in QUICK_BALANCE {
        let output = process::run_pinned_with_checkpoint(
            "/usr/bin/btrfs",
            image.descriptor()?,
            args,
            &[],
            Duration::from_secs(600),
            1024 * 1024,
            &[root],
            &mut boundary,
        )?;
        require(output.status.code() == Some(0), "Btrfs balance failed")?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn balance_moves_only_partly_used_data_chunks() {
        for steps in [command("balance").unwrap().1, QUICK_BALANCE] {
            assert!(steps.iter().all(|args| {
                args[..2] == ["balance", "start"]
                    && args[2].starts_with("-dusage=")
                    && args[3] == "@fd-dir:0"
                    && args.len() == 4
            }));
        }
        assert!(command("defragment").is_err());
    }
}
