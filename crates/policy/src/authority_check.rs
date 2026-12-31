// SPDX-License-Identifier: MIT
//! Read-only authority review operates on private copies of the mounted ring.
use crate::{authority_build, authority_mount, operation, package_keys, transition_idle};
use enzimos_platform::{Result, files};
use serde_json::{Value, json as value};
use std::path::Path;
/// Check the package authority against the installed keyring while `_lock` is held.
///
/// # Errors
///
/// Fails when a build or comparison step fails.
pub fn check_locked(_lock: &files::Lock) -> Result<Value> {
    operation::root_only()?;
    if !package_keys::managed() {
        let current = package_keys::recorded();
        return Ok(value!({"status":if current { "keys-current" } else { "refresh-due" }}));
    }
    let snapshot = transition_idle::Snapshot::online()?;
    let mounted = authority_mount::Authority::observe(&snapshot.guard)?;
    let parent = Path::new("/run/enzimos/authority-builds");
    files::ensure_directory(parent, 0o700, 0)?;
    let work = tempfile::Builder::new()
        .prefix("check-")
        .tempdir_in(parent)?;
    snapshot.recheck()?;
    let prepared = authority_build::build(
        Path::new(authority_mount::PATH),
        Path::new("/usr/share/pacman/keyrings"),
        &work.path().join("build"),
        0,
    )?;
    mounted.recheck(&snapshot.guard)?;
    prepared.recheck()?;
    snapshot.recheck()?;
    Ok(prepared.summary)
}
