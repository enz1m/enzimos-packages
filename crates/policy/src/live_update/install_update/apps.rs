// SPDX-License-Identifier: MIT
//! Update the preinstalled Flatpak apps of the version that will start.
use super::Target;
use crate::rolling_apply;
use enzimos_platform::{Result, process, require};
use std::time::Duration;

/// The installed system's own updater. It takes one app after another and leaves
/// updates that ask for new access to Store.
const UPDATER: &str = "/usr/lib/enzim-store/flatpak-auto-update";
const LIMIT: Duration = Duration::from_secs(20 * 60);

/// Update the system apps of `root`. An app that fails keeps its version.
///
/// # Errors
///
/// Fails when some apps were not updated, or when `watch` stops the update.
pub fn update_apps(
    target: &Target<'_>,
    root: &str,
    watch: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    update_apps_at(&target.top.join(root), None, watch)
}

/// Update apps in a detached installation with its own Flatpak directory.
///
/// # Errors
/// Returns the same failures as [`update_apps`].
pub fn update_apps_at(
    root: &std::path::Path,
    staged_apps: Option<&str>,
    watch: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let resolver = rolling_apply::resolver()?;
    let mut binds = resolver.each_ref().map(String::as_str).to_vec();
    binds.extend([
        // The updater asks NetworkManager whether the connection is metered.
        "--bind",
        "/run/dbus/system_bus_socket",
        "/run/dbus/system_bus_socket",
        "--perms",
        "0700",
        "--dir",
        "/run/apps",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run/apps",
    ]);
    if let Some(copy) = staged_apps {
        binds.extend(["--bind", copy, "/var/lib/flatpak"]);
    }
    let output = rolling_apply::run_isolated(root, &binds, &[UPDATER, "system"], LIMIT, watch)?;
    let said = String::from_utf8_lossy(&output.stdout);
    eprint!("{said}");
    require(
        output.status.success(),
        &process::refusal("the app update", &output),
    )?;
    // It leaves a connection alone that may cost money, and reports no error then.
    require(!said.contains(": skipping"), said.trim())
}
