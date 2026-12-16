// SPDX-License-Identifier: MIT
//! Private network providers: status and reviewed Settings installs and removals.
//!
//! A provider reaches the system through the same reviewed optional-package transaction as
//! drivers and AI acceleration. Nothing installs one in the background. Removing a provider
//! also stops its daemon and deletes the daemon's node keys and configuration.
use crate::ai_components::{self, Catalog};
use enzimos_platform::{
    Error, Result, files, json,
    mesh_providers::{self as mesh, PROVIDERS, Provider},
    require,
};
use serde_json::{Map, Value, json as value};
use std::{ffi::OsStr, path::Path, time::Duration};

/// Installation origin of each provider package, keyed by package.
pub(crate) const ORIGINS: &str = "/var/lib/enzimos/mesh-providers.json";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// No daemon state directory holds more members than this.
const STATE_MEMBERS: usize = 65_536;

fn installed_versions() -> Map<String, Value> {
    let mut args = vec!["-Q", "--"];
    args.extend(PROVIDERS.iter().map(|provider| provider.package));
    crate::hardware_drivers::pacman(&args, true)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| mesh::known(name))
        .map(|(name, version)| (name.to_owned(), value!(version)))
        .collect()
}

fn origins() -> Result<Map<String, Value>> {
    Ok(ai_components::optional_record(ORIGINS)?
        .as_object()
        .cloned()
        .unwrap_or_default())
}

fn snapshot(with_sizes: bool) -> Result<Value> {
    let versions = installed_versions();
    let origins = origins()?;
    let sync = if with_sizes {
        let mut args = vec!["-Si", "--"];
        args.extend(PROVIDERS.iter().map(|provider| provider.package));
        crate::hardware_drivers::pacman(&args, true)
            .map(|text| crate::hardware_drivers::parse_info(&text))
            .unwrap_or_default()
    } else {
        Default::default()
    };
    let rows = PROVIDERS
        .iter()
        .map(|provider| {
            let published = sync
                .get(provider.package)
                .filter(|(repo, ..)| provider.repository.serves(repo));
            value!({
                "id": provider.id,
                "package": provider.package,
                "unit": provider.unit,
                "interface": provider.interface,
                "version": versions.get(provider.package),
                "origin": origins.get(provider.package),
                "published": with_sizes.then_some(published.is_some()),
                "download_bytes": published.map(|(_, download, _)| *download),
                "installed_bytes": published.map(|(_, _, installed)| *installed),
            })
        })
        .collect::<Vec<_>>();
    Ok(value!({
        "schema": 1,
        "available": ai_components::enabled()?,
        "restart_first": crate::live_update::restart_first().unwrap_or(false),
        "providers": rows,
    }))
}

/// Describe each provider, whether it is installed and what installing it downloads.
///
/// # Errors
///
/// Fails if the records or update mode cannot be read.
pub fn status() -> Result<Value> {
    snapshot(true)
}

pub(crate) fn selection_state(selection: &Value) -> Result<Value> {
    let package = json::string(&selection["package"])?;
    require(mesh::known(package), "job-plan-invalid")?;
    let snapshot = snapshot(false)?;
    require(
        snapshot["available"] == true && snapshot["restart_first"] != true,
        "operation-unavailable",
    )?;
    let row = snapshot["providers"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["package"] == package))
        .ok_or_else(|| Error("operation-unavailable".into()))?;
    require(
        match selection["change"].as_str() {
            Some("install") => row["version"].is_null(),
            Some("remove") => !row["version"].is_null(),
            _ => false,
        },
        "job-plan-changed",
    )?;
    // Providers are offered on every computer; the review records no hardware.
    Ok(value!({"detected": true, "version": row["version"]}))
}

/// Resolve the exact package changes for a Settings request.
///
/// # Errors
///
/// Fails when the package is unavailable, the repository cannot be trusted, or the state changed.
pub fn observation(selection: &Value) -> Result<Value> {
    ai_components::observation_in(selection, Catalog::Mesh)
}

/// Recheck package state without downloading repositories during consent polling.
///
/// # Errors
///
/// Refuses a changed inventory or selected package.
pub fn recheck(selection: &Value, review: &Value) -> Result<()> {
    ai_components::recheck_in(selection, review, Catalog::Mesh)
}

fn outcome(error: &Error) -> &'static str {
    match error.0.as_str() {
        "ai-update-required" => "update-required",
        crate::operation::BUSY | "busy" => "busy",
        "job-plan-changed" => "changed",
        "repair-required" | "ai-component-repair-required" => "repair-required",
        "ai-component-trust-refused" => "trust-refused",
        "ai-component-repository-unavailable" | "ai-component-unpublished" => "unavailable",
        _ => "failed",
    }
}

/// Stop the daemon left loaded after its package is gone, so it cannot write state again.
fn stop_unit(provider: &Provider) {
    for args in [
        &["disable", "--now", "--no-block", "--", provider.unit][..],
        &["reset-failed", "--", provider.unit][..],
    ] {
        let _ = enzimos_platform::process::run(
            SYSTEMCTL,
            args,
            &[],
            Duration::from_secs(30),
            64 * 1024,
        );
    }
}

/// Delete the daemon's node keys and configuration.
fn remove_state(provider: &Provider) -> Result<()> {
    for path in provider.state {
        let path = Path::new(path);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(Error("mesh state path".into()));
        };
        let parent = files::directory(parent, Some(0))?;
        files::remove_tree(&parent, OsStr::new(name), STATE_MEMBERS)?;
    }
    Ok(())
}

/// Apply a reviewed Settings request.
///
/// # Errors
///
/// Refuses stale observations and concurrent package changes.
pub fn change(selection: &Value, expected: &Value) -> Result<Value> {
    let _lock = ai_components::lock()?;
    recheck(selection, expected)?;
    let package = json::string(&selection["package"])?;
    let provider = mesh::by_package(package).ok_or_else(|| Error("job-plan-invalid".into()))?;
    let action = json::string(&selection["change"])?;
    let mut result = match ai_components::transact(selection, Some(expected), "user", Catalog::Mesh)
    {
        Ok(()) if action == "remove" => "removed",
        Ok(()) => "installed",
        Err(error) => {
            eprintln!(
                "private network {action}: {}",
                crate::diagnostic::bounded(&error.0)
            );
            outcome(&error)
        }
    };
    if result == "removed" {
        stop_unit(provider);
        if let Err(error) = remove_state(provider) {
            eprintln!(
                "private network state removal: {}",
                crate::diagnostic::bounded(&error.0)
            );
            result = "failed";
        }
    }
    Ok(value!({"status":result,"package":package}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_map_to_settings_outcomes() {
        assert_eq!(outcome(&Error("job-plan-changed".into())), "changed");
        assert_eq!(
            outcome(&Error("ai-component-unpublished".into())),
            "unavailable"
        );
        assert_eq!(outcome(&Error("other".into())), "failed");
    }

    #[test]
    fn remove_tree_stays_inside_the_named_directory() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("tailscale");
        std::fs::create_dir_all(state.join("files/nested")).unwrap();
        std::fs::write(state.join("tailscaled.state"), b"key").unwrap();
        let outside = root.path().join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, state.join("link")).unwrap();
        let parent = std::fs::File::open(root.path()).unwrap();
        assert!(files::remove_tree(&parent, OsStr::new("tailscale"), 64).unwrap());
        assert!(!state.exists());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert!(!files::remove_tree(&parent, OsStr::new("tailscale"), 64).unwrap());
    }

    #[test]
    fn restart_hook_names_every_provider_package_and_unit() {
        let hook = include_str!(
            "../../../native-policy/root/usr/share/libalpm/hooks/87-enzimos-mesh-restart.hook"
        );
        let targets = hook
            .lines()
            .filter_map(|line| line.strip_prefix("Target = "))
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            PROVIDERS.iter().map(|p| p.package).collect::<Vec<_>>()
        );
        assert!(PROVIDERS.iter().all(|p| hook.contains(p.unit)));
    }

    #[test]
    fn remove_tree_refuses_more_members_than_its_bound() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("netbird");
        std::fs::create_dir(&state).unwrap();
        for index in 0..4 {
            std::fs::write(state.join(index.to_string()), b"x").unwrap();
        }
        let parent = std::fs::File::open(root.path()).unwrap();
        assert!(files::remove_tree(&parent, OsStr::new("netbird"), 3).is_err());
    }
}
