// SPDX-License-Identifier: MIT
//! Hardware driver packages: status, Settings changes, one-time setup and package-manager records.
//!
//! A driver reaches the system through the same reviewed optional-package transaction as AI
//! acceleration. Plain pacman installs and removals are recorded by a package hook, so a driver
//! the administrator removed is never installed again on its own.
use crate::{
    ai_components::{self, Catalog},
    operation,
};
use enzimos_platform::{
    Error, Result, files,
    hardware_drivers::{DRIVERS, Detected, Driver, Licence, Policy, detect},
    json, require,
};
use serde_json::{Map, Value, json as value};
use std::{collections::BTreeMap, path::Path};

/// Installation origin of each driver package: `hardware`, `user` or `user-removed`.
pub(crate) const ORIGINS: &str = "/var/lib/enzimos/hardware-drivers.json";
const SETUP_DONE: &str = "/var/lib/enzimos-control/hardware-drivers-setup.json";
const USER_REMOVED: &str = "user-removed";

fn packages() -> Vec<&'static str> {
    let mut names = Vec::new();
    for driver in DRIVERS {
        if !names.contains(&driver.package) {
            names.push(driver.package);
        }
    }
    names
}

fn origins() -> Result<Map<String, Value>> {
    Ok(ai_components::optional_record(ORIGINS)?
        .as_object()
        .cloned()
        .unwrap_or_default())
}

fn write_origins(origins: &Map<String, Value>) -> Result<()> {
    files::atomic(
        Path::new(ORIGINS),
        &json::canonical(&Value::Object(origins.clone()))?,
        0o600,
        Some(0),
        true,
    )
}

/// One package row from the catalog, the detected devices and the package state.
fn row(
    package: &str,
    detected: &[Detected],
    version: Option<&String>,
    origins: &Map<String, Value>,
) -> Option<Value> {
    let matched = detected
        .iter()
        .filter(|row| row.driver.package == package)
        .collect::<Vec<_>>();
    if matched.is_empty() && version.is_none() {
        return None;
    }
    let catalog = DRIVERS
        .iter()
        .filter(|d| d.package == package)
        .collect::<Vec<&Driver>>();
    let first = catalog.first()?;
    // The package is automatic only through a free, maintained entry that matched this machine.
    let automatic = matched
        .iter()
        .any(|row| row.driver.policy == Policy::Automatic);
    let proprietary = catalog.iter().any(|d| d.licence == Licence::Proprietary);
    let origin = version.and_then(|_| origins.get(package));
    let dismissed = origins.get(package).is_some_and(|o| o == USER_REMOVED);
    Some(value!({
        "package": package,
        "ids": matched.iter().map(|row| row.driver.id).collect::<Vec<_>>(),
        "devices": matched.iter().map(|row| row.device.as_str()).collect::<Vec<_>>(),
        "policy": if automatic { "automatic" } else { "offered" },
        "licence": if proprietary { "proprietary" } else { "free" },
        "installed_mib": first.installed_mib,
        "detected": !matched.is_empty(),
        "version": version,
        "origin": origin,
        "dismissed": dismissed,
        "recommended": automatic && version.is_none() && !dismissed,
        "removable": version.is_some(),
    }))
}

fn installed() -> Result<BTreeMap<String, String>> {
    let mut rows = BTreeMap::new();
    for package in packages() {
        if let Some(version) = ai_components::installed_version(package)? {
            rows.insert(package.to_owned(), version);
        }
    }
    Ok(rows)
}

/// Describe drivers for present hardware and installed driver packages.
///
/// # Errors
///
/// Fails if the installed package state or update mode cannot be read.
pub fn status() -> Result<Value> {
    let detected = detect();
    let installed = installed()?;
    let origins = origins()?;
    let rows = packages()
        .into_iter()
        .filter_map(|package| row(package, &detected, installed.get(package), &origins))
        .collect::<Vec<_>>();
    Ok(value!({"schema":1,"available":ai_components::enabled()?,"drivers":rows}))
}

pub(crate) fn selection_state(selection: &Value) -> Result<Value> {
    let package = json::string(&selection["package"])?;
    require(
        enzimos_platform::hardware_drivers::known(package),
        "job-plan-invalid",
    )?;
    let snapshot = status()?;
    require(snapshot["available"] == true, "operation-unavailable")?;
    let row = snapshot["drivers"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["package"] == package))
        .ok_or_else(|| Error("operation-unavailable".into()))?;
    require(
        match selection["change"].as_str() {
            Some("install") => row["detected"] == true && row["version"].is_null(),
            Some("remove") => row["removable"] == true,
            _ => false,
        },
        "job-plan-changed",
    )?;
    Ok(row.clone())
}

/// Resolve the exact package changes for a Settings request.
///
/// # Errors
///
/// Fails when the package is unavailable, the repository cannot be trusted, or the state changed.
pub fn observation(selection: &Value) -> Result<Value> {
    ai_components::observation_in(selection, Catalog::Driver)
}

/// Recheck package state without downloading repositories during consent polling.
///
/// # Errors
///
/// Refuses a changed inventory, hardware, or selected package.
pub fn recheck(selection: &Value, review: &Value) -> Result<()> {
    ai_components::recheck_in(selection, review, Catalog::Driver)
}

fn outcome(error: &Error) -> &'static str {
    match error.0.as_str() {
        "ai-update-required" => "update-required",
        operation::BUSY | "busy" => "busy",
        "job-plan-changed" => "changed",
        "repair-required" | "ai-component-repair-required" => "repair-required",
        "ai-component-trust-refused" => "trust-refused",
        "ai-component-repository-unavailable" | "ai-component-unpublished" => "unavailable",
        _ => "failed",
    }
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
    let action = json::string(&selection["change"])?;
    let result = match ai_components::transact(selection, Some(expected), "user", Catalog::Driver) {
        Ok(()) if action == "install" => "installed",
        Ok(()) => "removed",
        Err(error) => {
            eprintln!(
                "hardware driver {action}: {}",
                crate::diagnostic::bounded(&error.0)
            );
            outcome(&error)
        }
    };
    Ok(value!({"status":result,"package":package}))
}

/// Packages the one-time setup installs: free, maintained, present, absent and never removed.
fn automatic_candidates(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .filter(|row| row["recommended"] == true && row["origin"].is_null())
        .filter_map(|row| row["package"].as_str().map(str::to_owned))
        .collect()
}

/// Install the automatic drivers for this machine once, after first boot or the first update
/// that ships this catalog. Later hardware is offered in Settings instead.
///
/// A refused or unpublished package is skipped for good; it stays offered in Settings.
///
/// # Errors
///
/// Fails while other system work holds the package lock, so the service retries.
pub fn setup() -> Result<Value> {
    operation::root_only()?;
    if !ai_components::optional_record(SETUP_DONE)?.is_null() {
        return Ok(value!({"status":"completed"}));
    }
    let _lock = ai_components::lock()?;
    if !ai_components::enabled()? {
        return Ok(value!({"status":"unavailable"}));
    }
    let snapshot = status()?;
    let candidates = automatic_candidates(json::array(&snapshot["drivers"])?);
    let (mut installed, mut skipped, mut offline) = (Vec::new(), Vec::new(), false);
    for package in &candidates {
        let selection = value!({"package":package,"change":"install"});
        match ai_components::transact(&selection, None, "hardware", Catalog::Driver) {
            Ok(()) => installed.push(package.clone()),
            // Without a network, or before a pending update, the next boot retries.
            Err(error)
                if matches!(
                    error.0.as_str(),
                    "ai-component-repository-unavailable" | "ai-update-required"
                ) =>
            {
                offline = true;
            }
            Err(error) if error.0 == operation::BUSY => return Err(error),
            Err(error) => {
                eprintln!(
                    "hardware driver setup {package}: {}",
                    crate::diagnostic::bounded(&error.0)
                );
                skipped.push(package.clone());
            }
        }
    }
    if offline {
        return Ok(value!({"status":"pending","installed":installed}));
    }
    files::atomic(
        Path::new(SETUP_DONE),
        &json::canonical(&value!({"schema":1,"installed":installed,"skipped":skipped}))?,
        0o600,
        Some(0),
        true,
    )?;
    Ok(value!({"status":"completed","installed":installed,"skipped":skipped}))
}

/// Apply a package-manager change to the origin records.
fn apply_record(
    origins: &mut Map<String, Value>,
    operation: &str,
    targets: &[&str],
    present: &dyn Fn(&str) -> bool,
) -> Result<bool> {
    require(
        matches!(operation, "install" | "remove"),
        "unknown package operation",
    )?;
    let mut changed = false;
    for package in targets
        .iter()
        .filter(|name| enzimos_platform::hardware_drivers::known(name))
    {
        let next = match operation {
            "install" if origins.get(*package).is_none_or(|o| o == USER_REMOVED) => {
                Some(value!("user"))
            }
            "install" => continue,
            _ if present(package) => Some(value!(USER_REMOVED)),
            _ => None,
        };
        changed |= origins.get(*package) != next.as_ref();
        match next {
            Some(origin) => origins.insert((*package).to_owned(), origin),
            None => origins.remove(*package),
        };
    }
    Ok(changed)
}

/// Record driver packages that pacman installed or removed outside Settings.
///
/// Settings and the setup service record their own origin after their transaction commits.
///
/// # Errors
///
/// Fails if the record cannot be read or written.
pub fn record(operation: &str, targets: &str) -> Result<()> {
    operation::root_only()?;
    let targets = targets
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4096)
        .collect::<Vec<_>>();
    let mut origins = origins()?;
    let detected = detect();
    let present = |package: &str| detected.iter().any(|row| row.driver.package == package);
    if apply_record(&mut origins, operation, &targets, &present)? {
        write_origins(&origins)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOOKS: [&str; 2] = [
        include_str!(
            "../../../native-policy/root/usr/share/libalpm/hooks/87-enzimos-hardware-driver-install.hook"
        ),
        include_str!(
            "../../../native-policy/root/usr/share/libalpm/hooks/87-enzimos-hardware-driver-remove.hook"
        ),
    ];

    fn detected(id: &str, device: &str) -> Detected {
        Detected {
            driver: *DRIVERS.iter().find(|d| d.id == id).unwrap(),
            device: device.into(),
        }
    }

    #[test]
    fn package_hooks_watch_every_driver_package() {
        let mut expected = packages();
        expected.sort_unstable();
        for (hook, operation) in HOOKS.iter().zip(["install", "remove"]) {
            let mut targets = hook
                .lines()
                .filter_map(|line| line.strip_prefix("Target = "))
                .collect::<Vec<_>>();
            targets.sort_unstable();
            assert_eq!(targets, expected);
            assert!(hook.contains(&format!("hardware-drivers-record {operation}")));
            assert!(hook.contains("exit 0'"));
        }
    }

    #[test]
    fn rows_separate_automatic_from_offered_drivers() {
        let origins = Map::new();
        let ipu6 = [detected("intel-ipu6-camera", "pci:v00008086d0000A75D")];
        let row6 = row("enzimos-driver-intel-camera", &ipu6, None, &origins).unwrap();
        assert_eq!(row6["policy"], "automatic");
        assert_eq!(row6["recommended"], true);
        assert_eq!(
            automatic_candidates(&[row6]),
            ["enzimos-driver-intel-camera"]
        );

        let ipu7 = [detected("intel-ipu7-camera", "pci:v00008086d0000645D")];
        let row7 = row("enzimos-driver-intel-camera", &ipu7, None, &origins).unwrap();
        assert_eq!(row7["policy"], "offered");
        assert!(automatic_candidates(&[row7]).is_empty());

        let wl = [detected("broadcom-sta-wifi", "pci:v000014E4d000043A0")];
        let row_wl = row("enzimos-driver-broadcom-wl", &wl, None, &origins).unwrap();
        assert_eq!(row_wl["licence"], "proprietary");
        assert!(automatic_candidates(&[row_wl]).is_empty());

        assert!(row("enzimos-driver-broadcom-wl", &ipu6, None, &origins).is_none());
        let version = "0.1.0-1".to_owned();
        let leftover = row("enzimos-driver-broadcom-wl", &[], Some(&version), &origins).unwrap();
        assert_eq!(leftover["detected"], false);
        assert_eq!(leftover["removable"], true);
    }

    #[test]
    fn removed_drivers_are_never_selected_again() {
        let ipu6 = [detected("intel-ipu6-camera", "pci:v00008086d0000A75D")];
        let mut origins = Map::new();
        let present = |_: &str| true;
        let removed = ["enzimos-driver-intel-camera"];
        assert!(apply_record(&mut origins, "remove", &removed, &present).unwrap());
        assert_eq!(origins["enzimos-driver-intel-camera"], USER_REMOVED);
        let after = row("enzimos-driver-intel-camera", &ipu6, None, &origins).unwrap();
        assert_eq!(after["dismissed"], true);
        assert_eq!(after["recommended"], false);
        assert!(automatic_candidates(&[after]).is_empty());

        // Installing it again by hand clears the dismissal.
        assert!(apply_record(&mut origins, "install", &removed, &present).unwrap());
        assert_eq!(origins["enzimos-driver-intel-camera"], "user");
        // A later upgrade-style install keeps the recorded origin.
        origins.insert("enzimos-driver-intel-camera".into(), value!("hardware"));
        assert!(!apply_record(&mut origins, "install", &removed, &present).unwrap());
        assert_eq!(origins["enzimos-driver-intel-camera"], "hardware");
    }

    #[test]
    fn records_ignore_other_packages_and_absent_hardware() {
        let mut origins = Map::new();
        let absent = |_: &str| false;
        assert!(!apply_record(&mut origins, "remove", &["linux", "mesa"], &absent).unwrap());
        origins.insert("enzimos-driver-broadcom-wl".into(), value!("user"));
        assert!(
            apply_record(
                &mut origins,
                "remove",
                &["enzimos-driver-broadcom-wl"],
                &absent
            )
            .unwrap()
        );
        assert!(origins.is_empty());
        assert!(apply_record(&mut origins, "upgrade", &[], &absent).is_err());
    }
}
