// SPDX-License-Identifier: MIT
//! Allowlisted local inference package changes through managed libalpm.
use crate::{live_update, operation, rolling_update};
use enzimos_platform::{
    Error, Result,
    ai_components::{COMPONENTS, Component, detect},
    files, json, process, require,
};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, fs, path::Path, time::Duration};

const FIRST_BOOT: &str = "/etc/enzimos/ai-components-first-boot.json";
const ORIGINS: &str = "/var/lib/enzimos/ai-components.json";
const LIMIT: usize = 2 * 1024 * 1024;

fn optional(path: &str) -> Result<Value> {
    let path = Path::new(path);
    let Some(file) = files::optional_relative(
        &files::directory(path.parent().expect("fixed path has a parent"), Some(0))?,
        Path::new(path.file_name().expect("fixed path has a name")),
    )?
    else {
        return Ok(Value::Null);
    };
    json::decode(&files::read_file(&file, 4096, Some(0), false)?, 4096)
}

fn installed() -> Result<BTreeMap<String, String>> {
    let rows = operation::query(
        "/usr/bin/pacman",
        &["-Q"],
        Duration::from_secs(5),
        LIMIT,
        &[0],
    )?;
    std::str::from_utf8(&rows)
        .map_err(|error| Error(error.to_string()))?
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| {
            COMPONENTS
                .iter()
                .any(|component| component.package == *name)
        })
        .map(|(name, version)| Ok((name.into(), version.into())))
        .collect()
}

fn enabled() -> Result<bool> {
    Ok(live_update::managed()?
        && !live_update::adoption_retry_needed()?
        && !crate::storage_runtime::live_preview())
}

/// Describe detected units, installed components and their recorded origins.
///
/// # Errors
///
/// Fails if the installed package state or update mode cannot be read.
pub fn status() -> Result<Value> {
    let detected = detect();
    let installed = installed()?;
    let origins = optional(ORIGINS)?;
    let pending = optional(FIRST_BOOT)?;
    let rows = COMPONENTS
        .into_iter()
        .filter_map(|component| {
            let present = detected.contains(&component);
            let version = installed.get(component.package);
            (present || version.is_some()).then(|| {
                let shared = COMPONENTS[0];
                let installed_mib = if component != shared && installed.contains_key(shared.package) {
                    component.installed_mib - shared.installed_mib
                } else {
                    component.installed_mib
                };
                value!({"package":component.package,"unit":component.unit,
                    "installed_mib":installed_mib,"detected":present,"version":version,
                    "origin":version.and_then(|_| origins.get(component.package)),
                    "automatic":pending.as_array().is_some_and(|rows| rows.iter().any(|name| name == component.package)),
                    "dismissed":origins[component.package] == "user-removed",
                    "removable":version.is_some()
                        && (component.unit != "cpu" || installed.len() == 1)})
            })
        })
        .collect::<Vec<_>>();
    Ok(value!({"schema":1,"available":enabled()?,"components":rows}))
}

fn component(package: &str) -> Result<Component> {
    COMPONENTS
        .into_iter()
        .find(|row| row.package == package)
        .ok_or_else(|| Error("job-plan-invalid".into()))
}

/// Bind a requested change to the matching hardware and installed version.
///
/// # Errors
///
/// Refuses unknown packages, unmatched hardware, dependencies, and inactive live-update mode.
pub fn observation(selection: &Value) -> Result<Value> {
    let package = component(json::string(&selection["package"])?)?.package;
    let snapshot = status()?;
    require(snapshot["available"] == true, "operation-unavailable")?;
    let row = snapshot["components"]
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

fn lock() -> Result<files::Lock> {
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    files::Lock::try_acquire(&directory.join("ai-components.lock"), 0)?
        .ok_or_else(|| Error(operation::BUSY.into()))
}

fn install_or_remove(package: &str, action: &str, origin: &str) -> Result<()> {
    // The gate takes the global lock after libalpm has taken the package database lock.
    drop(operation::lock()?);
    let workspace = tempfile::Builder::new()
        .prefix("enzimos-ai-packages-")
        .tempdir_in("/run")?;
    let config = workspace.path().join("pacman.conf");
    fs::write(&config, rolling_update::config()?.0)?;
    let config = config
        .to_str()
        .ok_or_else(|| Error("package configuration path encoding".into()))?;
    if action == "install" {
        let output = process::run(
            "/usr/bin/bash",
            &[
                "-c",
                rolling_update::PACMAN_CHILD,
                "pacman",
                "/usr/bin/pacman",
                "--config",
                config,
                "--noconfirm",
                "-Sy",
            ],
            &[],
            Duration::from_secs(120),
            LIMIT,
        )?;
        require(
            output.status.success(),
            &process::refusal("Pacman sync refresh", &output),
        )?;
    }
    let before = installed()?;
    let mut origins = optional(ORIGINS)?.as_object().cloned().unwrap_or_default();
    if action == "install" {
        origins.insert(package.into(), value!(origin));
        files::atomic(
            Path::new(ORIGINS),
            &json::canonical(&value!(&origins))?,
            0o600,
            Some(0),
            true,
        )?;
    }
    let output = process::run(
        rolling_update::TRANSACTION,
        &["ai-component", config, action, package],
        &[],
        Duration::from_secs(900),
        LIMIT,
    )?;
    let after = installed()?;
    if !after.contains_key(package) || action == "remove" {
        origins.retain(|name, state| after.contains_key(name) || state == "user-removed");
        if action == "remove"
            && before.contains_key(package)
            && !after.contains_key(package)
            && detect().iter().any(|row| row.package == package)
        {
            origins.insert(package.into(), value!("user-removed"));
        }
        files::atomic(
            Path::new(ORIGINS),
            &json::canonical(&value!(&origins))?,
            0o600,
            Some(0),
            true,
        )?;
    }
    if !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("ai-update-required")
    {
        return Err(Error("ai-update-required".into()));
    }
    require(
        output.status.success(),
        &process::refusal("AI component transaction", &output),
    )?;
    require(
        after.contains_key(package) == (action == "install"),
        "AI package state differs from the requested change",
    )
}

/// Apply a System1 request after rechecking the reviewed hardware and package state.
///
/// # Errors
///
/// Refuses stale observations, concurrent package changes, and untrusted or incompatible packages.
pub fn change(selection: &Value, expected: &Value) -> Result<Value> {
    let _lock = lock()?;
    require(&observation(selection)? == expected, "job-plan-changed")?;
    let package = json::string(&selection["package"])?;
    let action = json::string(&selection["change"])?;
    if action == "remove"
        && let Some(mut pending) = optional(FIRST_BOOT)?.as_array().cloned()
        && pending.iter().any(|name| name == package)
    {
        pending.retain(|name| name != package);
        files::atomic(
            Path::new(FIRST_BOOT),
            &json::canonical(&value!(pending))?,
            0o644,
            Some(0),
            true,
        )?;
    }
    let result = match install_or_remove(package, action, "user") {
        Ok(()) => {
            if action == "install" {
                "installed"
            } else {
                "removed"
            }
        }
        Err(error) => {
            eprintln!(
                "AI component {action}: {}",
                crate::diagnostic::bounded(&error.0)
            );
            match error.0.as_str() {
                "ai-update-required" => "update-required",
                operation::BUSY => "busy",
                _ => "failed",
            }
        }
    };
    Ok(value!({"status":result,"package":package}))
}

/// Install only the components requested by the installer and still present on this boot.
///
/// # Errors
///
/// Leaves the first-boot request pending if package delivery is unavailable.
pub fn first_boot() -> Result<Value> {
    operation::root_only()?;
    let _lock = lock()?;
    let request = optional(FIRST_BOOT)?;
    if request.is_null() || request == value!([]) {
        return Ok(value!({"status":"nothing-to-do"}));
    }
    require(enabled()?, "managed live updates are unavailable")?;
    let requested = json::array(&request)?;
    let detected = detect();
    // Restore points must not reactivate the installer's first-boot request.
    fs::remove_file(FIRST_BOOT)?;
    let mut pending = Vec::new();
    let mut failure = None;
    for component in detected {
        if !requested.iter().any(|name| name == component.package)
            || installed()?.contains_key(component.package)
        {
            continue;
        }
        if let Err(error) = install_or_remove(component.package, "install", "hardware") {
            pending.push(component.package);
            failure = Some(error);
        }
    }
    if let Some(error) = failure {
        files::atomic(
            Path::new(FIRST_BOOT),
            &json::canonical(&value!(&pending))?,
            0o644,
            Some(0),
            false,
        )?;
        return Err(error);
    }
    Ok(value!({"status":"completed"}))
}
