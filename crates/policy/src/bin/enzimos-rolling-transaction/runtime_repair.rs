// SPDX-License-Identifier: MIT
use super::{Session, ai_component, alpm::*, alpm_text, c_string};
use enzimos_platform::{Error, Result, json, require};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs::{self, File},
    path::Path,
};

fn runtime(name: &str) -> bool {
    matches!(name, "enzimos-desktop-runtime" | "enzimos-native-runtime")
}

pub(super) struct Candidate {
    name: String,
    installed: String,
    version: String,
    repo: String,
    sha256: String,
}

pub(super) fn prepare(session: &Session, review: &Value) -> Result<Vec<Candidate>> {
    let Some(names) = review.get("runtime_repair") else {
        return Ok(Vec::new());
    };
    let names = json::array(names)?
        .iter()
        .map(json::string)
        .collect::<Result<Vec<_>>>()?;
    require(
        !names.is_empty() && names.iter().all(|name| runtime(name)),
        "invalid runtime repair target",
    )?;
    let board = review["runtime_board"]
        .as_bool()
        .ok_or_else(|| Error("missing boot capability".into()))?;
    require(
        board == review["databases"].get("enzimos-lapis").is_some()
            && (!board || review["signatures"]["enzimos-lapis"].is_string()),
        "invalid runtime board repository",
    )?;
    let targets = if board {
        vec![
            "enzimos-desktop-runtime",
            "enzimos-native-runtime",
            "enzimos-native-policy",
            "enzimos-system-backend",
        ]
    } else {
        names
    };
    let mut installed = Vec::new();
    let handle = session.0.as_ptr();
    // SAFETY: All package and database pointers belong to the initialized session.
    unsafe {
        let local = alpm_get_localdb(handle);
        require(!local.is_null(), "local package database unavailable")?;
        for name in targets {
            let key = c_string(name)?;
            let current = alpm_db_get_pkg(local, key.as_ptr());
            require(!current.is_null(), "runtime is no longer installed")?;
            let version = alpm_text(alpm_pkg_get_version(current))?;
            let candidate = ai_component::sync_package(handle, &key, &|repo| {
                if board {
                    repo == "enzimos-lapis"
                } else {
                    matches!(repo, "enzimos-os" | "enzimos")
                }
            })?;
            require(
                !candidate.is_null(),
                "runtime missing from update repository",
            )?;
            // A newer package must come from full upgrade resolution.
            if alpm_text(alpm_pkg_get_version(candidate))? == version {
                session.check(alpm_add_pkg(handle, candidate))?;
            }
            let db = alpm_pkg_get_db(candidate);
            require(!db.is_null(), "missing candidate database")?;
            installed.push(Candidate {
                name: name.to_owned(),
                installed: version,
                version: alpm_text(alpm_pkg_get_version(candidate))?,
                repo: alpm_text(alpm_db_get_name(db))?,
                sha256: alpm_text(alpm_pkg_get_sha256sum(candidate))?,
            });
        }
    }
    Ok(installed)
}

/// Add every package of an interrupted update again, also at the installed version. When
/// committing, they may replace files that no installed package lists. Reinstall Pacman
/// when none of them is available, since only a complete transaction ends the update.
pub(super) fn repeat(session: &Session, review: &Value, cache: Option<&Path>) -> Result<()> {
    let handle = session.0.as_ptr();
    let mut listed = HashSet::new();
    let mut added = false;
    let Some(names) = review["retry_packages"].as_array() else {
        return Ok(());
    };
    if cache.is_some() {
        for entry in fs::read_dir("/var/lib/pacman/local")? {
            if let Ok(files) = fs::read_to_string(entry?.path().join("files")) {
                listed.extend(files.lines().map(str::to_owned));
            }
        }
    }
    for name in names.iter().chain([&Value::from("pacman")]) {
        if added && name == "pacman" && !names.contains(name) {
            break;
        }
        let key = c_string(json::string(name)?)?;
        // SAFETY: All package and database pointers belong to the live session.
        let archive = unsafe {
            let candidate = ai_component::sync_package(handle, &key, &|_| true)?;
            if candidate.is_null() {
                continue;
            }
            session.check(alpm_add_pkg(handle, candidate))?;
            added = true;
            alpm_text(alpm_pkg_get_filename(candidate))?
        };
        let Some(cache) = cache else { continue };
        enzimos_policy::package_archive::visit(&File::open(cache.join(archive))?, |path, _| {
            if listed.contains(path) || Path::new("/").join(path).symlink_metadata().is_err() {
                return Ok(());
            }
            let mut pattern = String::new();
            for c in path.chars() {
                if "\\*?[]!".contains(c) {
                    pattern.push('\\');
                }
                pattern.push(c);
            }
            // SAFETY: The live handle copies the pattern.
            session.check(unsafe {
                alpm_option_add_overwrite_file(handle, c_string(&pattern)?.as_ptr())
            })
        })?;
    }
    Ok(())
}

pub(super) fn action(installed: &[Candidate], plan: &Value) -> Result<&'static str> {
    let mut action = "reinstall";
    for target in installed {
        let package = json::array(&plan["packages"])?
            .iter()
            .find(|row| row["name"] == target.name)
            .ok_or_else(|| Error("damaged runtime unavailable in signed repositories".into()))?;
        require(
            package["version"] == target.version
                && package["repo"] == target.repo
                && package["sha256"] == target.sha256,
            "runtime candidate changed",
        )?;
        if target.version != target.installed {
            // SAFETY: Both NUL-terminated arguments live through the comparison.
            require(
                unsafe {
                    alpm_pkg_vercmp(
                        c_string(&target.version)?.as_ptr(),
                        c_string(&target.installed)?.as_ptr(),
                    )
                } > 0,
                "runtime downgrade refused",
            )?;
            action = "update";
        }
    }
    Ok(action)
}

#[test]
fn runtime_repair_requires_every_damaged_package() -> Result<()> {
    let desktop = "enzimos-desktop-runtime";
    assert!(runtime(desktop) && !runtime("linux"));
    let mut targets = [Candidate {
        name: desktop.into(),
        installed: "1-1".into(),
        version: "1-1".into(),
        repo: "enzimos-os".into(),
        sha256: "a".repeat(64),
    }];
    let mut plan = serde_json::json!({"packages":[{"name":desktop,"version":"1-1","repo":"enzimos-os","sha256":"a".repeat(64)}]});
    assert_eq!(action(&targets, &plan)?, "reinstall");
    for (field, bad) in [
        ("repo", "extra"),
        ("name", "linux"),
        ("sha256", "different"),
        ("version", "2-1"),
    ] {
        let mut changed = plan.clone();
        changed["packages"][0][field] = serde_json::json!(bad);
        assert!(action(&targets, &changed).is_err());
    }
    for version in ["0-1", "2-1"] {
        targets[0].version = version.into();
        plan["packages"][0]["version"] = serde_json::json!(version);
        if version == "0-1" {
            assert!(action(&targets, &plan).is_err());
        } else {
            assert_eq!(action(&targets, &plan)?, "update");
        }
    }
    Ok(())
}
