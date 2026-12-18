// SPDX-License-Identifier: MIT
use super::{Session, ai_component, alpm::*, alpm_text, c_string};
use enzimos_platform::{Error, Result, json, require};
use serde_json::Value;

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

#[test]
fn runtime_repair_adds_exact_sync_package_to_full_upgrade() -> Result<()> {
    exact(false)?;
    exact(true)
}

#[cfg(test)]
fn exact(board: bool) -> Result<()> {
    use std::fs;
    let temp = tempfile::tempdir()?;
    let db = temp.path();
    let name = "enzimos-desktop-runtime";
    let names = if board {
        vec![
            name,
            "enzimos-native-runtime",
            "enzimos-native-policy",
            "enzimos-system-backend",
        ]
    } else {
        vec![name]
    };
    let repository = if board { "enzimos-lapis" } else { "enzimos-os" };
    fs::create_dir(db.join("sync"))?;
    let mut repo = tar::Builder::new(fs::File::create(db.join(format!("sync/{repository}.db")))?);
    let hash = "b".repeat(64);
    for name in &names {
        let local = db.join(format!("local/{name}-1-1"));
        fs::create_dir_all(&local)?;
        fs::write(db.join("local/ALPM_DB_VERSION"), "9\n")?;
        let desc = format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%ARCH%\nany\n\n");
        fs::write(local.join("desc"), &desc)?;
        fs::write(local.join("files"), "%FILES%\nusr/bin/app\n\n")?;
        let entry = format!(
            "{desc}%FILENAME%\n{name}-1-1-any.pkg.tar.zst\n\n%SHA256SUM%\n{hash}\n\n%CSIZE%\n128\n\n"
        );

        let mut header = tar::Header::new_gnu();
        header.set_size(entry.len() as u64);
        header.set_mode(0o644);
        repo.append_data(&mut header, format!("{name}-1-1/desc"), entry.as_bytes())?;
    }
    repo.finish()?;
    let dir = db.to_str().ok_or_else(|| Error("fixture path".into()))?;
    let session = Session::setup(
        &format!("[options]\nArchitecture = auto\n[{repository}]\n"),
        dir,
        dir,
        dir,
        "resolve",
        false,
        true,
    )?;
    let handle = session.0.as_ptr();
    // SAFETY: Only prepare against temporary databases. The session owns all package pointers.
    unsafe {
        session.check(alpm_trans_init(handle, 0))?;
        session.check(alpm_sync_sysupgrade(handle, 0))?;
        assert!(alpm_trans_get_add(handle).is_null());
        assert!(
            prepare(
                &session,
                &serde_json::json!({"runtime_board":true,"runtime_repair":[name]})
            )
            .is_err()
        );
        let mut review = serde_json::json!({"runtime_board":board,"runtime_repair":[name],"databases":{(repository):hash}});
        if board {
            assert!(prepare(&session, &review).is_err());
            review["signatures"] = serde_json::json!({(repository):hash});
        }
        let targets = prepare(&session, &review)?;
        session.check(alpm_trans_prepare(handle, &mut std::ptr::null_mut()))?;
        let rows = super::package_rows(alpm_trans_get_add(handle), true)?;
        assert_eq!(rows.len(), names.len());
        for name in names {
            assert!(rows.contains(
                &serde_json::json!({"name":name,"version":"1-1","repo":repository,"sha256":hash})
            ));
        }
        assert_eq!(
            action(&targets, &serde_json::json!({"packages":rows}))?,
            "reinstall"
        );
    }
    Ok(())
}
