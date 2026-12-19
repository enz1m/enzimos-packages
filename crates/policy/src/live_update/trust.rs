// SPDX-License-Identifier: MIT
//! Byte admission for the effective sync databases and resolved archives.
use super::{Add, LIMIT, State, clock, field};
use enzimos_platform::{Error, Result, files, json, require, stream_copy};
use serde_json::{Value, json as value};
use std::path::Path;

pub(super) const COVERED: [&str; 2] = ["enzimos", "enzimos-os"];

pub(super) fn digest(path: &Path) -> Result<String> {
    let parent = files::directory(
        path.parent()
            .ok_or_else(|| Error("missing live input parent".into()))?,
        Some(0),
    )?;
    let name = path
        .file_name()
        .ok_or_else(|| Error("missing live input member".into()))?;
    let file = files::open_relative(&parent, Path::new(name))?;
    stream_copy::hash_borrowed(&file, 8 * 1024 * 1024 * 1024, Some(0)).map(|(_, sha)| sha)
}

pub(super) fn databases(repos: &[String]) -> Result<Value> {
    databases_at(Path::new("/var/lib/pacman/sync"), repos)
}

pub(super) fn databases_at(sync: &Path, repos: &[String]) -> Result<Value> {
    let mut census = serde_json::Map::new();
    for repo in repos {
        let path = sync.join(format!("{repo}.db"));
        let signature = path.with_extension("db.sig");
        let signature = match std::fs::symlink_metadata(&signature) {
            Ok(_) => value!(digest(&signature)?),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && !COVERED.contains(&repo.as_str()) =>
            {
                Value::Null
            }
            Err(error) => return Err(error.into()),
        };
        let database = match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error(format!(
                    "the {repo} package database has not been downloaded; update with pacman -Syu"
                )));
            }
            _ => digest(&path)?,
        };
        let row = value!({"sha256":database,"sig_sha256":signature});
        require(
            census.insert(repo.clone(), row).is_none(),
            "duplicate live repository",
        )?;
    }
    Ok(Value::Object(census))
}

/// Whether this installation must admit a TUF release epoch: once an epoch
/// has been enrolled, its watermark keeps it required. Until then the signed
/// enzimOS databases and packages are authenticated by Pacman's required
/// signatures, as the staged updater did.
fn epoch_required(state: &State) -> Result<bool> {
    Ok(state.read("epoch-watermark.json", 4096)?.is_some())
}

pub(super) fn verify_covered_signatures(databases: &Value) -> Result<()> {
    for repo in COVERED {
        require(
            databases[repo]["sig_sha256"].is_string(),
            "enzimOS repository database signature missing",
        )?;
    }
    Ok(())
}

/// The admitted release epoch, or `null` fields when none is enrolled.
pub(super) fn epoch(state: &State, databases: &Value) -> Result<Value> {
    if !epoch_required(state)? {
        verify_covered_signatures(databases)?;
        return Ok(value!({"manifest":null,"manifest_sha256":null}));
    }
    let epoch = state
        .read("epoch.json", LIMIT)?
        .ok_or_else(|| Error("no admitted TUF release epoch".into()))?;
    require(
        epoch["status"] != "refreshing",
        "TUF refresh did not admit a release epoch",
    )?;
    json::fields(
        &epoch,
        "schema verified_at valid_until manifest manifest_sha256",
    )?;
    let now = clock()?;
    verify_epoch_time(&epoch, now)?;
    let manifest = &epoch["manifest"];
    json::fields(manifest, "schema sequence expires_at databases packages")?;
    require(
        manifest["schema"] == 1
            && manifest["sequence"].as_u64().is_some_and(|n| n > 0)
            && manifest["expires_at"].as_u64().is_some_and(|t| t > now)
            && epoch["manifest_sha256"] == json::sha256(&json::canonical(manifest)?),
        "invalid TUF release manifest",
    )?;
    let watermark = state
        .read("epoch-watermark.json", 4096)?
        .ok_or_else(|| Error("missing TUF sequence watermark".into()))?;
    require(
        watermark["sequence"] == manifest["sequence"]
            && watermark["manifest_sha256"] == epoch["manifest_sha256"],
        "TUF release epoch rollback",
    )?;
    json::fields(&manifest["databases"], "enzimos enzimos-os")?;
    for repo in COVERED {
        require(
            databases[repo].is_object() && databases[repo] == manifest["databases"][repo],
            "effective enzimOS database or signature differs from the admitted epoch",
        )?;
    }
    let packages = manifest["packages"]
        .as_object()
        .ok_or_else(|| Error("missing TUF package catalog".into()))?;
    require(packages.len() <= 16384, "TUF package catalog bound")?;
    Ok(epoch)
}

fn verify_epoch_time(epoch: &Value, now: u64) -> Result<()> {
    require(epoch["schema"] == 1, "invalid TUF release epoch schema")?;
    let verified = epoch["verified_at"]
        .as_u64()
        .ok_or_else(|| Error("invalid TUF verification time".into()))?;
    require(
        verified <= now,
        "system clock precedes TUF verification time",
    )?;
    require(
        epoch["valid_until"].as_u64().is_some_and(|t| t > now),
        "expired TUF release epoch",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_admission_distinguishes_clock_rollback_from_expiry() {
        let epoch = value!({"schema":1,"verified_at":100,"valid_until":200});
        assert_eq!(
            verify_epoch_time(&epoch, 99).unwrap_err().0,
            "system clock precedes TUF verification time"
        );
        assert!(verify_epoch_time(&epoch, 100).is_ok());
        assert_eq!(
            verify_epoch_time(&epoch, 200).unwrap_err().0,
            "expired TUF release epoch"
        );
    }
}

pub(super) fn archive(add: &Add, manifest: &Value) -> Result<Value> {
    let sha = digest(&add.pin)?;
    let signature = digest(&add.pin.with_file_name("archive.sig"))?;
    let row = &manifest["packages"][&add.name];
    if !manifest.is_null()
        && (COVERED.contains(&add.repo.as_str())
            || !row.is_null()
            || add.name.starts_with("enzimos-"))
    {
        json::fields(row, "repo filename sha256 sig_sha256")?;
        require(
            COVERED.contains(&field(row, "repo")?)
                && (add.repo == "-" || row["repo"] == add.repo)
                && row["filename"] == add.filename
                && row["sha256"] == sha
                && row["sig_sha256"] == signature,
            "resolved archive or signature differs from the admitted TUF artifact",
        )?;
    }
    Ok(
        value!({"name":add.name,"version":add.version,"repo":add.repo,
        "sha256":sha,"sig_sha256":signature,"filename":add.filename,"affected":add.affected}),
    )
}

#[cfg(test)]
mod missing_database_tests {
    use super::*;

    #[test]
    fn a_never_synchronized_repository_is_named() {
        let sync = tempfile::tempdir().unwrap();
        let error = databases_at(sync.path(), &["extra".into()]).unwrap_err();
        assert!(
            error
                .0
                .contains("extra package database has not been downloaded"),
            "{}",
            error.0
        );
    }
}
