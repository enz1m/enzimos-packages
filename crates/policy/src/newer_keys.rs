// SPDX-License-Identifier: MIT
//! Trusted package keys from a newer Arch keyring package than the installed one.
//!
//! Packagers who joined after the last update sign packages that the installed
//! keys refuse, and Pacman checks a whole update before it installs any of it.
use crate::{authority_publish, rolling_update::Check};
use enzimos_platform::{Error, Result, files, json, process, require, stream_copy};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

const NAME: &str = "archlinux-keyring";
const KEYRINGS: &str = "usr/share/pacman/keyrings";
/// Reverses Pacman's answer to importing an unknown key, which `--noconfirm` accepts.
pub(crate) const NO_KEY_SERVER: &str = "64";
/// Repositories whose keys come with the system.
const PACKAGED: [&str; 6] = [
    "core",
    "extra",
    "multilib",
    "enzimos",
    "enzimos-os",
    "enzimos-lapis",
];
const UNTRUSTED: &str = "the key of the package repository ";
const MIB: u64 = 1024 * 1024;

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error("Arch keyring path encoding".into()))
}

/// Whether libalpm's log says that it refused a package because it does not know
/// or trust the key that signed it.
pub(crate) fn unknown_signer(log: &[u8]) -> bool {
    String::from_utf8_lossy(log).lines().any(|line| {
        line.strip_prefix("error: ").is_some_and(|error| {
            error == "required key missing from keyring"
                || error.ends_with("\" is unknown")
                || error.ends_with("\" is unknown trust")
        })
    })
}

/// Why the transaction with `log` was refused, if that was for the key of a repository
/// that a person added. Only that person can decide to trust it.
fn untrusted_repository(log: &[u8], review: &Value) -> Option<String> {
    let rows = review["packages"].as_array()?;
    String::from_utf8_lossy(log).lines().find_map(|line| {
        let (name, reason) = line.strip_prefix("error: ")?.split_once(": ")?;
        let repository = rows.iter().find(|row| row["name"] == name)?["repo"].as_str()?;
        (unknown_signer(line.as_bytes()) && !PACKAGED.contains(&repository)).then(|| {
            format!("{UNTRUSTED}{repository} is not trusted on this computer: {name}: {reason}")
        })
    })
}

/// The error for a refused transaction.
pub(crate) fn refusal(check: &Check, output: &process::Output) -> Error {
    Error(
        untrusted_repository(&output.stderr, &check.review)
            .map(|reason| enzimos_platform::diagnostic::bounded(&reason))
            .unwrap_or_else(|| process::refusal(check.transaction_path(), output)),
    )
}

/// Digest of the newer keyring package in `review`.
pub(crate) fn pending(review: &Value) -> Result<Option<&str>> {
    review["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["name"] == NAME)
        .map(|row| json::string(&row["sha256"]))
        .transpose()
}

/// Download the reviewed keyring package and unpack it, once a packager trusted
/// today has signed it.
pub(crate) fn unpack(check: &Check, sha: &str, stage: &Path, private: &Path) -> Result<PathBuf> {
    // Pacman's download user must reach this directory; the private one is closed to it.
    let cache = stage.join("keyring");
    fs::create_dir(&cache)?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755))?;
    // A refused update leaves the package in Pacman's own cache, which would be used instead.
    let configuration = private.join("keyring.conf");
    let lines = fs::read_to_string(&check.configuration)?
        .lines()
        .filter(|line| !line.starts_with("CacheDir"))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    fs::write(&configuration, lines)?;
    let output = check.run(&[
        "--config",
        utf8(&configuration)?,
        "-Sw",
        "--cachedir",
        utf8(&cache)?,
        NAME,
    ])?;
    require(
        output.status.success(),
        &process::refusal("Arch keyring download", &output),
    )?;
    let directory = files::directory(&cache, Some(0))?;
    let mut archive = None;
    for name in files::directory_names(&directory, 16)? {
        let name = name.to_string_lossy().into_owned();
        if name.contains(".pkg.tar.") && !name.ends_with(".sig") {
            let file = files::open_relative(&directory, Path::new(&name))?;
            if stream_copy::hash_borrowed(&file, 64 * MIB, Some(0))?.1 == sha {
                archive = Some(cache.join(name));
            }
        }
    }
    let archive = archive.ok_or_else(|| Error("Arch keyring package differs".into()))?;
    let unpacked = private.join("keyring-files");
    files::create_directory(&unpacked, 0o755, 0)?;
    let output = process::run(
        "/usr/bin/bsdtar",
        &["-xf", utf8(&archive)?, "-C", utf8(&unpacked)?, KEYRINGS],
        &[],
        Duration::from_secs(120),
        65536,
    )?;
    require(
        output.status.success(),
        &process::refusal("Arch keyring unpacking", &output),
    )?;
    fs::remove_dir_all(&cache)?;
    Ok(unpacked.join(KEYRINGS))
}

/// Trust the keys of the newer keyring package after an update failed with `refused`,
/// if that was for an unknown signer. Returns whether that changed the trusted keys, so
/// that trying again makes sense.
///
/// The keys stay even if the update fails again: a packager trusted before signed them.
pub(crate) fn take(check: &Check, lock: &files::Lock, refused: &Error) -> bool {
    if !check.unknown_signer.get() {
        return false;
    }
    let taken = (|| {
        let Some(sha) = pending(&check.review)? else {
            return Ok(false);
        };
        let work = tempfile::Builder::new()
            .prefix("enzimos-keys-")
            .tempdir_in("/run")?;
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755))?;
        let private = work.path().join("private");
        files::create_directory(&private, 0o700, 0)?;
        let keyrings = unpack(check, sha, work.path(), &private)?;
        authority_publish::take_newer(lock, &keyrings)
    })();
    match taken {
        Ok(true) => {
            eprintln!("took the newer Arch package keys, because an update failed: {refused}");
            true
        }
        Ok(false) => false,
        Err(error) => {
            eprintln!("newer Arch package keys not taken: {error}");
            false
        }
    }
}

/// The result of trying again with newer keys. A failure reports `refused`, the first one.
pub(crate) fn again<T>(refused: &Error, result: Result<T>) -> Result<T> {
    result.map_err(|error| {
        eprintln!("update failed again with newer Arch package keys: {error}");
        if error.0.starts_with(UNTRUSTED) {
            return error;
        }
        Error(format!("unknown package signature key: {refused}"))
    })
}

#[test]
fn only_an_unknown_signer_asks_for_newer_keys() {
    for (log, expected) in [
        (
            "error: required key missing from keyring\nerror: unexpected error\n",
            true,
        ),
        (
            "error: linux: signature from \"A <a@archlinux.org>\" is unknown trust\n",
            true,
        ),
        (
            "error: linux: signature from \"A <a@archlinux.org>\" is invalid\n",
            false,
        ),
        ("error: failed to retrieve some files\n", false),
        ("error: not enough free disk space\n", false),
    ] {
        assert_eq!(unknown_signer(log.as_bytes()), expected, "{log}");
    }
    let review = serde_json::json!({"packages":[{"name":"linux","repo":"core"},{"name":"tool","repo":"own"}]});
    let log = "error: linux: key \"1\" is unknown\nerror: tool: key \"2\" is unknown\n";
    assert_eq!(
        untrusted_repository(log.as_bytes(), &review).unwrap(),
        "the key of the package repository own is not trusted on this computer: tool: key \"2\" is unknown"
    );
}
