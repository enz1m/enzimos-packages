// SPDX-License-Identifier: MIT
//! Trusted package keys on boards, whose store `pacman-key` made at installation.
//!
//! It holds a private signing key and no list of approved packagers, so the managed
//! authority cannot rebuild it. Keys are added by `pacman-key` in a private copy, and
//! only its public files are put in place. The packaged key lists are added again
//! whenever they or the store differ from the last recorded state, which covers an
//! update, a power cut and a damaged store.
//!
//! A further release key needs its own `enzimos*.gpg` and `-trusted` pair of files.
use crate::{authority, authority_build, authority_mount, live_update, operation, subvolume};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::{fd::AsFd, unix::fs::PermissionsExt},
    path::Path,
    time::Duration,
};

const RECORD: &str = ".enzimos-keys.json";
/// A complete pair of public files that is being put in place.
const PENDING: &str = ".enzimos-pending";
/// The same while it is written or removed.
const PARTIAL: &str = ".enzimos-partial";
/// The public files of the last store that had to be made anew.
const UNUSABLE: &str = ".enzimos-unusable";
const PUBLIC: [&str; 2] = ["pubring.gpg", "trustdb.gpg"];
const CONFIG: [&str; 2] = ["gpg.conf", "gpg-agent.conf"];
const PRIVATE: &str = "private-keys-v1.d";
/// GnuPG makes this ring where `pubring.gpg` is missing, and then prefers it.
const OTHER_RING: &str = "pubring.kbx";
const LIMIT: usize = 32 * 1024 * 1024;

fn store() -> &'static Path {
    Path::new(authority_mount::PATH)
}

fn packaged_lists() -> &'static Path {
    Path::new(authority_build::KEYRINGS)
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error("package key path encoding".into()))
}

/// Before a check: an installed update can have brought newer keys than the trusted ones.
/// The check goes on with the present keys when they cannot be added now.
///
/// # Errors
///
/// Fails while the two public files of the store do not belong together.
pub(crate) fn refresh(lock: Option<&files::Lock>) -> Result<()> {
    if recorded() {
        return Ok(());
    }
    let added = match lock {
        Some(lock) => packaged(lock),
        None => operation::lock_for_live_update().and_then(|lock| packaged(&lock)),
    };
    if let Err(error) = added {
        if store().join(PENDING).exists() {
            return Err(error);
        }
        eprintln!("packaged keys not added: {error}");
    }
    Ok(())
}

/// Whether the store is as recorded after the packaged keys were added.
fn recorded() -> bool {
    !store().join(PENDING).exists()
        && files::read(&store().join(RECORD), 65536, Some(0), true).is_ok_and(|bytes| {
            state()
                .and_then(|state| json::canonical(&state))
                .is_ok_and(|state| state == bytes)
        })
}

fn record() -> Result<()> {
    files::atomic(
        &store().join(RECORD),
        &json::canonical(&state()?)?,
        0o600,
        Some(0),
        true,
    )
}

/// Add the packaged keys, unless the store is recorded as holding them. Only a store
/// that is itself unusable is made anew, without the keys that a person added.
pub(crate) fn packaged(lock: &files::Lock) -> Result<()> {
    if recorded() {
        return Ok(());
    }
    finish(lock)?;
    live_update::runtime_repair::keyrings()?;
    let lists = packaged_lists();
    let names = lists_in(lists)?;
    let mut home = copied()?;
    if let Err(error) = add(home.path(), lists, &names) {
        if usable()? {
            return Err(error);
        }
        home = empty()?;
        add(home.path(), lists, &names)?;
        set_aside()?;
        eprintln!("unusable package keys made anew, add your own keys again: {error}");
    }
    place(lock, home.path())?;
    record()
}

/// Add the Arch keys in `lists`, from a newer keyring package than the installed one.
/// Returns whether that changed the keys.
pub(crate) fn newer(lock: &files::Lock, lists: &Path) -> Result<bool> {
    finish(lock)?;
    let complete = recorded();
    let home = copied()?;
    let before = listing(home.path()).ok();
    add(home.path(), lists, &["archlinux".into()])?;
    place(lock, home.path())?;
    if complete {
        record()?;
    }
    Ok(before != Some(listing(home.path())?))
}

/// Names of the key lists of Arch and enzimOS in `lists`.
fn lists_in(lists: &Path) -> Result<Vec<String>> {
    let mut names = files::directory_names(&files::directory(lists, Some(0))?, 64)?
        .into_iter()
        .filter_map(|name| name.to_str()?.strip_suffix(".gpg").map(str::to_owned))
        .filter(|name| name == "archlinux" || name.starts_with("enzimos"))
        .collect::<Vec<_>>();
    names.sort();
    require(
        names.iter().any(|name| name == "archlinux") && names.len() > 1,
        "packaged key lists missing",
    )?;
    Ok(names)
}

fn state() -> Result<Value> {
    let mut hashes = BTreeMap::new();
    for name in lists_in(packaged_lists())? {
        for suffix in [".gpg", "-trusted", "-revoked"] {
            let path = packaged_lists().join(format!("{name}{suffix}"));
            hashes.insert(utf8(&path)?.to_owned(), hash(&path)?);
        }
    }
    for name in PUBLIC.into_iter().chain([OTHER_RING]) {
        hashes.insert(name.to_owned(), hash(&store().join(name))?);
    }
    Ok(value!(hashes))
}

fn hash(path: &Path) -> Result<Value> {
    Ok(files::read_optional(path, LIMIT, Some(0), true)?
        .map_or(Value::Null, |bytes| value!(json::sha256(&bytes))))
}

/// Keys that the enzimOS packages declare as release keys.
fn release_keys() -> Result<Vec<String>> {
    let mut keys = Vec::new();
    for name in lists_in(packaged_lists())? {
        let path = packaged_lists().join(format!("{name}-trusted"));
        if name != "archlinux"
            && let Some(trust) = files::read_optional(&path, 4096, Some(0), true)?
        {
            for line in trust_lines(&String::from_utf8_lossy(&trust)) {
                keys.push(
                    authority::fingerprint(line.split(':').next().unwrap_or_default())?.into(),
                );
            }
        }
    }
    require(!keys.is_empty(), "enzimOS release key missing")?;
    Ok(keys)
}

/// Entries of an ownertrust file. `pacman-key` skips comments and empty lines, but GnuPG
/// refuses an empty one.
fn trust_lines(trust: &str) -> Vec<&str> {
    trust
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Every key with its validity and expiry, and the fingerprints of the trusted ones.
type Listing = (Vec<String>, BTreeSet<String>);

fn listing(home: &Path) -> Result<Listing> {
    let listed = authority_build::gpg(home, &["--with-colons", "--list-keys"], &[])?;
    Ok(listed_keys(&String::from_utf8_lossy(&listed)))
}

fn listed_keys(listed: &str) -> Listing {
    let mut keys = Vec::new();
    let mut trusted = BTreeSet::new();
    let mut valid = false;
    for line in listed.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        match fields.as_slice() {
            [kind @ ("pub" | "sub"), validity, _, _, id, _, expiry, ..] => {
                valid = *kind == "pub" && matches!(*validity, "f" | "u");
                keys.push(format!("{id} {validity} {expiry}"));
            }
            ["fpr", _, _, _, _, _, _, _, _, fingerprint, ..] if valid => {
                trusted.insert((*fingerprint).to_owned());
                valid = false;
            }
            _ => (),
        }
    }
    (keys, trusted)
}

/// Whether GnuPG reads the store and trusts a release key in it. An error means that
/// this could not be found out.
fn usable() -> Result<bool> {
    let home = copied()?;
    if PUBLIC.iter().any(|name| !home.path().join(name).exists()) {
        return Ok(false);
    }
    // GnuPG reports a full file system like a damaged store.
    let room = home.path().join("room");
    fs::write(&room, vec![0; 1024 * 1024])?;
    fs::remove_file(&room)?;
    let output = authority_build::gpg_output(
        home.path(),
        &["--no-auto-check-trustdb", "--with-colons", "--list-keys"],
        &[],
    )?;
    let refusal = process::refusal("gpg", &output);
    require(output.status.code().is_some(), &refusal)?;
    let (_, trusted) = listed_keys(&String::from_utf8_lossy(&output.stdout));
    Ok(output.status.success() && release_keys()?.iter().any(|key| trusted.contains(key)))
}

fn pacman_key(home: &Path, args: &[&str]) -> Result<()> {
    let mut all = vec!["--gpgdir", utf8(home)?];
    all.extend(args);
    let output = process::run(
        "/usr/bin/pacman-key",
        &all,
        &[],
        Duration::from_secs(300),
        1024 * 1024,
    )?;
    require(
        output.status.success(),
        &process::refusal("pacman-key", &output),
    )
}

fn copy(from: &Path, to: &Path, name: &str) -> Result<()> {
    if let Some(bytes) = files::read_optional(&from.join(name), LIMIT, Some(0), true)? {
        files::atomic_bounded(&to.join(name), &bytes, 0o600, Some(0), true, LIMIT)?;
    }
    Ok(())
}

fn private_keys(home: &Path) -> Result<Vec<String>> {
    let Ok(directory) = files::directory(&home.join(PRIVATE), Some(0)) else {
        return Ok(Vec::new());
    };
    Ok(files::directory_names(&directory, 256)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.ends_with(".key"))
        .collect())
}

fn empty() -> Result<tempfile::TempDir> {
    let home = tempfile::Builder::new()
        .prefix("enzimos-board-keys-")
        .tempdir_in("/run")?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    Ok(home)
}

fn copied() -> Result<tempfile::TempDir> {
    let home = empty()?;
    for name in PUBLIC.into_iter().chain(CONFIG) {
        copy(store(), home.path(), name)?;
    }
    files::create_directory(&home.path().join(PRIVATE), 0o700, 0)?;
    for name in private_keys(store())? {
        copy(&store().join(PRIVATE), &home.path().join(PRIVATE), &name)?;
    }
    Ok(home)
}

/// Add the key lists `names` to `home`, which then trusts every release key and enough
/// packagers.
fn add(home: &Path, lists: &Path, names: &[String]) -> Result<()> {
    let added = populate(home, lists, names);
    let stopped = process::run(
        "/usr/bin/gpgconf",
        &["--homedir", utf8(home)?, "--kill", "all"],
        &[],
        Duration::from_secs(30),
        65536,
    );
    if !stopped.is_ok_and(|output| output.status.success()) {
        eprintln!("GnuPG agent for the package keys not stopped");
    }
    added?;
    require(
        !home.join(OTHER_RING).exists(),
        "pacman-key made another kind of key ring",
    )?;
    // Otherwise GnuPG sees nothing to do when the ring is newer than the trust data.
    authority_build::gpg(home, &["--yes", "--check-trustdb"], &[])?;
    let (_, trusted) = listing(home)?;
    require(
        release_keys()?.iter().all(|key| trusted.contains(key)),
        "the enzimOS release key would not be trusted",
    )?;
    require(
        trusted.len() >= authority::MINIMUM_APPROVED,
        "implausibly few trusted packagers",
    )
}

/// `pacman-key` ignores failed imports, so both kinds are repeated with a checked result.
fn populate(home: &Path, lists: &Path, names: &[String]) -> Result<()> {
    pacman_key(home, &["--init"])?;
    let mut args = vec!["--populate-from", utf8(lists)?, "--populate"];
    args.extend(names.iter().map(String::as_str));
    pacman_key(home, &args)?;
    for name in names {
        let ring = lists.join(format!("{name}.gpg"));
        authority_build::gpg(home, &["--import", utf8(&ring)?], &[])?;
        let trust = lists.join(format!("{name}-trusted"));
        if let Some(trust) = files::read_optional(&trust, 65536, Some(0), true)? {
            let trust = trust_lines(&String::from_utf8_lossy(&trust)).join("\n") + "\n";
            authority_build::gpg(home, &["--import-ownertrust"], trust.as_bytes())?;
        }
    }
    Ok(())
}

fn sync() -> Result<()> {
    subvolume::sync(files::directory(store(), Some(0))?.as_fd())
}

/// Keep the public files of an unusable store beside it.
fn set_aside() -> Result<()> {
    let aside = store().join(UNUSABLE);
    files::ensure_directory(&aside, 0o700, 0)?;
    for name in PUBLIC {
        copy(store(), &aside, name)?;
    }
    sync()
}

/// Put the public files of `home` in place, both or neither after a power cut.
fn place(lock: &files::Lock, home: &Path) -> Result<()> {
    lock.recheck()?;
    let known = private_keys(store())?;
    for name in private_keys(home)? {
        if !known.contains(&name) {
            files::ensure_directory(&store().join(PRIVATE), 0o700, 0)?;
            copy(&home.join(PRIVATE), &store().join(PRIVATE), &name)?;
        }
    }
    for name in CONFIG {
        if !store().join(name).exists() {
            put(home, name)?;
        }
    }
    let partial = store().join(PARTIAL);
    if partial.exists() {
        fs::remove_dir_all(&partial)?;
    }
    files::create_directory(&partial, 0o700, 0)?;
    for name in PUBLIC {
        require(home.join(name).exists(), "public package keys missing")?;
        copy(home, &partial, name)?;
    }
    sync()?;
    fs::rename(&partial, store().join(PENDING))?;
    finish(lock)
}

fn put(from: &Path, name: &str) -> Result<()> {
    let bytes = files::read(&from.join(name), LIMIT, Some(0), true)?;
    files::atomic_bounded(&store().join(name), &bytes, 0o644, Some(0), true, LIMIT)
}

/// Finish putting a complete pair in place.
fn finish(lock: &files::Lock) -> Result<()> {
    let pending = store().join(PENDING);
    if !pending.exists() {
        return Ok(());
    }
    lock.recheck()?;
    sync()?;
    for name in PUBLIC {
        put(&pending, name)?;
    }
    if store().join(OTHER_RING).exists() {
        let aside = store().join(UNUSABLE);
        files::ensure_directory(&aside, 0o700, 0)?;
        fs::rename(store().join(OTHER_RING), aside.join(OTHER_RING))?;
    }
    let partial = store().join(PARTIAL);
    if partial.exists() {
        fs::remove_dir_all(&partial)?;
    }
    sync()?;
    fs::rename(&pending, &partial)?;
    sync()?;
    fs::remove_dir_all(&partial)?;
    Ok(())
}

#[test]
fn trust_files_can_have_comments() {
    assert_eq!(trust_lines("# release\n\nABCD:5:\n"), ["ABCD:5:"]);
}
