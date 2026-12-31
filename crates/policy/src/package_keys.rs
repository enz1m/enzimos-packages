// SPDX-License-Identifier: MIT
//! Trusted package keys: an ordinary `pacman-key` store that the packages keep current.
//!
//! Keys are added by `pacman-key` in a private copy, and only its result is put in place.
//! The packaged key lists are added again whenever they or the store differ from the last
//! recorded state, which covers an update, a power cut and a damaged store. A managed
//! store, which trusted keys directly, becomes an ordinary one.
//!
//! A further release key needs its own `enzimos*.gpg` and `-trusted` pair of files.
use crate::{
    authority, authority_build, authority_mount, authority_publish, live_update, operation,
    subvolume,
};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::{fd::AsFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

const RECORD: &str = ".enzimos-keys.json";
/// The complete new files, while they are put in place.
const PENDING: &str = ".enzimos-pending";
/// The same while it is written or removed.
const PARTIAL: &str = ".enzimos-partial";
/// The store from before the placement, in `PENDING`.
const BEFORE: &str = "before.json";
/// Files of the store that could not be used, or were replaced by another kind.
const UNUSABLE: &str = ".enzimos-unusable";
/// The managed store from before it became an ordinary one.
const MANAGED: &str = ".enzimos-managed";
const SUFFIXES: [&str; 3] = [".gpg", "-trusted", "-revoked"];
/// The signing key that `pacman-key --init` makes.
const SIGNER: &str = "=Pacman Keyring Master Key <pacman@localhost>";
const PRIVATE: &str = "private-keys-v1.d";
/// GnuPG makes this ring where `pubring.gpg` is missing, and then prefers it.
const KEYBOX: &str = "pubring.kbx";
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
/// Fails while the files of the store do not belong together.
pub(crate) fn refresh(lock: Option<&files::Lock>) -> Result<()> {
    if recorded() {
        return Ok(());
    }
    let added = match lock {
        Some(lock) => authority_publish::refresh_locked(lock).map(drop),
        None => operation::lock_for_live_update()
            .and_then(|lock| authority_publish::refresh_locked(&lock).map(drop)),
    };
    if let Err(error) = added {
        if unfinished() {
            return Err(error);
        }
        eprintln!("packaged keys not added: {error}");
    }
    Ok(())
}

/// Whether the store is as recorded after the packaged keys were added.
pub(crate) fn recorded() -> bool {
    !unfinished()
        && files::read(&store().join(RECORD), 65536, Some(0), true).is_ok_and(|bytes| {
            state()
                .and_then(|state| json::canonical(&state))
                .is_ok_and(|state| state == bytes)
        })
}

/// Whether the files of the store do not belong together, because of a power cut.
pub(crate) fn unfinished() -> bool {
    store().join(PENDING).exists()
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

/// Whether the store trusts keys directly, without a signing key of this computer.
pub(crate) fn managed() -> bool {
    fs::read_to_string(store().join("gpg.conf"))
        .is_ok_and(|options| options.lines().any(|line| line == "trust-model direct"))
}

/// Add the packaged keys, unless the store is recorded as holding them. Files that GnuPG
/// cannot read are made anew. Any other failure leaves the store as it is.
pub(crate) fn packaged(lock: &files::Lock) -> Result<()> {
    if recorded() {
        return Ok(());
    }
    finish(lock)?;
    let (lists, names) = packaged_copy()?;
    let before = present(store(), true)?;
    let managed = managed();
    let (mut home, damaged) = copied()?;
    let mut own = Vec::new();
    if managed {
        let old = home;
        home = empty()?;
        own = own_keys(old.path(), home.path(), lists.path(), &names)?;
    }
    add(home.path(), lists.path(), &names, &own)?;
    if damaged {
        let aside = beside()?;
        for name in authority::FILES {
            copy(store(), &aside, name)?;
        }
        eprintln!("unreadable package keys made anew, add your own keys again if one is missing");
    }
    if managed {
        keep_managed()?;
    }
    place(lock, home.path(), &before)?;
    record()
}

/// Add the Arch keys in `lists`, from a newer keyring package than the installed one.
/// Returns whether that changed the keys.
pub(crate) fn newer(lock: &files::Lock, lists: &Path) -> Result<bool> {
    finish(lock)?;
    let complete = recorded();
    let before = present(store(), true)?;
    let (home, damaged) = copied()?;
    require(!damaged, "damaged package keys not extended")?;
    let keys = listing(home.path()).ok();
    add(home.path(), lists, &["archlinux".into()], &[])?;
    place(lock, home.path(), &before)?;
    if complete {
        record()?;
    }
    Ok(keys != Some(listing(home.path())?))
}

/// What the store in `directory` holds, to notice a change by someone else.
fn present(directory: &Path, single_link: bool) -> Result<Value> {
    let mut hashes = BTreeMap::new();
    for name in authority::FILES.into_iter().chain([KEYBOX]) {
        hashes.insert(name, hash(&directory.join(name), single_link)?);
    }
    Ok(value!(hashes))
}

/// Put the keys that a person added to the managed store `old` in the new `home`. Returns
/// those that the person trusted. Trust that came with a key list is not carried over.
fn own_keys(old: &Path, home: &Path, lists: &Path, names: &[String]) -> Result<Vec<String>> {
    let mut listed = authority::MASTERS.map(str::to_owned).to_vec();
    for name in names {
        let ring = lists.join(format!("{name}.gpg"));
        let shown =
            authority_build::gpg(old, &["--with-colons", "--show-keys", utf8(&ring)?], &[])?;
        listed.extend(primaries(&String::from_utf8_lossy(&shown)));
        for suffix in ["-revoked", "-trusted"] {
            let path = lists.join(format!("{name}{suffix}"));
            let keys = files::read_optional(&path, LIMIT, Some(0), true)?.unwrap_or_default();
            listed.extend(first_fields(&String::from_utf8_lossy(&keys)));
        }
    }
    // Packagers whom an earlier key list approved.
    let approved = files::read_optional(&store().join("approved.trust"), LIMIT, Some(0), true)?;
    listed.extend(first_fields(&String::from_utf8_lossy(
        &approved.unwrap_or_default(),
    )));
    let ring = authority_build::gpg(old, &["--with-colons", "--list-keys"], &[])?;
    let ring = String::from_utf8_lossy(&ring);
    let own = added_by_hand(&ring, &listed);
    if own.is_empty() {
        return Ok(own);
    }
    let mut args = vec!["--export-options", "export-local-sigs", "--export"];
    args.extend(own.iter().map(String::as_str));
    let keys = authority_build::gpg(old, &args, &[])?;
    let trust = authority_build::gpg(old, &["--export-ownertrust"], &[])?;
    let trusted = authority::trusted_local(&String::from_utf8_lossy(&trust), &BTreeSet::new())?;
    // The signing key that `pacman-key --init` made here, if someone ran it.
    copy_private(old, home)?;
    fs::write(home.join("pubring.gpg"), [])?;
    authority_build::gpg(
        home,
        &["--import-options", "import-local-sigs", "--import"],
        &keys,
    )?;
    // A signing key of an installation medium or an earlier store signs nothing here.
    let signers = authority_build::gpg_output(old, &["--with-colons", "--list-keys", SIGNER], &[])?;
    let signers = primaries(&String::from_utf8_lossy(&signers.stdout));
    let usable = usable(&ring);
    Ok(own
        .into_iter()
        .filter(|key| !signers.contains(key) && trusted.contains(key) && usable.contains(key))
        .collect())
}

/// Keys in `ring` that no key list names.
fn added_by_hand(ring: &str, listed: &[String]) -> Vec<String> {
    let mut keys = primaries(ring);
    keys.retain(|key| !listed.contains(key));
    keys
}

/// Fingerprints of the primary keys in a GnuPG listing.
fn primaries(listed: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut primary = false;
    for line in listed.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        match fields.as_slice() {
            ["pub" | "sec", ..] => primary = true,
            ["fpr", _, _, _, _, _, _, _, _, key, ..] if primary => {
                keys.push((*key).to_owned());
                primary = false;
            }
            _ => (),
        }
    }
    keys
}

/// Primary keys in a GnuPG listing that are not expired, revoked, disabled or invalid.
fn usable(listed: &str) -> Vec<String> {
    let rows = listed.lines().filter(|line| {
        let fields = line.split(':').collect::<Vec<_>>();
        fields[0] != "pub"
            || fields.len() > 11
                && !matches!(fields[1], "r" | "e" | "d" | "i")
                && !fields[11].contains('D')
    });
    primaries(&rows.collect::<Vec<_>>().join("\n"))
}

/// The first field of each entry in an ownertrust or revocation list.
fn first_fields(list: &str) -> Vec<String> {
    trust_lines(list)
        .into_iter()
        .filter_map(|line| line.split([':', ' ']).next().map(str::to_owned))
        .collect()
}

/// A copy of the packaged key lists as their packages shipped them, and their names.
fn packaged_copy() -> Result<(tempfile::TempDir, Vec<String>)> {
    let names = lists_in(packaged_lists())?;
    let members = names
        .iter()
        .flat_map(|name| SUFFIXES.map(|suffix| format!("{name}{suffix}")))
        .filter(|member| packaged_lists().join(member).exists())
        .collect::<Vec<_>>();
    live_update::runtime_repair::keyrings(&members)?;
    let lists = empty()?;
    for member in &members {
        copy(packaged_lists(), lists.path(), member)?;
    }
    let masters = lists.path().join("archlinux-trusted");
    if !masters.exists() {
        fs::write(
            masters,
            authority::MASTERS.map(|key| format!("{key}:4:\n")).concat(),
        )?;
    }
    Ok((lists, names))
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
        for suffix in SUFFIXES {
            let path = packaged_lists().join(format!("{name}{suffix}"));
            hashes.insert(utf8(&path)?.to_owned(), hash(&path, true)?);
        }
    }
    let mut private = private_keys(store())?;
    private.sort();
    Ok(value!({"lists":hashes,"store":present(store(), true)?,"private":private}))
}

fn hash(path: &Path, single_link: bool) -> Result<Value> {
    Ok(files::read_optional(path, LIMIT, Some(0), single_link)?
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

/// Whether GnuPG reads the keys and the trust data of `home`.
fn readable(home: &Path) -> Result<bool> {
    for args in [
        ["--no-auto-check-trustdb", "--list-keys"],
        ["--yes", "--check-trustdb"],
    ] {
        let output = authority_build::gpg_output(home, &args, &[])?;
        if !output.status.success() {
            // GnuPG reports a full file system like a damaged store.
            let empty = empty()?;
            let room = empty.path().join("room");
            fs::write(&room, vec![0; 16 * 1024 * 1024])?;
            fs::remove_file(&room)?;
            authority_build::gpg(empty.path(), &args, &[])?;
            require(
                output.status.code() == Some(2),
                &process::refusal("gpg", &output),
            )?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether GnuPG accepts the configuration of `home`.
fn configured(home: &Path) -> Result<bool> {
    let args = [
        "--homedir",
        utf8(home)?,
        "--batch",
        "--no-tty",
        "--no-autostart",
        "--list-keys",
    ];
    let output = process::run(
        "/usr/bin/gpg",
        &args,
        &[],
        Duration::from_secs(120),
        8 * 1024 * 1024,
    )?;
    Ok(output.status.success())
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

/// File names of the private keys in `home`, without those that hold none.
fn private_keys(home: &Path) -> Result<Vec<String>> {
    let directory = home.join(PRIVATE);
    let Ok(opened) = files::directory(&directory, Some(0)) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for name in files::directory_names(&opened, 256)? {
        let Some(name) = name.to_str().filter(|name| name.ends_with(".key")) else {
            continue;
        };
        let bytes = files::read(&directory.join(name), LIMIT, Some(0), true)?;
        if bytes.windows(11).any(|part| part == b"private-key") {
            keys.push(name.to_owned());
        }
    }
    Ok(keys)
}

/// A new home with an empty key ring.
fn empty() -> Result<tempfile::TempDir> {
    let home = tempfile::Builder::new()
        .prefix("enzimos-package-keys-")
        .tempdir_in("/run")?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    fs::write(home.path().join("pubring.gpg"), [])?;
    Ok(home)
}

/// A copy of the store with everything in it that GnuPG can read, and whether something
/// was left out. The copy has one key ring.
fn copied() -> Result<(tempfile::TempDir, bool)> {
    let home = empty()?;
    let mut damaged = false;
    for name in ["pubring.gpg", KEYBOX] {
        let Some(mut keys) = files::read_optional(&store().join(name), LIMIT, Some(0), true)?
        else {
            continue;
        };
        let alone = empty()?;
        fs::remove_file(alone.path().join("pubring.gpg"))?;
        fs::write(alone.path().join(name), &keys)?;
        let good = readable(alone.path())?;
        damaged |= !good;
        if name == KEYBOX {
            let args = ["--export-options", "export-local-sigs", "--export"];
            let output = authority_build::gpg_output(alone.path(), &args, &[])?;
            require(
                !good || output.status.success(),
                &process::refusal("gpg", &output),
            )?;
            keys = output.stdout;
        } else if good {
            fs::write(home.path().join(name), &keys)?;
            continue;
        }
        if !keys.is_empty() {
            let args = ["--import-options", "import-local-sigs", "--import"];
            let output = authority_build::gpg_output(home.path(), &args, &keys)?;
            require(
                !good || output.status.success(),
                &process::refusal("gpg", &output),
            )?;
        }
    }
    let trust = home.path().join("trustdb.gpg");
    if trust.exists() {
        fs::remove_file(&trust)?;
    }
    copy(store(), home.path(), "trustdb.gpg")?;
    if !readable(home.path())? {
        fs::remove_file(&trust)?;
        damaged = true;
    }
    copy(store(), home.path(), "gpg.conf")?;
    if !configured(home.path())? {
        require(readable(home.path())?, "GnuPG does not work")?;
        fs::remove_file(home.path().join("gpg.conf"))?;
        damaged = true;
    }
    // A person's own private key signs no package keys.
    copy_private(store(), home.path())?;
    let args = ["--with-colons", "--with-keygrip", "--list-keys", SIGNER];
    let signers = authority_build::gpg_output(home.path(), &args, &[])?;
    let signers = String::from_utf8_lossy(&signers.stdout);
    for name in private_keys(home.path())? {
        if !signers.contains(name.trim_end_matches(".key")) {
            fs::remove_file(home.path().join(PRIVATE).join(name))?;
        }
    }
    Ok((home, damaged))
}

fn copy_private(from: &Path, to: &Path) -> Result<()> {
    files::create_directory(&to.join(PRIVATE), 0o700, 0)?;
    for name in private_keys(from)? {
        copy(&from.join(PRIVATE), &to.join(PRIVATE), &name)?;
    }
    Ok(())
}

/// Add the key lists `names` to `home` and trust the keys `own`. It then trusts every
/// release key and enough packagers. A key in `own` that GnuPG does not accept, such as
/// one with an MD5 signature, would be refused each time and stays untrusted.
fn add(home: &Path, lists: &Path, names: &[String], own: &[String]) -> Result<()> {
    let added = populate(home, lists, names).and_then(|()| {
        let listed = authority_build::gpg(home, &["--with-colons", "--list-keys"], &[])?;
        let usable = usable(&String::from_utf8_lossy(&listed));
        own.iter()
            .filter(|key| usable.contains(key))
            .try_for_each(|key| pacman_key(home, &["--lsign-key", key]))
    });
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
        !home.join(KEYBOX).exists(),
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
    )?;
    require(configured(home)?, "GnuPG refuses its configuration")?;
    for key in own.iter().filter(|key| !trusted.contains(*key)) {
        eprintln!("GnuPG does not accept your package key {key}, which is no longer trusted");
    }
    // Not for GnuPG: other parts of the system expect this list beside the store.
    fs::write(
        home.join("approved.trust"),
        authority::trust(approved(home, lists, &trusted)?)?,
    )?;
    Ok(())
}

/// The packagers among the `trusted` keys. One that a key list no longer names stays
/// approved while trusted, and does not pass for a key that a person added.
fn approved(home: &Path, lists: &Path, trusted: &BTreeSet<String>) -> Result<BTreeSet<String>> {
    let ring = lists.join("archlinux.gpg");
    let mut arch = authority_build::gpg(home, &["--with-colons", "--show-keys", utf8(&ring)?], &[])
        .map(|shown| primaries(&String::from_utf8_lossy(&shown)))?;
    let before = files::read_optional(&store().join("approved.trust"), LIMIT, Some(0), true)?;
    let release = release_keys()?;
    arch.extend(
        first_fields(&String::from_utf8_lossy(&before.unwrap_or_default()))
            .into_iter()
            .filter(|key| !release.contains(key)),
    );
    Ok(trusted
        .iter()
        .filter(|key| arch.contains(key) && !authority::MASTERS.contains(&key.as_str()))
        .cloned()
        .collect())
}

/// Trust a signing key of `home` ultimately, whatever a managed store had made of that.
fn trust_signer(home: &Path) -> Result<()> {
    let keys = authority_build::gpg(home, &["--with-colons", "--list-secret-keys"], &[])?;
    let keys = primaries(&String::from_utf8_lossy(&keys));
    require(!keys.is_empty(), "no key to sign package keys with")?;
    let trust = authority_build::gpg(home, &["--export-ownertrust"], &[])?;
    let trust = String::from_utf8_lossy(&trust);
    let ultimate = keys
        .iter()
        .map(|key| format!("{key}:6:"))
        .collect::<Vec<_>>();
    if !trust
        .lines()
        .any(|line| ultimate.iter().any(|key| key == line))
    {
        let trust = ultimate.join("\n") + "\n";
        authority_build::gpg(home, &["--import-ownertrust"], trust.as_bytes())?;
    }
    Ok(())
}

/// `pacman-key` ignores failed imports, so both kinds are repeated with a checked result.
fn populate(home: &Path, lists: &Path, names: &[String]) -> Result<()> {
    pacman_key(home, &["--init"])?;
    trust_signer(home)?;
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

/// A new directory beside the store for files that are taken out of it.
fn beside() -> Result<PathBuf> {
    let mut aside = store().join(UNUSABLE);
    let mut number = 1;
    while aside.exists() {
        number += 1;
        aside = store().join(format!("{UNUSABLE}-{number}"));
    }
    files::create_directory(&aside, 0o700, 0)?;
    Ok(aside)
}

/// Keep the managed store, once.
fn keep_managed() -> Result<()> {
    let kept = store().join(MANAGED);
    if kept.exists() {
        return Ok(());
    }
    let partial = store().join(format!("{MANAGED}-partial"));
    if partial.exists() {
        fs::remove_dir_all(&partial)?;
    }
    files::create_directory(&partial, 0o700, 0)?;
    for name in authority::FILES.into_iter().chain(["gpg-agent.conf"]) {
        copy(store(), &partial, name)?;
    }
    copy_private(store(), &partial)?;
    sync()?;
    fs::rename(&partial, &kept)?;
    sync()
}

/// Put the files of `home` in place, all or none after a power cut. Once that has begun,
/// it needs no more room on the disk.
fn place(lock: &files::Lock, home: &Path, before: &Value) -> Result<()> {
    lock.recheck()?;
    let known = private_keys(store())?;
    for name in private_keys(home)? {
        if !known.contains(&name) {
            files::ensure_directory(&store().join(PRIVATE), 0o700, 0)?;
            copy(&home.join(PRIVATE), &store().join(PRIVATE), &name)?;
        }
    }
    if !store().join("gpg-agent.conf").exists() {
        put(home, store(), "gpg-agent.conf")?;
    }
    let partial = store().join(PARTIAL);
    if partial.exists() {
        fs::remove_dir_all(&partial)?;
    }
    files::create_directory(&partial, 0o700, 0)?;
    for name in authority::FILES {
        put(home, &partial, name)?;
    }
    fs::write(partial.join(BEFORE), json::canonical(before)?)?;
    sync()?;
    require(
        present(store(), true)? == *before,
        "the package keys were changed at the same time",
    )?;
    fs::rename(&partial, store().join(PENDING))?;
    finish(lock)
}

fn put(from: &Path, to: &Path, name: &str) -> Result<()> {
    let bytes = files::read(&from.join(name), LIMIT, Some(0), true)?;
    files::atomic_bounded(&to.join(name), &bytes, 0o644, Some(0), true, LIMIT)
}

/// Whether the files in `pending` are complete, and `now` only differs from the store
/// they were made from in those already in place.
fn continues(before: &Value, now: &Value, pending: &Value) -> bool {
    authority::FILES.iter().all(|name| {
        !pending[name].is_null() && (now[name] == before[name] || now[name] == pending[name])
    }) && (now[KEYBOX].is_null() || now[KEYBOX] == before[KEYBOX])
}

/// Finish putting complete files in place. They are dropped when someone changed the
/// store in between, or when one of them is missing.
fn finish(lock: &files::Lock) -> Result<()> {
    let pending = store().join(PENDING);
    let partial = store().join(PARTIAL);
    if !pending.exists() {
        // What is left of finished files are further links to those in place.
        if partial.exists() {
            fs::remove_dir_all(&partial)?;
        }
        return Ok(());
    }
    lock.recheck()?;
    sync()?;
    let link = store().join(".enzimos-link");
    let before = fs::read(pending.join(BEFORE))
        .ok()
        .and_then(|bytes| json::decode(&bytes, 65536).ok())
        .unwrap_or_default();
    if continues(
        &before,
        &present(store(), false)?,
        &present(&pending, false)?,
    ) {
        for name in authority::FILES {
            if link.exists() {
                fs::remove_file(&link)?;
            }
            fs::hard_link(pending.join(name), &link)?;
            fs::rename(&link, store().join(name))?;
        }
        if store().join(KEYBOX).exists() {
            fs::rename(store().join(KEYBOX), beside()?.join(KEYBOX))?;
        }
    } else {
        eprintln!("package keys changed since an interrupted refresh, which starts again");
    }
    // Renaming a link to a file that is already in place leaves both.
    if link.exists() {
        fs::remove_file(&link)?;
    }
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
fn an_interrupted_placement_keeps_later_changes() {
    let files = |ring: &str, trust: &str| value!({"pubring.gpg":ring,"trustdb.gpg":trust,"gpg.conf":"c","approved.trust":"a",KEYBOX:null});
    let (before, new) = (files("old", "old"), files("new", "new"));
    assert!(continues(&before, &before, &new));
    assert!(continues(&before, &files("new", "old"), &new));
    assert!(!continues(&before, &files("edited", "old"), &new));
    let mut lacking = new.clone();
    lacking["trustdb.gpg"] = Value::Null;
    assert!(!continues(&before, &before, &lacking));
}

#[test]
fn trust_files_can_have_comments() {
    assert_eq!(trust_lines("# release\n\nABCD:5:\n"), ["ABCD:5:"]);
}

#[test]
fn an_unusable_key_is_not_signed() {
    let long = "A".repeat(64);
    let listed = format!(
        "pub:-:448:22:1::::-:::scSC:\nfpr:::::::::{long}:\npub:e:255:22:2::::-:::sc:\nfpr:::::::::EXPIRED:\n\
         sub:e:255:18:3::::::\nfpr:::::::::PART:\npub:-:255:22:4::::-:::scD:\nfpr:::::::::DISABLED:\n"
    );
    assert_eq!(usable(&listed), [long]);
}

#[test]
fn a_key_that_a_list_names_is_not_a_persons_own() {
    let ring = "pub:-:255:22:1::::-:::\nfpr:::::::::RETIRED:\nsub:-:255:18:2::::::\nfpr:::::::::PART:\n\
                pub:-:255:22:3::::-:::\nfpr:::::::::REVOKED:\npub:-:255:22:4::::-:::\nfpr:::::::::OWN:\n";
    let mut listed = first_fields("RETIRED:5:\n");
    listed.extend(first_fields("# keys\nREVOKED\n"));
    assert_eq!(added_by_hand(ring, &listed), ["OWN"]);
}
