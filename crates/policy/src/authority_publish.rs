// SPDX-License-Identifier: MIT
//! Publish one reviewed legacy ring under both policy and package-manager locks.
use crate::{
    authority, authority_build, authority_mount, authority_record, control_record,
    control_registry, operation, package_keys, pacman_lock::PacmanLock, recovery_journal::Records,
    storage_runtime, subvolume, transition_idle,
};
use enzimos_platform::{Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    os::fd::AsFd,
    path::{Path, PathBuf},
};
const BUILDS: &str = "/run/enzimos/authority-builds";

/// Build and publish a refreshed package authority while `lock` is held.
///
/// # Errors
///
/// Fails when the authority changes during publication or a build step fails.
pub fn refresh_locked(lock: &files::Lock) -> Result<Value> {
    let refreshed = PacmanLock::reconcile(lock).and_then(|mut package_lock| {
        package_keys::packaged(lock)?;
        package_lock.close()
    });
    match refreshed {
        Ok(()) => Ok(value!({"status":"authority-refreshed"})),
        // The managed store stays in use, and the next refresh tries again.
        Err(error) if package_keys::managed() && !package_keys::unfinished() => {
            eprintln!("package keys stay in the managed store for now: {error}");
            Ok(value!({"status":"authority-unchanged"}))
        }
        Err(error) => Err(error),
    }
}

/// Trust the keys in `keyrings`. Returns whether they differ from those trusted before.
pub(crate) fn take_newer(lock: &files::Lock, keyrings: &Path) -> Result<bool> {
    if package_keys::managed() {
        return Ok(publish(lock, keyrings)?["status"] == "authority-refreshed");
    }
    let mut package_lock = PacmanLock::reconcile(lock)?;
    let changed = package_keys::newer(lock, keyrings)?;
    package_lock.close()?;
    Ok(changed)
}

fn publish(lock: &files::Lock, keyrings: &Path) -> Result<Value> {
    operation::root_only()?;
    let mut package_lock = PacmanLock::reconcile(lock)?;
    let id = format!("authority-{}", files::random_hex(16)?);
    let mut snapshot = transition_idle::Snapshot::authority_refresh(&id)?;
    let mounted = authority_mount::Authority::observe(&snapshot.guard)?;
    let current = mounted.files()?;
    let before = mounted.hashes()?;
    let workspace = Path::new(BUILDS);
    files::ensure_directory(workspace, 0o700, 0)?;
    let work = tempfile::Builder::new()
        .prefix("refresh-")
        .tempdir_in(workspace)?;
    let prepared = authority_build::build(
        Path::new(authority_mount::PATH),
        keyrings,
        &work.path().join("build"),
        0,
    )?;
    mounted.recheck(&snapshot.guard)?;
    snapshot.recheck()?;
    package_lock.recheck()?;
    prepared.recheck()?;
    require(
        mounted.hashes()? == before,
        "authority changed during publication review",
    )?;
    let final_files = prepared.files();
    let after = prepared.hashes();
    if prepared.trusted_before
        && ["pubring.gpg", "approved.trust"]
            .iter()
            .all(|name| before[name] == after[name])
    {
        package_lock.close()?;
        return Ok(value!({"status":"authority-unchanged"}));
    }
    let mut record = value!({"schema":1,"id":id,"phase":"intent","boot":operation::boot_id()?,"filesystem_uuid":snapshot.guard.configuration["filesystem_uuid"],"authority":mounted.identity(),"before":before,"after":after,"approved":prepared.approved,"local":prepared.local,"summary":prepared.summary});
    authority_record::validate(&record, &id)?;
    let directory = journals();
    let journals = files::ensure_directory(&directory, 0o700, 0)?;
    require(
        mount_identity::id(journals.as_fd(), true)? == snapshot.guard.control_mount_id(),
        "authority journal left retained control storage",
    )?;
    let name = format!("{id}.json");
    let journal = directory.join(&name);
    files::atomic(&journal, &json::canonical(&record)?, 0o600, Some(0), false)?;
    snapshot.authority_checkpoint(&id, &record)?;
    // Keep original bytes; never reuse an earlier diagnostic directory.
    let backup = previous(&id);
    files::create_directory(&backup, 0o700, 0)?;
    for name in authority::FILES {
        mounted.recheck(&snapshot.guard)?;
        snapshot.recheck()?;
        package_lock.recheck()?;
        prepared.recheck()?;
        files::atomic_bounded(
            &backup.join(name),
            &current[name],
            if name == "gpg.conf" { 0o644 } else { 0o600 },
            Some(0),
            false,
            8 * 1024 * 1024,
        )?;
    }
    require(
        mounted.hashes()? == before,
        "authority drift before publication",
    )?;
    package_lock.retain_on_failure()?;
    record["phase"] = value!("publishing");
    files::atomic(&journal, &json::canonical(&record)?, 0o600, Some(0), true)?;
    snapshot.authority_checkpoint(&id, &record)?;
    let attempted: Result<()> = (|| {
        for (index, name) in authority::FILES.iter().enumerate() {
            mounted.recheck(&snapshot.guard)?;
            snapshot.recheck()?;
            package_lock.recheck()?;
            prepared.recheck_material()?;
            require(
                control_record::read(
                    &journals,
                    Path::new(&format!("{id}.json")),
                    2 * 1024 * 1024,
                    snapshot.guard.control_mount_id(),
                )? == record,
                "authority publication journal changed",
            )?;
            require(
                mounted.hashes()? == authority_record::prefix(&before, &after, index)?,
                "authority publication prefix changed; retained for review",
            )?;
            files::atomic_bounded(
                &Path::new(authority_mount::PATH).join(name),
                &final_files[*name],
                if *name == "gpg.conf" { 0o644 } else { 0o600 },
                Some(0),
                true,
                8 * 1024 * 1024,
            )?;
            require(
                mounted.hashes()? == authority_record::prefix(&before, &after, index + 1)?,
                "authority publication readback changed",
            )?;
        }
        mounted.recheck(&snapshot.guard)?;
        prepared.recheck_material()?;
        snapshot.recheck()?;
        package_lock.recheck()?;
        require(
            mounted.hashes()? == after,
            "published authority differs from review",
        )?;
        subvolume::sync(snapshot.guard.control().as_fd())?;
        Ok(())
    })();
    // A failed attempt is never rolled forward. It blocks until `recover_locked` undid it.
    record["phase"] = value!(if attempted.is_ok() {
        "complete"
    } else {
        "uncertain"
    });
    files::atomic(&journal, &json::canonical(&record)?, 0o600, Some(0), true)?;
    snapshot.authority_checkpoint(&id, &record)?;
    attempted?;
    package_lock.close()?;
    let mut summary = prepared.summary;
    summary["status"] = value!("authority-refreshed");
    Ok(summary)
}

fn previous(id: &str) -> PathBuf {
    Path::new(authority_mount::PATH).join(format!(".native-previous-{id}"))
}

/// The files in `backup`, checked against the recorded hashes `before`.
fn saved(backup: &Path, before: &Value, owner: u32) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut saved = BTreeMap::new();
    for name in authority::FILES {
        let body = files::read(&backup.join(name), 8 * 1024 * 1024, Some(owner), true)?;
        require(
            before[name] == json::sha256(&body),
            "saved package authority differs from its record",
        )?;
        saved.insert(name.to_owned(), body);
    }
    Ok(saved)
}

fn restore(authority: &Path, saved: &BTreeMap<String, Vec<u8>>, owner: u32) -> Result<()> {
    for (name, body) in saved {
        files::atomic_bounded(
            &authority.join(name),
            body,
            if name == "gpg.conf" { 0o644 } else { 0o600 },
            Some(owner),
            true,
            8 * 1024 * 1024,
        )?;
    }
    Ok(())
}

fn records(guard: &storage_runtime::Guard) -> Result<Records> {
    control_registry::read(
        guard,
        "authority-refresh",
        authority_record::MAXIMUM,
        authority_record::validate,
    )
}

fn journals() -> PathBuf {
    Path::new(operation::CONTROL).join("authority-refresh")
}

/// Names of record files that were being written at a power cut.
fn half_written() -> Vec<std::ffi::OsString> {
    let names = std::fs::read_dir(journals())
        .into_iter()
        .flatten()
        .flatten();
    names
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().starts_with(".enzimos-write-"))
        .collect()
}

/// Whether a refresh was cut short, or a record of one cannot be read.
pub(crate) fn interrupted() -> bool {
    journals().is_dir()
        && (!half_written().is_empty()
            || storage_runtime::Guard::observe().is_ok_and(|guard| {
                records(&guard).map_or(true, |rows| rows.values().any(|r| r["phase"] != "complete"))
            }))
}

/// Whether the keys are entirely those before or after the refresh in `record`.
fn whole(guard: &storage_runtime::Guard, record: &Value) -> Result<bool> {
    let hashes = authority_mount::Authority::observe(guard)?.hashes()?;
    Ok(hashes == record["before"] || hashes == record["after"])
}

/// Refuse to trust packages while only a part of the keys is replaced.
pub(crate) fn consistent() -> Result<()> {
    if !journals().is_dir() {
        return Ok(());
    }
    let guard = storage_runtime::Guard::observe()?;
    for record in records(&guard)?.values() {
        require(
            matches!(record["phase"].as_str(), Some("complete" | "intent"))
                || whole(&guard, record)?,
            "the trusted package keys are only partly refreshed",
        )?;
    }
    Ok(())
}

/// Replace the trusted keys by `keys`, or by those of the installed keyring packages.
fn replace(
    guard: &storage_runtime::Guard,
    package_lock: &mut PacmanLock,
    keys: Result<BTreeMap<String, Vec<u8>>>,
) -> Result<()> {
    let authority = Path::new(authority_mount::PATH);
    let mounted = authority_mount::Authority::observe(guard)?;
    let keys = keys.or_else(|error| {
        eprintln!("the saved package keys cannot be used: {error}");
        crate::live_update::runtime_repair::keyrings(&[])?;
        let work = Path::new(BUILDS);
        files::ensure_directory(work, 0o700, 0)?;
        let work = work.join(format!("repair-{}", files::random_hex(16)?));
        let keys = authority_build::shipped(Path::new(authority_build::KEYRINGS), &work)?.files();
        eprintln!("package keys reset to those of enzimOS and Arch; add your own keys again");
        Ok::<_, enzimos_platform::Error>(keys)
    })?;
    mounted.recheck(guard)?;
    package_lock.retain_on_failure()?;
    restore(authority, &keys, 0)?;
    require(
        mounted.files()? == keys,
        "restored package authority differs",
    )?;
    subvolume::sync(files::directory(authority, Some(0))?.as_fd())
}

/// Undo an interrupted publication and owe a new refresh. The caller holds the
/// operation lock, so no refresh is running. It can be repeated.
pub(crate) fn recover_locked(lock: &files::Lock, package_lock: &mut PacmanLock) -> Result<()> {
    lock.recheck()?;
    let guard = storage_runtime::Guard::observe()?;
    for name in half_written() {
        files::remove_tree(&files::directory(&journals(), Some(0))?, &name, 1)?;
    }
    let records = match records(&guard) {
        Ok(records) => records,
        // A damaged record may have replaced a part of the keys, and names no earlier
        // ones. One that cannot be read only fails this attempt.
        Err(error) => {
            let directory = files::directory(&journals(), Some(0))?;
            let mut damaged = false;
            for name in files::directory_names(&directory, 256)? {
                let path = journals().join(name);
                let bytes = files::read(&path, 2 * 1024 * 1024, Some(0), true)?;
                let id = path.file_stem().unwrap_or_default().to_string_lossy();
                damaged |= json::decode(&bytes, 2 * 1024 * 1024)
                    .and_then(|record| authority_record::validate(&record, &id))
                    .is_err();
            }
            require(damaged, &error.0)?;
            guard.recheck()?;
            replace(&guard, package_lock, Err(error))?;
            files::remove_tree(guard.control(), "authority-refresh".as_ref(), 4096)?;
            return subvolume::sync(guard.control().as_fd());
        }
    };
    let boot = operation::boot_id()?;
    let mut again = false;
    for (id, record) in records.iter().filter(|(_, r)| r["phase"] != "complete") {
        // Nothing was replaced before the publishing phase.
        if record["phase"] != "intent" {
            match saved(&previous(id), &record["before"], 0) {
                Err(_) if whole(&guard, record).unwrap_or(false) => (),
                keys => replace(&guard, package_lock, keys)?,
            }
        }
        again |= record["boot"] != boot;
        crate::deferred_runtime::contended("authority")?;
        let journals = files::directory(&journals(), Some(0))?;
        files::remove_tree(&journals, format!("{id}.json").as_ref(), 1)?;
        subvolume::sync(guard.control().as_fd())?;
        eprintln!("restored the trusted package keys after an interrupted refresh");
    }
    if again {
        // The owed marker repeats it on the next start if this fails.
        let _ = operation::query(
            "/usr/bin/systemctl",
            &["start", "--no-block", "enzimos-authority-refresh.service"],
            std::time::Duration::from_secs(30),
            65536,
            &[0],
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interrupted_publication_gets_all_saved_files_back() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let owner = enzimos_platform::process_identity::effective_uid();
        let backup = dir.path().join("previous");
        files::create_directory(&backup, 0o700, owner).unwrap();
        let mut before = value!({});
        for name in authority::FILES {
            let body = format!("old {name}");
            files::atomic(
                &backup.join(name),
                body.as_bytes(),
                0o600,
                Some(owner),
                false,
            )
            .unwrap();
            before[name] = value!(json::sha256(body.as_bytes()));
            std::fs::write(dir.path().join(name), "new").unwrap();
        }
        restore(dir.path(), &saved(&backup, &before, owner).unwrap(), owner).unwrap();
        for name in authority::FILES {
            let body = std::fs::read(dir.path().join(name)).unwrap();
            assert_eq!(before[name], json::sha256(&body));
        }
        std::fs::write(backup.join("trustdb.gpg"), "damaged").unwrap();
        assert!(saved(&backup, &before, owner).is_err());
    }
}
