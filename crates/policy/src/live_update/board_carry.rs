// SPDX-License-Identifier: MIT
//! Account and machine changes made in the old system copy while an update of a
//! board with two boot slots waited for its restart.
//!
//! The update went into a copy made when it began. The first start of that copy
//! compares the old root with the snapshot the copy was made from and takes over
//! what people changed since. The old root and the snapshot are only read.
use super::{board_data, carry};
use crate::{
    birth_runtime, operation,
    storage_runtime::{Guard, TopMount},
    subvolume,
};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};

const RECORD: &str = "/var/lib/enzimos-control/lapis/carried-changes.json";
const PENDING: &str = "lapis/update-pending.json";
const PHASE: &str = "lapis/update-phase";
const LIMIT: usize = 64 * 1024 * 1024;
/// Merged line by line: an update can add system accounts.
const ACCOUNTS: [&str; 6] = [
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "etc/gshadow",
    "etc/subuid",
    "etc/subgid",
];

/// The three versions of the system: when the update began, the old root as it
/// was left, and the new root.
struct Roots<'a> {
    base: &'a Path,
    old: &'a Path,
    new: &'a Path,
}

#[derive(PartialEq, Eq)]
enum Entry {
    Absent,
    Directory,
    File(Vec<u8>, [u32; 3]),
    Link(std::path::PathBuf),
    Other,
}

fn entry(path: &Path) -> Result<Entry> {
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Entry::Absent);
        }
        other => other?,
    };
    let kind = metadata.file_type();
    Ok(if kind.is_dir() {
        Entry::Directory
    } else if kind.is_symlink() {
        Entry::Link(fs::read_link(path)?)
    } else if kind.is_file() {
        require(metadata.len() <= LIMIT as u64, "carried file is too large")?;
        Entry::File(
            fs::read(path)?,
            [metadata.mode(), metadata.uid(), metadata.gid()],
        )
    } else {
        Entry::Other
    })
}

fn children(path: &Path, names: &mut BTreeSet<String>) -> Result<()> {
    if entry(path)? == Entry::Directory {
        for child in fs::read_dir(path)? {
            names.insert(
                child?
                    .file_name()
                    .into_string()
                    .map_err(|_| Error("carried path encoding".into()))?,
            );
        }
    }
    Ok(())
}

/// Take over `relative` where only the old root changed it. Paths the update
/// changed as well, or that cannot be copied, are added to `missed`.
fn take_over(roots: &Roots, relative: &str, missed: &mut Vec<String>) {
    let result = (|| -> Result<bool> {
        let base = entry(&roots.base.join(relative))?;
        let old = entry(&roots.old.join(relative))?;
        let new = entry(&roots.new.join(relative))?;
        let directory = Entry::Directory;
        if (old == directory && (base == directory || new == directory))
            || (old == Entry::Absent && base == directory)
        {
            let mut names = BTreeSet::new();
            children(&roots.base.join(relative), &mut names)?;
            children(&roots.old.join(relative), &mut names)?;
            for name in names {
                take_over(roots, &format!("{relative}/{name}"), missed);
            }
            if old == Entry::Absent && new == directory {
                // Files the update added keep the directory.
                let _ = fs::remove_dir(roots.new.join(relative));
            }
            return Ok(true);
        }
        if old == base || old == new {
            return Ok(true);
        }
        if new != base {
            return Ok(false);
        }
        carry::replace(roots.old, roots.new, relative)?;
        Ok(true)
    })();
    match result {
        Ok(true) => (),
        Ok(false) => missed.push(relative.into()),
        Err(error) => {
            eprintln!("board update: {relative}: {}", error.0);
            missed.push(relative.into());
        }
    }
}

/// Lines by account name, in file order. Some files hold several per name.
fn accounts(text: &str) -> (Vec<&str>, BTreeMap<&str, Vec<&str>>) {
    let (mut order, mut lines) = (Vec::new(), BTreeMap::<_, Vec<_>>::new());
    for line in text.lines().filter(|line| !line.is_empty()) {
        let name = line.split(':').next().unwrap_or_default();
        let rows = lines.entry(name).or_default();
        if rows.is_empty() {
            order.push(name);
        }
        rows.push(line);
    }
    (order, lines)
}

/// The names in a passwd or group file that belong to people.
fn people(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let id = fields.nth(1)?.parse::<u32>().ok()?;
            (id >= 1000).then_some(name)
        })
        .collect()
}

/// Apply the old root's account changes to `new`. System accounts come and go
/// with packages, so only people's accounts are added or removed. The flag
/// tells whether a system account's change gave way to the update's own.
fn merge_accounts(base: &str, old: &str, new: &str, people: &BTreeSet<&str>) -> (String, bool) {
    let (_, before) = accounts(base);
    let (old_order, changed) = accounts(old);
    let (new_order, updated) = accounts(new);
    let mut merged = Vec::<&str>::new();
    let mut complete = true;
    for name in &new_order {
        let ours = &updated[name];
        let (was, is) = (before.get(name), changed.get(name));
        merged.extend(if is == was {
            ours
        } else if people.contains(name) {
            let Some(is) = is else { continue };
            is
        } else if let (Some(was), Some(is)) = (was, is)
            && is != ours
        {
            if was == ours {
                is
            } else {
                complete = false;
                ours
            }
        } else {
            ours
        });
    }
    for name in old_order {
        if people.contains(name) && !before.contains_key(name) && !updated.contains_key(name) {
            merged.extend(&changed[name]);
        }
    }
    let mut text = merged.join("\n");
    text.push('\n');
    (text, complete)
}

/// Replace a login shell taken over from the old root that the new one lacks,
/// for example from a package installed while the update waited.
fn usable_shells(merged: &str, new: &str, root: &Path) -> String {
    merged
        .lines()
        .map(|line| match line.rsplit_once(':') {
            Some((account, shell))
                if shell.starts_with('/')
                    && !root.join(&shell[1..]).exists()
                    && !new.lines().any(|own| own == line) =>
            {
                format!("{account}:/usr/bin/bash\n")
            }
            _ => format!("{line}\n"),
        })
        .collect()
}

fn take_over_accounts(roots: &Roots, missed: &mut Vec<String>) -> Result<()> {
    let read = |root: &Path, relative: &str| -> Result<String> {
        match entry(&root.join(relative))? {
            Entry::File(bytes, _) => {
                String::from_utf8(bytes).map_err(|_| Error("account file encoding".into()))
            }
            Entry::Absent => Ok(String::new()),
            _ => Err(Error("unexpected account file".into())),
        }
    };
    // Read everything first: names must not depend on files already merged.
    let mut names = BTreeMap::new();
    for relative in ["etc/passwd", "etc/group"] {
        let both = read(roots.base, relative)? + &read(roots.old, relative)?;
        names.insert(relative, both);
    }
    let mut writes = Vec::new();
    for relative in ACCOUNTS {
        let (base, old) = (read(roots.base, relative)?, read(roots.old, relative)?);
        if base == old {
            continue;
        }
        let new = read(roots.new, relative)?;
        let owners = people(
            &names[if relative.contains("etc/g") {
                "etc/group"
            } else {
                "etc/passwd"
            }],
        );
        let (mut merged, complete) = merge_accounts(&base, &old, &new, &owners);
        if relative == "etc/passwd" {
            merged = usable_shells(&merged, &new, roots.new);
        }
        if !complete {
            missed.push(relative.into());
        }
        if merged != new {
            writes.push((relative, merged));
        }
    }
    for (relative, merged) in writes {
        let path = roots.new.join(relative);
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        files::atomic(&path, merged.as_bytes(), mode, Some(0), true)?;
    }
    Ok(())
}

fn take_over_all(roots: &Roots) -> Vec<String> {
    let mut missed = Vec::new();
    if let Err(error) = take_over_accounts(roots, &mut missed) {
        eprintln!("board update: accounts: {}", error.0);
        missed.push("etc/passwd".into());
    }
    for relative in carry::FILES.iter().chain(carry::DIRECTORIES) {
        if !ACCOUNTS.contains(relative) {
            take_over(roots, relative, &mut missed);
        }
    }
    missed
}

/// `folders` holds the data that did not come over, as people know it.
fn record(
    generation: &Value,
    status: &str,
    missed: &[String],
    folders: &[String],
) -> Result<Value> {
    let record = value!({"schema":1,"generation":generation,"boot_id":operation::boot_id()?,
        "status":status,"missed":missed.iter().take(32).collect::<Vec<_>>(),
        "folders":folders.iter().take(32).collect::<Vec<_>>()});
    write_record(&record)?;
    Ok(record)
}

fn write_record(record: &Value) -> Result<()> {
    files::atomic(
        Path::new(RECORD),
        &json::canonical(record)?,
        0o600,
        Some(0),
        true,
    )
}

fn last_record() -> Option<Value> {
    let bytes = files::read(Path::new(RECORD), 65536, Some(0), true).ok()?;
    json::decode(&bytes, 65536).ok()
}

// The installer built both slots before anyone could change the old system.
fn fresh_without_changes(pending: &Value, record: &Path) -> bool {
    pending["fresh"] == true
        && matches!(record.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
}

/// Take over account and machine changes at the first start of an updated copy.
///
/// # Errors
///
/// Fails when the old root or its snapshot cannot be identified. The record
/// then stays incomplete and Settings says that changes are missing.
pub fn carry_board_changes() -> Result<Value> {
    let guard = Guard::observe()?;
    let read = |name: &str| -> Result<Vec<u8>> {
        files::read_file(
            &files::open_relative(guard.control(), Path::new(name))?,
            8192,
            Some(0),
            true,
        )
    };
    let pending = json::decode(&read(PENDING)?, 8192)?;
    let running = json::string(&guard.configuration["root_subvol"])?;
    if pending["root"] != running
        || read(PHASE)?.trim_ascii() == b"confirmed"
        || fresh_without_changes(&pending, Path::new(RECORD))
    {
        return Ok(value!({"status":"nothing-to-do"}));
    }
    let generation = &pending["generation"];
    // Whatever changed after a finished run stays, also when that run missed something.
    if let Some(mut last) = last_record()
        && last["generation"] == *generation
        && last["status"] != "running"
    {
        last["boot_id"] = operation::boot_id()?.into();
        write_record(&last)?;
        return Ok(value!({"status":"nothing-to-do"}));
    }
    record(generation, "running", &[], &[])?;
    let _lock = operation::lock_wait(Duration::from_secs(30))?;
    let births = birth_runtime::Store::open(false)?;
    let id = format!("api-{}", json::string(generation)?);
    let birth = births
        .records
        .get(&id)
        .ok_or_else(|| Error("the update's copy has no record".into()))?;
    require(
        birth["target_name"] == running && birth["phase"] == "ready",
        "the running root is not the update's copy",
    )?;
    let filesystem = json::string(&guard.configuration["filesystem_uuid"])?;
    let mut top = TopMount::open(&guard)?;
    let locate = |object: &Value| -> Result<std::path::PathBuf> {
        let relative = json::string(&object["path"])?;
        let path = top.path().join(relative);
        let (_, found, _) = birth_runtime::observe(&path, relative, filesystem)?;
        require(
            found["id"] == object["id"] && found["uuid"] == object["uuid"],
            "the old system copy was replaced",
        )?;
        Ok(path)
    };
    let missed = (|| {
        let source = json::string(&birth["source"]["path"])?;
        board_data::remember(top.path(), source, running, None)?;
        let base = locate(&birth["snapshot"]["object"])?;
        let old = locate(&birth["source"])?;
        let missed = take_over_all(&Roots {
            base: &base,
            old: &old,
            new: Path::new("/"),
        });
        let nested = board_data::nested(top.path(), source)?;
        let folders = board_data::take_over([&base, &old, &top.path().join(running)], &nested)?;
        subvolume::sync(guard.root_descriptor()?.as_fd())?;
        if folders.is_empty() {
            board_data::remember(top.path(), source, running, Some(&nested))?;
        }
        Ok::<_, Error>((missed, folders))
    })();
    let closed = top.close();
    let (missed, folders) = missed?;
    if let Ok(name) = fs::read_to_string("/etc/hostname") {
        let _ = fs::write("/proc/sys/kernel/hostname", name.trim());
    }
    let status = if missed.is_empty() && folders.is_empty() {
        "complete"
    } else {
        "incomplete"
    };
    let record = record(generation, status, &missed, &folders)?;
    closed?;
    Ok(record)
}

/// The data folders that did not come over when this boot started an update, or
/// `None` when all its waiting changes did.
pub(crate) fn changes_missing() -> Option<Value> {
    let mut last = last_record()?;
    (last["status"] != "complete" && last["boot_id"] == operation::boot_id().ok()?)
        .then(|| last["folders"].take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_install_without_a_record_skips_carry() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("carried-changes.json");
        let fresh = value!({"fresh":true});
        assert!(fresh_without_changes(&fresh, &path));
        assert!(!fresh_without_changes(&value!({}), &path));
        assert!(!fresh_without_changes(&value!({"fresh":false}), &path));
        fs::write(&path, b"{").unwrap();
        assert!(!fresh_without_changes(&fresh, &path));
        fs::write(&path, br#"{"status":"running"}"#).unwrap();
        assert!(!fresh_without_changes(&value!({"fresh":false}), &path));
    }

    #[test]
    fn only_changes_people_made_reach_the_updated_copy() {
        let temp = tempfile::tempdir().unwrap();
        let path = |name| temp.path().join(name);
        let (base, old, new) = (path("base"), path("old"), path("new"));
        let write = |root: &Path, name: &str, text: &str| {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        for root in [&base, &old, &new] {
            write(root, "etc/conns/gone", "a");
            write(root, "etc/conns/kept", "a");
            write(root, "etc/conns/both", "a");
        }
        if fs::metadata(&base).unwrap().uid() == 0 {
            fs::remove_file(old.join("etc/conns/gone")).unwrap();
            write(&old, "etc/conns/wifi/home", "secret");
            write(&old, "etc/conns/both", "person");
            write(&new, "etc/conns/both", "update");
            write(&new, "etc/conns/kept", "update");
            let roots = Roots {
                base: &base,
                old: &old,
                new: &new,
            };
            for _ in 0..2 {
                let mut missed = Vec::new();
                take_over(&roots, "etc/conns", &mut missed);
                assert_eq!(missed, ["etc/conns/both"]);
            }
            let read = |name: &str| fs::read_to_string(new.join("etc/conns").join(name)).unwrap();
            assert!(!new.join("etc/conns/gone").exists());
            assert_eq!(read("wifi/home"), "secret");
            assert_eq!(
                (read("both"), read("kept")),
                ("update".into(), "update".into())
            );
        }

        let base =
            "root:x:0:0::/:/a\napp:x:970:970::/:/n\nann:x:1000:1000::/:/a\nbob:x:1001:1001::/:/a\n";
        let old = "root:x:0:0::/:/b\nann:x:1000:1000::/:/c\ntool:x:969:969::/:/n\neve:x:1002:1002::/:/a\n";
        let new = "root:x:0:0::/:/a\napp:x:970:970::/:/n\nann:x:1000:1000::/:/a\nbob:x:1001:1001::/:/a\nadded:x:969:969::/:/n\n";
        let both = format!("{base}{old}");
        assert_eq!(
            merge_accounts(base, old, new, &people(&both)),
            (
                "root:x:0:0::/:/b\napp:x:970:970::/:/n\nann:x:1000:1000::/:/c\nadded:x:969:969::/:/n\neve:x:1002:1002::/:/a\n".into(),
                true
            )
        );
    }
}
