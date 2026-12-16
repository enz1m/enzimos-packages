// SPDX-License-Identifier: MIT
//! Background measurement for Settings: how much space home history and system
//! snapshots really take, and where the space in each home goes.
//!
//! "History space" is the data snapshots keep alive that the live tree no
//! longer uses. Unchanged files share inode, size and change time with the
//! live file and are skipped; only changed files have their physical extents
//! read, and extents the live file still uses are not counted. Compressed data
//! is counted at its uncompressed size, so figures are approximate.
use super::{Snapshot, store::Store};
use enzimos_platform::{Result, backup_rules, fsview};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

const EXTENT_LIMIT: usize = 6_000_000;
const LIVE_RESTORE_POINTS: &str = "/var/lib/enzimos-control/live-update-v1";

type Key = (u64, i64, i64, u64);
fn key(m: &std::fs::Metadata) -> Key {
    (m.ino(), m.ctime(), m.ctime_nsec(), m.size())
}

struct Walk {
    deadline: Instant,
    complete: bool,
}
impl Walk {
    /// Visit every entry below `root` on the same device. The callback gets the
    /// directory, entry metadata, the path relative to `root` and its depth.
    fn walk(
        &mut self,
        root: &File,
        visit: &mut dyn FnMut(&File, &std::ffi::OsStr, &std::fs::Metadata, &str, usize) -> bool,
    ) {
        let Ok(device) = root.metadata().map(|m| m.dev()) else {
            return;
        };
        let Ok(root) = root.try_clone() else { return };
        let mut stack = vec![(root, String::new(), 0usize)];
        while let Some((directory, rel, depth)) = stack.pop() {
            if Instant::now() > self.deadline {
                self.complete = false;
                return;
            }
            let Ok(listing) = fsview::entries(&directory, 1 << 20) else {
                continue;
            };
            for entry in listing {
                let Ok(meta) = fsview::stat_at(&directory, &entry.name) else {
                    continue;
                };
                let name = entry.name.to_string_lossy();
                let child_rel = if rel.is_empty() {
                    name.into_owned()
                } else {
                    format!("{rel}/{name}")
                };
                let descend = visit(&directory, &entry.name, &meta, &child_rel, depth);
                if descend
                    && meta.is_dir()
                    && meta.dev() == device
                    && depth < 128
                    && let Ok(Some(child)) = fsview::child_directory(&directory, &entry.name)
                {
                    stack.push((child, child_rel, depth + 1));
                }
            }
        }
    }
}

fn collect_live_keys(walk: &mut Walk, live: &File) -> HashSet<Key> {
    let mut live_keys = HashSet::new();
    walk.walk(live, &mut |_, _, m, _, _| {
        if m.is_file() {
            live_keys.insert(key(m));
        }
        true
    });
    live_keys
}

/// Bytes snapshots keep alive beyond the live tree.
///
/// `live` is the live subvolume; `snapshots` the open snapshot roots.
fn kept_alive(walk: &mut Walk, live: &File, snapshots: &[File]) -> Option<u64> {
    if snapshots.is_empty() {
        return Some(0);
    }
    let live_keys = collect_live_keys(walk, live);
    kept_alive_with_keys(walk, live, &live_keys, snapshots)
}

fn kept_alive_with_keys(
    walk: &mut Walk,
    live: &File,
    live_keys: &HashSet<Key>,
    snapshots: &[File],
) -> Option<u64> {
    if snapshots.is_empty() {
        return Some(0);
    }
    let mut seen: HashSet<Key> = HashSet::new();
    let mut extents: HashSet<(u64, u64)> = HashSet::new();
    let mut inline = 0u64;
    let mut changed_inodes: HashSet<u64> = HashSet::new();
    let mut overflow = false;
    for root in snapshots {
        walk.walk(root, &mut |dir, name, m, _, _| {
            if m.is_file() && m.blocks() > 0 {
                let k = key(m);
                if !live_keys.contains(&k) && seen.insert(k) {
                    changed_inodes.insert(m.ino());
                    if let Ok(file) =
                        fsview::open_beneath(dir, std::path::Path::new(name), libc::O_RDONLY)
                        && let Ok(list) = fsview::extents(&file, 1 << 20)
                    {
                        for (physical, length) in list {
                            if physical == 0 {
                                inline += length;
                            } else if extents.len() < EXTENT_LIMIT {
                                extents.insert((physical, length));
                            } else {
                                overflow = true;
                            }
                        }
                    }
                }
            }
            !overflow
        });
    }
    if overflow {
        return None;
    }
    if !changed_inodes.is_empty() {
        // Data a changed file still shares with its live version is not history.
        walk.walk(live, &mut |dir, name, m, _, _| {
            if m.is_file()
                && changed_inodes.contains(&m.ino())
                && let Ok(file) =
                    fsview::open_beneath(dir, std::path::Path::new(name), libc::O_RDONLY)
                && let Ok(list) = fsview::extents(&file, 1 << 20)
            {
                for extent in list {
                    extents.remove(&extent);
                }
            }
            true
        });
    }
    Some(extents.iter().map(|(_, l)| l).sum::<u64>() + inline)
}

/// Where the space in one home goes.
fn home_breakdown(walk: &mut Walk, home: &File, rules: &backup_rules::Rules) -> Value {
    let found: HashMap<String, backup_rules::Reason> =
        backup_rules::scan(home, rules, backup_rules::Bounds::default())
            .map(|s| s.found.into_iter().map(|f| (f.path, f.reason)).collect())
            .unwrap_or_default();
    let mut total = 0u64;
    let mut folders: BTreeMap<String, u64> = BTreeMap::new();
    let mut skipped: BTreeMap<String, (backup_rules::Reason, u64)> = BTreeMap::new();
    walk.walk(home, &mut |_, _, m, rel, _| {
        let bytes = m.blocks() * 512;
        total += bytes;
        let parts: Vec<&str> = rel.splitn(3, '/').collect();
        if !parts.is_empty() {
            *folders.entry(parts[0].to_owned()).or_default() += bytes;
        }
        if parts.len() >= 2 {
            *folders
                .entry(format!("{}/{}", parts[0], parts[1]))
                .or_default() += bytes;
        }
        let ancestor = std::iter::once(rel.len())
            .chain(rel.match_indices('/').map(|(i, _)| i))
            .filter_map(|end| rel.get(..end))
            .find(|prefix| found.contains_key(*prefix));
        if let Some(prefix) = ancestor {
            let reason = found[prefix];
            skipped.entry(prefix.to_owned()).or_insert((reason, 0)).1 += bytes;
        }
        true
    });
    let mut by_reason: BTreeMap<&str, u64> = BTreeMap::new();
    for (reason, bytes) in skipped.values() {
        *by_reason.entry(reason.key()).or_default() += bytes;
    }
    let mut top: Vec<(String, u64)> = folders.into_iter().collect();
    top.sort_by_key(|row| std::cmp::Reverse(row.1));
    top.truncate(200);
    let mut skipped_rows: Vec<(String, backup_rules::Reason, u64)> =
        skipped.into_iter().map(|(p, (r, b))| (p, r, b)).collect();
    skipped_rows.sort_by_key(|row| std::cmp::Reverse(row.2));
    skipped_rows.truncate(100);
    json!({
        "total": total,
        "folders": top.iter().map(|(p, b)| json!({"path": p, "bytes": b})).collect::<Vec<_>>(),
        "skipped": by_reason,
        "skipped_folders": skipped_rows.iter().map(|(p, r, b)| json!({"path": p, "reason": r.key(), "bytes": b})).collect::<Vec<_>>(),
    })
}

/// Open snapshot roots of a Snapper configuration (`.snapshots` under `base`).
fn snapshot_roots(base: &File, numbers: Option<&[u32]>) -> Vec<File> {
    let Ok(Some(dir)) = fsview::child_directory(base, std::ffi::OsStr::new(".snapshots")) else {
        return Vec::new();
    };
    let mut numbers: Vec<u32> = match numbers {
        Some(n) => n.to_vec(),
        None => fsview::entries(&dir, 100_000)
            .map(|l| {
                l.into_iter()
                    .filter_map(|e| e.name.to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default(),
    };
    numbers.sort_unstable();
    numbers
        .iter()
        .filter_map(|n| super::open_snapshot(&dir, *n).ok())
        .collect()
}

/// Recorded live-update restore-point snapshots (`pre-update-*` paired with
/// `<id>.json`), oldest first, each marked when Free up space keeps it: the
/// newest and pinned ones.
fn live_restore_point_roots(state_dir: &std::path::Path) -> Vec<(File, bool)> {
    let Ok(dir) = fsview::open_directory(state_dir) else {
        return Vec::new();
    };
    let Ok(listing) = fsview::entries(&dir, 1024) else {
        return Vec::new();
    };
    let mut recorded: HashMap<String, bool> = HashMap::new();
    let mut directories: Vec<String> = Vec::new();
    for entry in listing {
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if let Some(id) = name.strip_suffix(".json")
            && id.starts_with("pre-update-")
            && entry.kind.is_file()
        {
            let pinned = fsview::read_head(&dir, name, 1 << 20)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .is_some_and(|v| v["pinned"] == true);
            recorded.insert(id.to_owned(), pinned);
        } else if name.starts_with("pre-update-") && entry.kind.is_dir() {
            directories.push(name.to_owned());
        }
    }
    directories.retain(|id| recorded.contains_key(id));
    // IDs start with the capture time in seconds, so names sort by age.
    directories.sort_unstable();
    let newest = directories.last().cloned();
    directories
        .iter()
        .filter_map(|id| {
            let file = fsview::child_directory(&dir, std::ffi::OsStr::new(id))
                .ok()
                .flatten()?;
            Some((file, recorded[id] || newest.as_deref() == Some(id.as_str())))
        })
        .collect()
}

/// Snapper root snapshots, each marked when Free up space keeps it: the
/// update fallback's own snapshots, which its record retires.
fn system_snapshot_roots(root: &File) -> Vec<(File, bool)> {
    let Ok(Some(dir)) = fsview::child_directory(root, std::ffi::OsStr::new(".snapshots")) else {
        return Vec::new();
    };
    let mut numbers: Vec<u32> = fsview::entries(&dir, 100_000)
        .map(|l| {
            l.into_iter()
                .filter_map(|e| e.name.to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    numbers.sort_unstable();
    numbers
        .into_iter()
        .filter_map(|n| {
            let file = super::open_snapshot(&dir, n).ok()?;
            let info =
                fsview::read_head(&dir, &format!("{n}/info.xml"), 64 * 1024).unwrap_or_default();
            Some((file, enzimos_platform::snapper_info::fallback_owned(&info)))
        })
        .collect()
}

/// Bytes kept alive by all of `roots`, and by the ones Free up space removes
/// beyond the live tree and the kept ones.
fn spaces(
    walk: &mut Walk,
    live: &File,
    live_keys: &HashSet<Key>,
    roots: Vec<(File, bool)>,
) -> (Option<u64>, Option<u64>, usize) {
    let count = roots.len();
    let (kept, removable): (Vec<_>, Vec<_>) = roots.into_iter().partition(|(_, keep)| *keep);
    let all: Vec<File> = kept
        .iter()
        .chain(removable.iter())
        .filter_map(|(f, _)| f.try_clone().ok())
        .collect();
    let bytes = kept_alive_with_keys(walk, live, live_keys, &all);
    let mut keys = live_keys.clone();
    for (file, _) in &kept {
        keys.extend(collect_live_keys(walk, file));
    }
    let removable: Vec<File> = removable.into_iter().map(|(f, _)| f).collect();
    let reclaimable = kept_alive_with_keys(walk, live, &keys, &removable);
    (bytes, reclaimable, count)
}

/// (bytes, reclaimable, count) for system snapshots and restore points.
type Spaces = (Option<u64>, Option<u64>, usize);

fn measure_system_spaces(
    walk: &mut Walk,
    root_path: &std::path::Path,
    live_state_path: &std::path::Path,
) -> (Spaces, Spaces) {
    let Ok(root) = fsview::open_directory(root_path) else {
        return ((None, None, 0), (None, None, 0));
    };
    let snapper_roots = system_snapshot_roots(&root);
    let restore_roots = live_restore_point_roots(live_state_path);
    if snapper_roots.is_empty() && restore_roots.is_empty() {
        return ((Some(0), Some(0), 0), (Some(0), Some(0), 0));
    }
    let live_keys = collect_live_keys(walk, &root);
    (
        spaces(walk, &root, &live_keys, snapper_roots),
        spaces(walk, &root, &live_keys, restore_roots),
    )
}

/// Measure everything and return the cached document.
///
/// # Errors
/// Fails when `/home` cannot be opened.
pub fn measure(store: &Store, history: &[Snapshot], budget: std::time::Duration) -> Result<Value> {
    let started = super::store::now();
    let mut walk = Walk {
        deadline: Instant::now() + budget,
        complete: true,
    };
    let home_root = fsview::open_directory(std::path::Path::new(super::HOME_ROOT))?;
    let numbers: Vec<u32> = history.iter().map(|s| s.number).collect();
    let home_snapshots = snapshot_roots(&home_root, Some(&numbers));
    let history_bytes = kept_alive(&mut walk, &home_root, &home_snapshots);
    let (
        (system_bytes, system_reclaimable, system_count),
        (restore_point_bytes, restore_point_reclaimable, restore_point_count),
    ) = measure_system_spaces(
        &mut walk,
        std::path::Path::new("/"),
        std::path::Path::new(LIVE_RESTORE_POINTS),
    );
    let mut users = Map::new();
    if let Ok(listing) = fsview::entries(&home_root, 10_000) {
        for entry in listing
            .into_iter()
            .filter(|e| e.kind.is_dir() && e.name != ".snapshots")
        {
            let Ok(Some(home)) = fsview::child_directory(&home_root, &entry.name) else {
                continue;
            };
            let Ok(uid) = home.metadata().map(|m| m.uid()) else {
                continue;
            };
            let Ok(owner) = super::Owner::lookup(uid) else {
                continue;
            };
            if owner.home.as_os_str() != entry.name.as_os_str() {
                continue;
            }
            users.insert(
                uid.to_string(),
                home_breakdown(&mut walk, &home, &store.rules(uid)),
            );
        }
    }
    let usage = json!({
        "schema": 1,
        "time": started,
        "complete": walk.complete,
        "home": {
            "history_bytes": history_bytes,
            "snapshots": history.len(),
            "oldest": history.first().map(|s| s.time),
            "newest": history.last().map(|s| s.time),
        },
        "system": {"snapshot_bytes": system_bytes, "snapshots": system_count,
            "reclaimable": system_reclaimable},
        "restore_points": {"bytes": restore_point_bytes, "count": restore_point_count,
            "reclaimable": restore_point_reclaimable},
        "users": users,
    });
    store.set_usage(&usage)?;
    Ok(usage)
}

/// The cached document as one caller may see it: totals, and only their own
/// home's breakdown.
#[must_use]
pub(crate) fn for_caller(usage: Option<Value>, uid: u32) -> Value {
    let Some(mut usage) = usage else {
        return json!({"schema": 1, "time": null});
    };
    let mine = usage["users"][uid.to_string()].take();
    if let Some(object) = usage.as_object_mut() {
        object.remove("users");
        object.insert("mine".into(), mine);
    }
    usage
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    #[test]
    fn live_restore_point_measurement_is_separate_and_skips_unrelated_entries() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("root");
        let state = temp.path().join("live-update-v1");
        fs::create_dir_all(&root).expect("root");
        fs::create_dir_all(&state).expect("state");

        // Shared file present in live root and hard-linked into the restore point.
        let shared = root.join("shared.bin");
        fs::write(&shared, vec![b'a'; 8192]).expect("shared");

        // Snapper snapshot with one changed file.
        let snapper = root.join(".snapshots/1/snapshot");
        fs::create_dir_all(&snapper).expect("snapper");
        fs::write(snapper.join("old-snapper.bin"), vec![b's'; 4096]).expect("snapper file");

        // Recorded live restore point with one shared file and one unique old file.
        let rp = state.join("pre-update-alpha");
        fs::create_dir_all(&rp).expect("rp");
        fs::write(state.join("pre-update-alpha.json"), "{}\n").expect("rp json");
        fs::hard_link(&shared, rp.join("shared.bin")).expect("hardlink");
        fs::write(rp.join("old-package.bin"), vec![b'r'; 16384]).expect("rp unique");

        // Unrelated directories and unrecorded snapshots must be ignored.
        fs::create_dir_all(state.join("pre-update-orphan")).expect("orphan");
        fs::write(state.join("pre-update-orphan/data.bin"), vec![b'o'; 8192]).expect("orphan data");
        fs::create_dir_all(state.join("staging-work")).expect("staging");
        fs::write(state.join("staging-work/data.bin"), vec![b'w'; 8192]).expect("staging data");

        let mut walk = Walk {
            deadline: Instant::now() + Duration::from_secs(30),
            complete: true,
        };
        let ((snap_bytes, snap_free, snap_count), (rp_bytes, rp_free, rp_count)) =
            measure_system_spaces(&mut walk, &root, &state);
        assert!(walk.complete, "budget did not expire");
        assert_eq!(snap_count, 1, "one snapper snapshot");
        assert_eq!(rp_count, 1, "only the recorded live restore point");
        assert!(snap_bytes.is_some(), "snapper bytes measured");
        assert!(rp_bytes.is_some(), "restore point bytes measured");
        // The only restore point is the newest, which Free up space keeps.
        assert_eq!(rp_free, Some(0));
        // A snapshot without a fallback description can be removed.
        assert_eq!(snap_free, snap_bytes);
        let unique_file = File::open(rp.join("old-package.bin")).expect("open unique");
        if fsview::extents(&unique_file, 64).is_ok() {
            assert!(
                rp_bytes.unwrap_or(0) >= 16384,
                "unique restore-point data counted when FIEMAP is supported"
            );
        }

        let caller = for_caller(
            Some(json!({
                "schema": 1,
                "system": {"snapshot_bytes": snap_bytes, "snapshots": snap_count},
                "restore_points": {"bytes": rp_bytes, "count": rp_count},
                "users": {"1000": {"total": 0}},
            })),
            1000,
        );
        assert_eq!(caller["restore_points"]["count"], 1);
        assert_eq!(caller["restore_points"]["bytes"], json!(rp_bytes));
    }

    #[test]
    fn only_older_unpinned_points_and_unowned_snapshots_are_reclaimable() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("root");
        let state = temp.path().join("live-update-v1");
        fs::create_dir_all(&root).expect("root");
        for (id, pinned, byte) in [
            ("pre-update-1", false, b'a'),
            ("pre-update-2", true, b'b'),
            ("pre-update-3", false, b'c'),
        ] {
            fs::create_dir_all(state.join(id)).expect("rp");
            fs::write(
                state.join(format!("{id}.json")),
                format!("{{\"pinned\":{pinned}}}\n"),
            )
            .expect("rp json");
            fs::write(state.join(id).join("old.bin"), vec![byte; 16384]).expect("rp data");
        }
        for (n, description) in [
            (1, "enzimOS required update fallback 7"),
            (2, "pacman -Syu"),
        ] {
            let dir = root.join(format!(".snapshots/{n}"));
            fs::create_dir_all(dir.join("snapshot")).expect("snapper");
            fs::write(dir.join("snapshot/old.bin"), vec![b's'; 8192]).expect("snapper data");
            fs::write(
                dir.join("info.xml"),
                format!("<?xml version=\"1.0\"?>\n<snapshot>\n  <type>single</type>\n  <num>{n}</num>\n  <description>{description}</description>\n</snapshot>\n"),
            )
            .expect("info");
        }
        let mut walk = Walk {
            deadline: Instant::now() + Duration::from_secs(30),
            complete: true,
        };
        let ((snap_bytes, snap_free, _), (rp_bytes, rp_free, rp_count)) =
            measure_system_spaces(&mut walk, &root, &state);
        assert_eq!(rp_count, 3);
        let probe = File::open(state.join("pre-update-1/old.bin")).expect("open");
        if fsview::extents(&probe, 64).is_ok() {
            assert!(rp_bytes.unwrap() >= 3 * 16384);
            assert!(
                (16384..2 * 16384).contains(&rp_free.unwrap()),
                "{rp_free:?}"
            );
            // Outside Btrfs the snapshots are part of the walked tree, so only
            // the ordering holds here.
            assert!(snap_free.unwrap() <= snap_bytes.unwrap());
        }
    }

    #[test]
    fn expired_budget_marks_measurement_incomplete() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("root");
        let state = temp.path().join("live-update-v1");
        fs::create_dir_all(state.join("pre-update-1")).expect("rp");
        fs::write(state.join("pre-update-1.json"), "{}\n").expect("rp json");
        fs::create_dir_all(&root).expect("root");
        let mut walk = Walk {
            deadline: Instant::now() - Duration::from_secs(1),
            complete: true,
        };
        let _ = measure_system_spaces(&mut walk, &root, &state);
        assert!(!walk.complete, "expired budget sets complete=false");
    }
}
