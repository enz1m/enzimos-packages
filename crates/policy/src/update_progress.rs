// SPDX-License-Identifier: MIT
//! How far a running update is, for display only.
//!
//! The process that downloads or installs publishes one small file every second.
//! The numbers come from what the work leaves behind anyway: its recorded phase,
//! the package download folder and Pacman's log. Nothing that updates the system
//! reads them, and a file that cannot be written only hides a number.
use enzimos_platform::{files, json};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, SystemTime},
};

/// Readable by everyone: the desktop shows it even while the service that
/// answers its queries is being replaced.
const PUBLISHED: &str = "/run/enzimos-update-progress.json";
const LIMIT: usize = 4096;

/// Where each step of an installation ends on a bar of 1000.
const PREPARED: u64 = 200;
const SAVED: u64 = 450;
const INSTALLED: u64 = 820;
/// Where a download ends when nothing is installed after it.
const DOWNLOADED: u64 = 850;
/// A bar is only full once the update has ended.
const UNFINISHED: u64 = 970;

/// Publishes until dropped. It works on its own thread, so nothing waits for it.
pub(crate) struct Publisher {
    _ended: mpsc::Sender<()>,
}

/// One publisher is enough: an installation also shows a download inside it.
static PUBLISHING: AtomicBool = AtomicBool::new(false);

pub(crate) fn publish(
    id: &str,
    kind: &'static str,
    mut progress: impl FnMut() -> Value + Send + 'static,
) -> Option<Publisher> {
    if PUBLISHING.swap(true, Ordering::AcqRel) {
        return None;
    }
    let id = id.to_owned();
    let (sender, ended) = mpsc::channel();
    let started = std::thread::Builder::new()
        .name("update-progress".into())
        .spawn(move || {
            let mut shown = 0;
            loop {
                let mut progress = progress();
                if let Some(permille) = progress["permille"].as_u64() {
                    // A package mirror that fails part way starts its download again.
                    shown = shown.max(permille);
                    progress["permille"] = value!(shown);
                }
                progress["id"] = value!(id);
                progress["kind"] = value!(kind);
                if ended
                    .try_recv()
                    .is_err_and(|e| e == mpsc::TryRecvError::Disconnected)
                {
                    break;
                }
                write(&progress);
                if ended.recv_timeout(Duration::from_secs(1))
                    != Err(mpsc::RecvTimeoutError::Timeout)
                {
                    break;
                }
            }
            let _ = std::fs::remove_file(PUBLISHED);
            PUBLISHING.store(false, Ordering::Release);
        });
    if let Err(error) = started {
        eprintln!("update progress not shown: {error}");
        PUBLISHING.store(false, Ordering::Release);
        return None;
    }
    Some(Publisher { _ended: sender })
}

fn write(progress: &Value) {
    let mut record = progress.clone();
    record["pid"] = value!(std::process::id());
    let written = json::canonical(&record).and_then(|bytes| {
        files::atomic_bounded(Path::new(PUBLISHED), &bytes, 0o644, Some(0), true, LIMIT)
    });
    if let Err(error) = written {
        eprintln!("update progress not shown: {error}");
    }
}

pub(crate) fn follow(cache: &Path, review: &Value, id: &str) -> Option<Publisher> {
    let cache = cache.to_owned();
    let total = review["download_bytes"].as_u64().filter(|n| *n > 0)?;
    let packages = review["packages"].clone();
    let start = SystemTime::now();
    let mut baseline = None;
    publish(id, "check", move || {
        let before = *baseline.get_or_insert_with(|| package_bytes(&cache, &packages, Some(start)));
        let Some(done) =
            before.and_then(|before| package_bytes(&cache, &packages, None)?.checked_sub(before))
        else {
            return value!({"stage":"downloading"});
        };
        if done >= total {
            step("finishing", DOWNLOADED)
        } else {
            counted(
                "downloading",
                between(0, DOWNLOADED, (done, total)),
                (done, total),
            )
        }
    })
}

// If the download beat the first walk, its initial size is unknown.
fn package_bytes(cache: &Path, packages: &Value, start: Option<SystemTime>) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut bytes = 0u64;
    let mut dirs = vec![cache.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if dir == cache && name.starts_with("download-") && entry.file_type().ok()?.is_dir() {
                dirs.push(entry.path());
                continue;
            }
            let name = name.strip_suffix(".part").unwrap_or(name);
            if !packages.as_array()?.iter().any(|row| {
                row["name"]
                    .as_str()
                    .zip(row["version"].as_str())
                    .is_some_and(|(package, version)| {
                        crate::package_archive::filename_matches(name, package, version)
                    })
            }) {
                continue;
            }
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                continue;
            }
            if let Some(start) = start {
                let elapsed = start.duration_since(SystemTime::UNIX_EPOCH).ok()?;
                if (meta.ctime(), meta.ctime_nsec())
                    >= (elapsed.as_secs() as i64, i64::from(elapsed.subsec_nanos()))
                {
                    return None;
                }
            }
            bytes = bytes.checked_add(meta.len())?;
        }
    }
    Some(bytes)
}

/// How many of `names` a Pacman log reports as changed.
fn changed(log: &str, names: &BTreeSet<&str>) -> u64 {
    log.lines()
        .filter_map(|line| line.split_once("[ALPM] ")?.1.split_once(' '))
        .filter(|(action, _)| {
            matches!(
                *action,
                "installed" | "upgraded" | "downgraded" | "reinstalled" | "removed"
            )
        })
        .filter_map(|(_, rest)| names.get(rest.split(' ').next()?))
        .collect::<BTreeSet<_>>()
        .len() as u64
}

/// The packages an update installs or removes, and how many a log shows as done.
fn packages(log: &str, update: &Value) -> (u64, u64) {
    let names = ["packages", "removals"]
        .iter()
        .filter_map(|key| update[*key].as_array())
        .flatten()
        .filter_map(|row| row["name"].as_str())
        .collect::<BTreeSet<_>>();
    (changed(log, &names), names.len() as u64)
}

fn step(stage: &str, permille: u64) -> Value {
    value!({"stage":stage,"permille":permille})
}

fn counted(stage: &str, permille: u64, (done, total): (u64, u64)) -> Value {
    value!({"stage":stage,"permille":permille,"done":done,"total":total})
}

fn between(from: u64, to: u64, (done, total): (u64, u64)) -> u64 {
    from + (to - from) * done.min(total) / total.max(1)
}

/// Where an installation stands, from the update's recorded `phase` and what
/// is counted in it. `permille` is the share of the whole installation.
fn installation(phase: Option<&str>, download: Option<(u64, u64)>, packages: (u64, u64)) -> Value {
    match phase {
        None => download.map_or_else(
            || step("preparing", 0),
            |bytes| counted("downloading", between(0, PREPARED, bytes), bytes),
        ),
        Some("intent") => step("saving", PREPARED),
        Some("snapshot-verified") => step("saving", between(PREPARED, SAVED, (1, 3))),
        Some("boot-ready") => step("saving", between(PREPARED, SAVED, (2, 3))),
        Some("boot-selected") => step("saving", SAVED),
        // Package hooks still run after the last package.
        Some("commit-entered") if packages.1 > 0 && packages.0 < packages.1 => {
            counted("installing", between(SAVED, INSTALLED, packages), packages)
        }
        Some("commit-entered") => step("finishing", INSTALLED),
        Some("packages-observed") => step("finishing", between(INSTALLED, UNFINISHED, (1, 2))),
        Some(_) => step("finishing", UNFINISHED),
    }
}

/// An installation in `phase`; `log` is Pacman's log since it began.
pub(crate) fn installing(phase: Option<&str>, log: &str, update: &Value) -> Value {
    installation(phase, None, packages(log, update))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_installation_only_moves_forward_and_counts_its_own_packages() {
        let update = value!({"packages":[{"name":"linux"},{"name":"mesa"}],
            "removals":[{"name":"old"}]});
        let lines = [
            "[t] [ALPM] transaction started",
            "[t] [ALPM] removed old (1-1)",
            "[t] [ALPM] upgraded linux (1-1 -> 2-1)",
            "[t] [ALPM-SCRIPTLET] upgraded mesa (1-1 -> 2-1)",
            "[t] [ALPM] upgraded linux-headers (1-1 -> 2-1)",
            "[t] [ALPM] upgraded mesa (1-1 -> 2-1)",
        ];
        let mut steps = vec![
            installation(None, None, (0, 3)),
            installation(None, Some((120, 480)), (0, 3)),
        ];
        for phase in ["intent", "snapshot-verified", "boot-ready", "boot-selected"] {
            steps.push(installation(Some(phase), None, (0, 3)));
        }
        for end in 1..=lines.len() {
            let log = lines[..end].join("\n");
            steps.push(installation(
                Some("commit-entered"),
                None,
                packages(&log, &update),
            ));
        }
        for phase in ["packages-observed", "live-boot-ready"] {
            steps.push(installation(Some(phase), None, (3, 3)));
        }
        let shares = steps
            .iter()
            .map(|step| step["permille"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert!(shares.is_sorted(), "{shares:?}");
        assert!(shares[1] > 0 && shares.last().is_some_and(|last| *last < 1000));
        assert_eq!(
            (&steps[1]["done"], &steps[1]["total"]),
            (&value!(120), &value!(480))
        );
        assert_eq!(steps[10]["done"], 2);
        assert_eq!(steps[11]["stage"], "finishing");
    }
}
