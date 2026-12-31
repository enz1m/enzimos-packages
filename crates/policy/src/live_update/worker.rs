// SPDX-License-Identifier: MIT
//! Root-owned review and supervised live apply entry points.
use super::{LIMIT, State, boot, clock, enabled, field, impact, trust};
use crate::{generation_stage, newer_keys, operation, package_keys, rolling_update};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::time::Duration;
use std::{io::Write, path::Path};

const REVIEW: &str = "review.json";
const UNIT: &str = "enzimos-live-update.service";
const REVIEW_PATH: &str = "/var/lib/enzimos-control/live-update-v1/review.json";
pub(super) const GATE: &str = "/usr/lib/enzimos-native/enzimos-live-gate";
const DB: &str = "/var/lib/pacman";
const GPG: &str = "/etc/pacman.d/gnupg";
const CACHE: &str = "/var/cache/pacman/pkg";

/// Whether `name` is a package download in the cache: an archive, its
/// signature, or an interrupted partial download.
fn cache_member(name: &str) -> bool {
    let name = name.strip_suffix(".part").unwrap_or(name);
    let name = name.strip_suffix(".sig").unwrap_or(name);
    [".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Remove an interrupted download directory if it holds only package downloads
/// and no package manager can still be writing to it.
fn remove_download(path: &Path) -> Result<bool> {
    if !std::fs::symlink_metadata(path)?.is_dir() || super::lock_present()? {
        return Ok(false);
    }
    let mut members = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || !entry.file_name().to_str().is_some_and(cache_member) {
            return Ok(false);
        }
        members.push(entry.path());
    }
    for member in members {
        std::fs::remove_file(member)?;
    }
    std::fs::remove_dir(path)?;
    Ok(true)
}

/// The reviewed package whose archive has this file name.
fn reviewed_package<'a>(filename: &str, packages: &'a [Value]) -> Option<&'a Value> {
    packages.iter().find(|row| {
        row["name"]
            .as_str()
            .zip(row["version"].as_str())
            .is_some_and(|(name, version)| {
                crate::package_archive::filename_matches(filename, name, version)
            })
    })
}

/// Free the space of superseded downloads before fetching the current ones.
fn reclaim_outdated(packages: &[Value]) -> Result<u64> {
    let cache = files::directory(Path::new(CACHE), Some(0))?;
    let keep = files::directory_names(&cache, 131_072)?
        .iter()
        .filter_map(|name| name.to_str())
        .map(|name| name.strip_suffix(".part").unwrap_or(name))
        .map(|name| name.strip_suffix(".sig").unwrap_or(name))
        .filter(|name| reviewed_package(name, packages).is_some())
        .map(str::to_owned)
        .collect();
    prune_cache(&keep)
}

/// Delete downloaded packages from the cache, except the archives in `keep`
/// (and their signatures). Restore points are snapshots, so a finished update
/// needs none of them.
pub(super) fn prune_cache(keep: &std::collections::BTreeSet<String>) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let cache = files::directory(Path::new(CACHE), Some(0))?;
    let mut removed = 0;
    for name in files::directory_names(&cache, 131_072)? {
        let Some(name) = name.to_str() else {
            continue;
        };
        // Pacman never resumes the per-download directories it leaves behind.
        if name.starts_with("download-") {
            if remove_download(&Path::new(CACHE).join(name)).unwrap_or(false) {
                removed += 1;
            }
            continue;
        }
        let archive = name.strip_suffix(".part").unwrap_or(name);
        let archive = archive.strip_suffix(".sig").unwrap_or(archive);
        if !cache_member(name) || keep.contains(archive) {
            continue;
        }
        let path = Path::new(CACHE).join(name);
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.uid() != 0 {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    cache.sync_all()?;
    Ok(removed)
}

fn review_digest(v: &Value) -> Result<String> {
    Ok(json::sha256(&json::canonical(v)?))
}

pub(super) fn recorded_databases(review: &Value) -> Result<Value> {
    let rows = review["databases"]
        .as_object()
        .ok_or_else(|| Error("reviewed sync repositories missing".into()))?;
    Ok(Value::Object(
        rows.iter()
            .map(|(repo, hash)| {
                (
                    repo.clone(),
                    value!({"sha256":hash,"sig_sha256":review["signatures"][repo]}),
                )
            })
            .collect(),
    ))
}

// The timer resolves against a private database. Only publication competes
// with writers, and it must not run the foreground lock's recovery actions.
pub(crate) fn discover() -> Result<Value> {
    if super::restart_first()? {
        return Ok(value!({"status":"restart-required"}));
    }
    require(
        !crate::storage_runtime::live_preview() && !operation::busy()? && !super::lock_present()?,
        operation::BUSY,
    )?;
    require(
        rolling_update::source()? == rolling_update::Source::Rolling,
        "rolling update source required",
    )?;
    let state = State::open(true)?;
    let transaction = state.read(super::CURRENT, LIMIT)?;
    let job = status(&state)?;
    require(
        !transaction.as_ref().is_some_and(super::pending)
            && !matches!(job["phase"].as_str(), Some("queued" | "running")),
        operation::BUSY,
    )?;
    let previous = state.read(REVIEW, LIMIT)?;
    if let Some(old) = &previous
        && rolling_update::ready(old)?
        && old["inventory_sha256"] == json::sha256(rolling_update::inventory()?.as_bytes())
        && super::runtime_repair::current(old)
    {
        return Ok(old.clone());
    }
    package_keys::refresh(None)?;
    let mut review = rolling_update::Check::live(Value::Null, None)?.review;
    if review["status"] == "available" {
        review["status"] = value!("download-required");
    }
    trust::epoch(&state, &recorded_databases(&review)?)?;
    review["checked_at"] = value!(clock()?);
    let _lock = operation::lock_for_live_update()?;
    require(
        !super::lock_present()?
            && state.read(REVIEW, LIMIT)? == previous
            && state.read(super::CURRENT, LIMIT)? == transaction
            && status(&state)? == job,
        operation::BUSY,
    )?;
    state.write(REVIEW, &review)?;
    Ok(review)
}

/// Resolve a full update in the existing disposable rolling check workspace.
///
/// # Errors
///
/// Refuses a disabled mode, unsafe storage, a busy writer or an untrusted release.
pub fn check() -> Result<Value> {
    check_with(true, "local", None)
}

/// Check for updates. On a metered connection, `allow_metered` false records the
/// update and its download size with status `metered` instead of downloading it.
fn check_with(allow_metered: bool, request_id: &str, limit: Option<u64>) -> Result<Value> {
    require(enabled()?, "managed live update mode disabled")?;
    require(
        !crate::storage_runtime::live_preview(),
        "updates are disabled in restore point previews",
    )?;
    drop(super::space::recovery_lock()?);
    super::housekeeping(super::restore::keep_after_interruption());
    let lock = operation::lock()?;
    let guard = crate::storage_runtime::Guard::observe()?;
    let state = State::open(true)?;
    let retry = super::take_interrupted(&state, &guard, &lock)?;
    require(!super::restart_first()?, super::RESTART_FIRST)?;
    require(
        rolling_update::source()? == rolling_update::Source::Rolling,
        "managed live qualification requires the rolling check source",
    )?;
    package_keys::refresh(Some(&lock))?;
    let repairs = super::runtime_repair::observe()?;
    let mut check = rolling_update::Check::live(repairs.clone(), retry.as_ref())?;
    let over_limit = |check: &rolling_update::Check, limit| {
        check.review["status"] == "available"
            && (!allow_metered || !rolling_update::within_limit(&check.review, limit))
            && crate::hardware_drivers::network().1
    };
    let mut metered = over_limit(&check, limit);
    // Kept to the end: the check goes on after the last byte.
    let mut shown = None;
    let predicted = if check.review["status"] == "available" && !metered {
        let mut predict = |check: &rolling_update::Check| {
            predict(
                check,
                guard.root_descriptor()?,
                retry.as_ref(),
                request_id,
                &mut shown,
            )
        };
        let admitted = |check: &rolling_update::Check| {
            recorded_databases(&check.review)
                .and_then(|databases| trust::epoch(&state, &databases))
                .is_ok()
        };
        match predict(&check) {
            Err(error) if admitted(&check) && newer_keys::take(&check, &lock, &error) => {
                check = newer_keys::again(
                    &error,
                    rolling_update::Check::live(repairs, retry.as_ref()),
                )?;
                metered = over_limit(&check, limit.map(|_| 0));
                if check.review["status"] == "available" && !metered {
                    newer_keys::again(&error, predict(&check))?
                } else {
                    Value::Null
                }
            }
            Err(error) if damaged(&error.0) => {
                check.review["download_bytes"] = check.missing_bytes()?;
                metered = over_limit(&check, limit.map(|_| 0));
                if metered {
                    Value::Null
                } else {
                    predict(&check)?
                }
            }
            result => result?,
        }
    } else {
        Value::Null
    };
    let mut review = check.review;
    if metered {
        review["status"] = value!("metered");
    }
    review["predicted"] = predicted;
    let databases = recorded_databases(&review)?;
    let epoch = trust::epoch(&state, &databases)?;
    review["live_schema"] = value!(1);
    review["live_epoch"] = epoch["manifest_sha256"].clone();
    review["checked_at"] = value!(clock()?);
    guard.recheck()?;
    lock.recheck()?;
    // A repeated update keeps its saved version and boot files.
    if review["status"] == "available" && retry.is_none() {
        match super::space::preflight(&guard, &lock, &state, &review) {
            Ok(needed) => review["esp_required"] = value!(needed),
            Err(error) if error.0 == super::space::ESP_SPACE => {
                review["status"] = value!("insufficient-efi-space");
                state.write(REVIEW, &review)?;
                return Err(error);
            }
            Err(error) => eprintln!("managed live update: boot space not measured: {error}"),
        }
    }
    state.write(REVIEW, &review)?;
    let mut result = review.clone();
    result["review_sha256"] = value!(review_digest(&review)?);
    if review["status"] == "up-to-date" {
        result["result"] = value!("nothing-to-do");
    }
    Ok(result)
}

/// Check for updates as a running backend job.
///
/// # Errors
///
/// Refuses an invalid job identity or a failed update check.
pub fn check_reviewed(request_id: &str, allow_metered: bool, limit: Option<u64>) -> Result<Value> {
    let _job = crate::boot_backend_references::OwnUpdate::enter_check(request_id)?;
    check_with(allow_metered, request_id, limit)
}

fn damaged(error: &str) -> bool {
    error.contains("invalid or corrupted package") || error.contains("cannot open package file")
}

/// Whether an installed package list does not fit its signature: `-Sy` keeps a list that
/// is newer than the one on the server, but always fetches the signature.
fn mismatched_list(error: &str) -> bool {
    error.contains("signature from") && error.contains("is invalid")
        || error.contains("invalid or corrupted database")
}

fn predict(
    check: &rolling_update::Check,
    root: &std::fs::File,
    retry: Option<&Value>,
    request_id: &str,
    shown: &mut Option<crate::update_progress::Publisher>,
) -> Result<Value> {
    let packages = json::array(&check.review["packages"])?;
    let names = packages
        .iter()
        .chain(json::array(&check.review["removals"])?)
        .map(|row| field(row, "name"))
        .collect::<Result<Vec<_>>>()?;
    let mut archives = Vec::new();
    let mut reviewed = std::collections::BTreeSet::new();
    if !packages.is_empty() {
        let cache = files::directory(Path::new(CACHE), Some(0))?;
        if let Err(error) = reclaim_outdated(packages) {
            eprintln!("managed live update: outdated downloads retained: {error}");
        }
        let mut binding = tempfile::NamedTempFile::new_in(&check.db)?;
        binding.write_all(&json::canonical(&check.review)?)?;
        *shown = crate::update_progress::follow(Path::new(CACHE), &check.review, request_id);
        let output = check.transaction("download", Path::new(CACHE), binding.path())?;
        if !output.status.success() {
            return Err(newer_keys::refusal(check, &output));
        }
        let mut found = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(CACHE)? {
            let entry = entry?;
            let filename = entry.file_name();
            let Some(filename) = filename.to_str() else {
                continue;
            };
            let Some(row) = reviewed_package(filename, packages) else {
                continue;
            };
            let file = files::open_relative(&cache, Path::new(filename))?;
            let hash = enzimos_platform::stream_copy::hash_borrowed(
                &file,
                8 * 1024 * 1024 * 1024,
                Some(0),
            )?
            .1;
            if row["sha256"] == hash && found.insert(hash) {
                archives.push(file);
                reviewed.insert(filename.to_owned());
            }
        }
        require(
            archives.len() == packages.len(),
            "reviewed package archive missing from cache",
        )?;
    }
    // Archives of earlier reviews and abandoned downloads are not needed again.
    if let Err(error) = prune_cache(&reviewed) {
        eprintln!("managed live update: earlier package downloads retained: {error}");
    }
    crate::recovery_bootstrap::protect_credentials()?;
    // The saved version is the default while an update is unfinished.
    let boot = match retry {
        Some(record) => record["boot"].clone(),
        None => boot::intent()?,
    };
    let anchors = boot::live_intent(&boot)?;
    let (members, images) = boot::initramfs_members(&boot, &anchors)?;
    let mut found = impact::projected(root, &names, &archives, &members)?;
    super::boot_inputs::observe(
        &mut found,
        super::State::optional()?.as_ref(),
        root,
        &images,
    );
    Ok(found.prediction())
}

pub(super) fn verify_prediction(state: &State, digest: &str, prediction: &Value) -> Result<Value> {
    let review = state
        .read(REVIEW, LIMIT)?
        .ok_or_else(|| Error("no live package review".into()))?;
    require(
        review_digest(&review)? == digest,
        "live package review changed before admission",
    )?;
    require(
        review
            .get("predicted")
            .is_none_or(|value| value == prediction),
        "activation changed since the package check",
    )?;
    Ok(review)
}

fn approved(expected: &str) -> Result<Value> {
    super::runtime_repair::authority(&files::directory(Path::new("/"), Some(0))?)?;
    crate::identity::sha(expected)?;
    require(enabled()?, "managed live update mode disabled")?;
    let review = State::open(false)?
        .read(REVIEW, LIMIT)?
        .ok_or_else(|| Error("no live package review".into()))?;
    require(
        review["live_schema"] == 1
            && review_digest(&review)? == expected
            && matches!(review["status"].as_str(), Some("available" | "up-to-date")),
        "stale or inapplicable live package review",
    )?;
    require(
        super::runtime_repair::current(&review),
        "stale runtime repair review",
    )?;
    Ok(review)
}

pub(super) fn reviewed(expected: &str) -> Result<Value> {
    require(!super::restart_first()?, "update-restart-required")?;
    let review = approved(expected)?;
    super::space::recheck_review(&review)?;
    Ok(value!({"review_sha256":expected,"status":review["status"]}))
}

pub(super) fn status(state: &State) -> Result<Value> {
    let Some(mut job) = state.read("job.json", 65536)? else {
        return Ok(Value::Null);
    };
    if matches!(job["phase"].as_str(), Some("queued" | "running"))
        && (job["boot_id"] != operation::boot_id()?
            || job["phase"] == "running"
                && !job["pid"]
                    .as_u64()
                    .is_some_and(|pid| Path::new(&format!("/proc/{pid}/stat")).exists())
            || job["phase"] == "queued" && never_started(&job))
    {
        job["phase"] = value!("interrupted");
    }
    Ok(job)
}

fn uptime() -> Option<u64> {
    let bytes = files::read_kernel(Path::new("/proc/uptime"), 128).ok()?;
    std::str::from_utf8(&bytes)
        .ok()?
        .split_once('.')?
        .0
        .parse()
        .ok()
}

fn never_started(job: &Value) -> bool {
    if let Some((now, queued)) = uptime().zip(job["uptime"].as_u64())
        && now.saturating_sub(queued) < 60
    {
        return false;
    }
    let state = process::run(
        "/usr/bin/systemctl",
        &["show", "--property=ActiveState,Job", UNIT],
        &[],
        Duration::from_secs(5),
        4096,
    );
    !state.is_ok_and(|output| {
        output.status.success()
            && output.stdout.split(|byte| *byte == b'\n').any(|line| {
                matches!(
                    line,
                    b"ActiveState=active" | b"ActiveState=activating" | b"ActiveState=reloading"
                ) || line
                    .strip_prefix(b"Job=")
                    .is_some_and(|job| !job.is_empty() && job != b"0")
            })
    })
}

fn job_lock() -> Result<std::fs::File> {
    let directory = files::directory(Path::new(super::STATE), Some(0))?;
    directory.lock()?;
    Ok(directory)
}

/// One submission of an update. `token` tells it from a later one of the same review.
struct Job<'a> {
    review: &'a str,
    request_id: Option<&'a str>,
    token: &'a str,
}

impl Job<'_> {
    fn write(&self, state: &State, phase: &str, result: Value) -> Result<()> {
        state.write(
            "job.json",
            &value!({"schema":1,"boot_id":operation::boot_id()?,"token":self.token,
            "request_id":self.request_id,"review_sha256":self.review,"phase":phase,
            "pid":std::process::id(),"utc_seconds":clock()?,"uptime":uptime(),"result":result}),
        )
    }

    /// Record a later phase, unless a newer submission has replaced this one.
    fn advance(&self, state: &State, phase: &str, result: Value) -> Result<()> {
        let _lock = job_lock()?;
        let current = state.read("job.json", 65536)?.unwrap_or_default();
        require(
            current["token"] == self.token,
            "a newer update request has replaced this one",
        )?;
        if phase == "refused" && current["phase"] != "queued" {
            return Ok(());
        }
        let from = if matches!(phase, "running" | "refused") {
            "queued"
        } else {
            "running"
        };
        require(current["phase"] == from, "unexpected live update phase")?;
        self.write(state, phase, result)
    }
}

/// Start one transient apply service using a root-approved review digest.
///
/// # Errors
///
/// Refuses a stale review, an active operation or an unavailable service manager.
pub fn enqueue(expected: &str) -> Result<Value> {
    enqueue_reviewed(expected, None)
}

/// Carry the admitting operation identity through worker and backend replacement.
///
/// # Errors
/// Returns an error if admission fails or the request identity is invalid.
pub fn enqueue_reviewed(expected: &str, request_id: Option<&str>) -> Result<Value> {
    if let Some(id) = request_id {
        crate::identity::safe_id(id)?;
    }
    operation::root_only()?;
    require(
        !crate::storage_runtime::live_preview(),
        "updates are disabled in restore point previews",
    )?;
    drop(super::space::recovery_lock()?);
    let review = approved(expected)?;
    if review["status"] == "up-to-date" {
        require(
            review["inventory_sha256"] == json::sha256(rolling_update::inventory()?.as_bytes()),
            "stale live package inventory",
        )?;
        return Ok(value!({"schema":1,"result":"nothing-to-do"}));
    }
    let state = State::open(false)?;
    require(!super::restart_first()?, super::RESTART_FIRST)?;
    let token = files::random_hex(16)?;
    let job = Job {
        review: expected,
        request_id,
        token: &token,
    };
    {
        let _lock = operation::lock()?;
        super::space::recheck_review(&review)?;
        let _job_lock = job_lock()?;
        let current = status(&state)?;
        require(
            !matches!(current["phase"].as_str(), Some("queued" | "running")),
            "a live update job is already active",
        )?;
        job.write(&state, "queued", Value::Null)?;
    }
    let started = operation::update_query(
        "/usr/bin/systemd-run",
        &[
            "--quiet",
            "--collect",
            &format!("--unit={UNIT}"),
            "--property=Type=exec",
            "--property=UMask=0077",
            // Every package of the update keeps its archive open.
            "--property=LimitNOFILE=32768",
            GATE,
            "apply-worker",
            expected,
            &token,
        ],
        65536,
    );
    if let Err(error) = started {
        let reason = value!(enzimos_platform::diagnostic::bounded(&error.0));
        job.advance(&state, "refused", reason)?;
        let current = state.read("job.json", 65536)?.unwrap_or_default();
        if current["token"] != token || current["phase"] == "refused" {
            return Err(error);
        }
        return Ok(current);
    }
    Ok(value!({"schema":1,"phase":"queued","review_sha256":expected}))
}

/// Apply a root-approved review from the supervised service.
///
/// # Errors
///
/// Refuses a stale or incomplete review, an unpatched package manager, or failed admission.
pub fn apply(expected: &str, token: &str) -> Result<Value> {
    operation::root_only()?;
    crate::identity::sha(expected)?;
    let state = State::open(false)?;
    let queued = status(&state)?;
    require(
        queued["phase"] == "queued"
            && queued["review_sha256"] == expected
            && queued["token"] == token,
        "no queued live update matches approval",
    )?;
    let request_id = queued["request_id"].as_str();
    let job = Job {
        review: expected,
        request_id,
        token,
    };
    job.advance(&state, "running", Value::Null)?;
    let _shown = crate::update_progress::publish(
        request_id.unwrap_or(expected),
        "install",
        super::view::progress,
    );
    let _inhibitor;
    // The approved review, or its automatic re-check after routine mirror churn.
    let mut effective = expected.to_owned();
    let result = match super::sleep::inhibit() {
        Ok(fd) => {
            _inhibitor = fd;
            match apply_reviewed(expected, "-Sy") {
                Err(error)
                    if error.0 == DATABASES_CHANGED
                        || mismatched_list(&error.0)
                        || damaged(&error.0) =>
                {
                    recheck(expected)
                        .and_then(|digest| {
                            effective = digest;
                            apply_reviewed(&effective, "-Syy")
                        })
                        .map_err(|error| {
                            if error.0 == DATABASES_CHANGED {
                                eprintln!(
                                    "managed live update: repositories changed again, nothing installed"
                                );
                                return Error(REVIEW_CHANGED.into());
                            }
                            error
                        })
                }
                other => other,
            }
        }
        Err(error) => Err(error),
    };
    match result {
        Ok(result) => {
            // Pacman removes its lock after the transaction exits. Commit that
            // and the package database before reporting the update complete.
            files::sync_filesystem(&std::fs::File::open(DB)?)?;
            job.advance(&state, "complete", result["result"].clone())?;
            super::status()
        }
        Err(error) => {
            if state.read(super::CURRENT, LIMIT)?.is_some_and(|row| {
                row["review_sha256"] == effective.as_str() && super::resume::prewrite(&row)
            }) && let Err(recovery) = super::reconcile()
            {
                eprintln!("managed live update: failed admission still needs review: {recovery}");
            }
            job.advance(
                &state,
                "failed",
                value!(enzimos_platform::diagnostic::bounded(&error.0)),
            )?;
            Err(error)
        }
    }
}

const DATABASES_CHANGED: &str = "effective sync databases changed after review";
const REVIEW_CHANGED: &str = "review-changed";

/// Whether a fresh review only adds routine Arch mirror churn to an approved one:
/// the enzimOS repositories, the predicted restart or sign-out, and the removals stay.
/// A newer enzimOS release stays approved while it only has newer versions. No further
/// held package may update.
fn same_consent(approved: &Value, fresh: &Value) -> bool {
    let names = |rows: &Value| -> std::collections::BTreeSet<String> {
        let rows = rows.as_array().into_iter().flatten();
        rows.filter_map(|row| row["name"].as_str().or(row.as_str()).map(str::to_owned))
            .collect()
    };
    fresh["status"] == "available"
        && fresh["predicted"] == approved["predicted"]
        && fresh["runtime_repair"] == approved["runtime_repair"]
        && fresh["runtime_action"] == approved["runtime_action"]
        && ["config_sha256", "keyring_sha256"].iter().all(|key| {
            fresh[*key] == approved[*key] || fresh[*key].is_null() || approved[*key].is_null()
        })
        && (trust::COVERED.iter().all(|repo| {
            fresh["databases"][*repo] == approved["databases"][*repo]
                && fresh["signatures"][*repo] == approved["signatures"][*repo]
        }) || rolling_update::only_newer(approved, fresh))
        && ["removals", "held"]
            .iter()
            .all(|list| names(&fresh[*list]).is_subset(&names(&approved[*list])))
}

/// Review again once after the mirror moved; continue only when consent still holds.
/// A metered connection downloads no more than the approved review said.
fn recheck(expected: &str) -> Result<String> {
    let approved = approved(expected)?;
    let limit = approved["download_bytes"].as_u64().unwrap_or(0);
    let fresh = check_with(true, "local", Some(limit))?;
    let digest = json::string(&fresh["review_sha256"])?.to_owned();
    if !same_consent(&approved, &fresh) {
        eprintln!(
            "managed live update: repositories changed since review; a new review is ready; {}",
            rolling_update::review_difference(&approved, &fresh)
        );
        return Err(Error(REVIEW_CHANGED.into()));
    }
    eprintln!("managed live update: repositories changed since review; applying the re-check");
    Ok(digest)
}

fn apply_reviewed(expected: &str, refresh: &str) -> Result<Value> {
    let review = approved(expected)?;
    require(
        review["status"] == "available",
        "review has no prepared package writes",
    )?;
    {
        let lock = operation::lock()?;
        let guard = crate::storage_runtime::Guard::observe()?;
        require(
            review["inventory_sha256"] == json::sha256(rolling_update::inventory()?.as_bytes()),
            "stale live package inventory",
        )?;
        super::housekeeping(super::space::early_legacy_retention(&guard, &lock, &review));
    }
    let workspace = tempfile::Builder::new()
        .prefix("enzimos-live-review-")
        .tempdir_in("/run")?;
    let conf = workspace.path().join("pacman.conf");
    let (body, repos) = rolling_update::config()?;
    require(
        review["config_sha256"] == json::sha256(&body),
        "stale live configuration",
    )?;
    std::fs::write(&conf, &body)?;
    let path = conf
        .to_str()
        .ok_or_else(|| Error("live configuration path encoding".into()))?;
    // Refresh never authorizes writes. The transaction verifies exactly these DB bytes under its own lock.
    rolling_update::sync_result(rolling_update::network_command(
        "/usr/bin/bash",
        &[
            "-c",
            rolling_update::PACMAN_CHILD,
            "pacman",
            "/usr/bin/pacman",
            "--config",
            path,
            "--noconfirm",
            "--ask",
            newer_keys::NO_KEY_SERVER,
            refresh,
        ],
        Duration::from_secs(2 * 3600),
        Duration::from_secs(15 * 60),
        LIMIT,
    ))?;
    require(
        trust::databases(&repos)? == recorded_databases(&review)?,
        DATABASES_CHANGED,
    )?;
    let output = rolling_update::network_command(
        rolling_update::TRANSACTION,
        &["live-commit", path, DB, GPG, CACHE, REVIEW_PATH, expected],
        Duration::from_secs(12 * 3600),
        Duration::from_secs(30 * 60),
        LIMIT,
    )?;
    if !output.status.success() {
        // Keep the gate's own reason; Pacman's last line only says a hook failed.
        let text = String::from_utf8_lossy(&output.stderr);
        if let Some(conflict) = text
            .lines()
            .filter_map(|line| line.strip_prefix("error: "))
            .find(|line| line.starts_with("file in "))
        {
            return Err(Error(conflict.to_owned()));
        }
        if let Some(reason) = text
            .lines()
            .rev()
            .find_map(|line| line.trim().strip_prefix("managed live update: "))
        {
            return Err(Error(format!("live admission refused: {reason}")));
        }
        return Err(Error(process::refusal(
            "reviewed live transaction",
            &output,
        )));
    }
    super::status()
}

/// Compare immutable review inputs after libalpm owns its live DB lock.
///
/// # Errors
///
/// Refuses stale inventory, trust, config or repository inputs.
pub fn verify_review(review: &Value, expected: &str, configuration: &[u8]) -> Result<()> {
    require(
        &approved(expected)? == review && super::lock_present()?,
        "live review or package lock changed",
    )?;
    let root = files::directory(Path::new("/"), Some(0))?;
    let (conf, repos) = rolling_update::config()?;
    require(
        conf == configuration
            && review["config_sha256"] == json::sha256(&conf)
            && review["inventory_sha256"]
                == json::sha256(generation_stage::inventory(&root)?.as_bytes())
            && review["keyring_sha256"] == rolling_update::keyring(Path::new(GPG), None)?,
        "installed inventory, Pacman configuration, or trust keyring changed after review",
    )?;
    let db = trust::databases(&repos)?;
    require(db == recorded_databases(review)?, DATABASES_CHANGED)?;
    let verified = trust::epoch(&State::open(false)?, &db)?;
    require(
        review["live_epoch"] == verified["manifest_sha256"]
            && field(review, "source")? == "rolling",
        "verified release epoch changed after review",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_package_downloads_are_cache_members() {
        for name in [
            "linux-6.18-1-x86_64.pkg.tar.zst",
            "linux-6.18-1-x86_64.pkg.tar.zst.sig",
            "linux-6.18-1-x86_64.pkg.tar.zst.part",
            "old-1-1-any.pkg.tar.xz",
        ] {
            assert!(cache_member(name), "{name}");
        }
        for name in [
            ".enzimos-rolling-abc",
            "download-x1Y2",
            "notes.txt",
            "pkg.tar.zst.bak",
        ] {
            assert!(!cache_member(name), "{name}");
        }
    }

    #[test]
    fn only_interrupted_package_downloads_are_removed() {
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("download-a1B2c3");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("linux-6.18-1-x86_64.pkg.tar.zst.part"), b"x").unwrap();
        std::fs::write(path.join("notes.txt"), b"x").unwrap();
        assert!(!remove_download(&path).unwrap());
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 2);
        std::fs::remove_file(path.join("notes.txt")).unwrap();
        assert!(remove_download(&path).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn mirror_churn_keeps_consent_only_for_the_same_outcome() {
        let approved = value!({"status":"available",
            "predicted":{"action":"restart","reason":"kernel"},
            "databases":{"enzimos":"a","enzimos-os":"b","extra":"c"},
            "signatures":{"enzimos":"s","enzimos-os":"t","extra":null},
            "removals":[{"name":"old"}]});
        let mut fresh = approved.clone();
        fresh["databases"]["extra"] = value!("d");
        fresh["removals"] = value!([]);
        assert!(same_consent(&approved, &fresh));
        let mut trusted = approved.clone();
        trusted["keyring_sha256"] = value!("k");
        assert!(same_consent(&trusted, &fresh));
        fresh["keyring_sha256"] = value!("other");
        assert!(!same_consent(&trusted, &fresh));
        let mut repair = fresh.clone();
        repair["runtime_repair"] = value!(["enzimos-native-runtime"]);
        assert!(!same_consent(&approved, &repair));
        repair["runtime_action"] = value!("reinstall");
        let mut changed = repair.clone();
        changed["runtime_action"] = value!("update");
        assert!(!same_consent(&repair, &changed));
        changed = repair.clone();
        changed["runtime_repair"] = value!(["enzimos-desktop-runtime"]);
        assert!(!same_consent(&repair, &changed));
        let mut release = fresh.clone();
        release["databases"]["enzimos-os"] = value!("e");
        assert!(!same_consent(&approved, &release));
        let mut restart = fresh.clone();
        restart["predicted"] = value!({"action":"sign-out"});
        assert!(!same_consent(&approved, &restart));
        let mut removal = fresh.clone();
        removal["removals"] = value!([{"name":"other"}]);
        assert!(!same_consent(&approved, &removal));
        let mut held = fresh.clone();
        held["held"] = value!(["app"]);
        assert!(!same_consent(&approved, &held));
        assert!(same_consent(&held, &fresh));
        fresh["status"] = value!("up-to-date");
        assert!(!same_consent(&approved, &fresh));
    }
}
