// SPDX-License-Identifier: MIT
//! The outcome of the most recent backup run, for Settings and notifications:
//! `ok`, `waiting-for-drive` (scheduled while the drive was not connected) or
//! `failed`. `since` is when the current state began, so "waiting since
//! Monday" and "one notification per episode" need no history.
//!
//! The automatic copy of a new local backup to the NAS share has its own
//! outcome (`remote_copy`); a failed copy never changes the run state.
use crate::operation;
use enzimos_platform::{Result, files, json};
use serde_json::{Value, json as value};
use std::path::Path;

const NAME: &str = "backup-run-status.json";
pub(crate) const REMOTE_COPY: &str = "backup-remote-copy-status.json";
const LIMIT: usize = 4096;
const RUN_LIMIT: usize = 64 * 1024;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The recorded status, or `{}` before the first run.
#[must_use]
pub fn read() -> Value {
    files::read_optional(
        &Path::new(operation::CONTROL).join(NAME),
        RUN_LIMIT,
        Some(0),
        true,
    )
    .ok()
    .flatten()
    .and_then(|bytes| json::decode(&bytes, RUN_LIMIT).ok())
    .unwrap_or_else(|| value!({}))
}

/// The recorded status of backups to the drive `uuid`. A completed backup keeps
/// its busy code only while a program still holds the connected drive.
#[must_use]
pub(crate) fn observed(uuid: &str) -> Value {
    let mut status = read();
    if status["state"] == "ok"
        && status["code"] == crate::backup_destination_attach::BUSY
        && !crate::backup_review_mount::in_use(uuid)
    {
        status["code"] = Value::Null;
    }
    status
}

/// The next document after a run ended in `state` (pure, for tests).
#[must_use]
pub(crate) fn next(previous: &Value, state: &str, code: Option<&str>, at: u64) -> Value {
    let since = if previous["state"] == state {
        previous["since"].as_u64().unwrap_or(at)
    } else {
        at
    };
    let last_success = if state == "ok" {
        Some(at)
    } else {
        previous["last_success"].as_u64()
    };
    value!({"state":state,"since":since,"at":at,
        "code":code.map(|c| c.chars().take(160).collect::<String>()),
        "last_success":last_success})
}

/// Record how a run ended.
///
/// # Errors
/// Fails when the control directory cannot be written.
fn record(state: &str, code: Option<&str>, summary: &Value) -> Result<()> {
    let previous = read();
    let mut document = next(&previous, state, code, now());
    let source = if state == "ok" { summary } else { &previous };
    document["folders_left_out"] = source["folders_left_out"].clone();
    document["more_left_out"] = source["more_left_out"].clone();
    // Keep the run outcome readable even for an unusually large inventory.
    if let Some(paths) = document["folders_left_out"].as_array_mut() {
        let mut budget = RUN_LIMIT / 2;
        let count = paths.len();
        paths.retain(|path| {
            let size = path.as_str().map_or(0, str::len) * 6 + 3;
            if size > budget {
                return false;
            }
            budget -= size;
            true
        });
        if paths.len() < count {
            document["more_left_out"] = value!(true);
        }
    }
    files::atomic_bounded(
        &Path::new(operation::CONTROL).join(NAME),
        &json::canonical(&document)?,
        0o600,
        Some(0),
        true,
        RUN_LIMIT,
    )
}

/// Record how a backup run ended: `ok`, `waiting-for-drive` when the drive
/// was not connected, otherwise `failed` with the error as its code.
pub fn record_outcome(error: Option<&str>) {
    let _ = record(outcome(error), error, &Value::Null);
}

/// Record a completed backup. When another program still held the drive after
/// the backup was written and unmounted, the code says so; the state stays `ok`.
pub fn record_created(summary: &Value) {
    let busy = summary["destination_busy"] == true;
    let _ = record(
        "ok",
        busy.then_some(crate::backup_destination_attach::BUSY),
        summary,
    );
}

/// The run state of a run that ended with `error`, or succeeded without one.
#[must_use]
pub(crate) fn outcome(error: Option<&str>) -> &'static str {
    match error {
        None => "ok",
        Some(error) if is_absent(error) => "waiting-for-drive",
        Some(_) => "failed",
    }
}

/// The copy document after a copy ended in `state` (pure, for tests).
#[must_use]
pub(crate) fn remote_copy_document(
    state: &str,
    code: Option<&str>,
    snapshot: &str,
    at: u64,
) -> Value {
    value!({"state":state,"at":at,"code":code.map(|c| c.chars().take(160).collect::<String>()),
        "snapshot":snapshot})
}
/// Whether a copy of `snapshot` made by hand settles the recorded outcome. A
/// copy of an older backup leaves the newest one as it was.
fn settles(recorded: &Value, snapshot: &str) -> bool {
    recorded["snapshot"]
        .as_str()
        .is_none_or(|newest| newest == snapshot)
}
fn recorded_copy() -> Value {
    files::read_optional(
        &Path::new(operation::CONTROL).join(REMOTE_COPY),
        LIMIT,
        Some(0),
        true,
    )
    .ok()
    .flatten()
    .and_then(|bytes| json::decode(&bytes, LIMIT).ok())
    .filter(|document| {
        (json::fields(document, "state at code").is_ok()
            || json::fields(document, "state at code snapshot").is_ok())
            && matches!(document["state"].as_str(), Some("ok" | "failed"))
    })
    .unwrap_or(Value::Null)
}

/// The last automatic copy to the NAS share, or `null` before the first one.
#[must_use]
pub fn remote_copy() -> Value {
    let mut document = recorded_copy();
    if let Some(fields) = document.as_object_mut() {
        fields.remove("snapshot");
    }
    document
}

/// Record that a copy of `snapshot` made by hand succeeded, unless a newer
/// backup's outcome is recorded.
///
/// # Errors
/// Fails when the control directory cannot be written.
pub fn record_manual_copy(snapshot: &str) -> Result<()> {
    if settles(&recorded_copy(), snapshot) {
        record_remote_copy("ok", None, snapshot)
    } else {
        Ok(())
    }
}

/// Record how the automatic copy of the new backup `snapshot` to the NAS share
/// ended (`ok` or `failed`).
///
/// # Errors
/// Fails when the control directory cannot be written.
pub fn record_remote_copy(state: &str, code: Option<&str>, snapshot: &str) -> Result<()> {
    enzimos_platform::require(
        matches!(state, "ok" | "failed"),
        "closed remote copy state required",
    )?;
    files::atomic_bounded(
        &Path::new(operation::CONTROL).join(REMOTE_COPY),
        &json::canonical(&remote_copy_document(state, code, snapshot, now()))?,
        0o600,
        Some(0),
        true,
        LIMIT,
    )
}

/// Whether an error means the backup drive was not connected.
#[must_use]
pub fn is_absent(error: &str) -> bool {
    error.contains("backup-destination-absent")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_copy_of_the_newest_backup_clears_its_failure() {
        let failed = remote_copy_document("failed", Some("remote-share-unreachable"), "new", 1);
        assert!(!settles(&failed, "old"));
        assert!(settles(&failed, "new"));
        // Recorded before the outcome named its backup.
        assert!(settles(
            &value!({"state":"failed","at":1,"code":null}),
            "old"
        ));
    }
}
