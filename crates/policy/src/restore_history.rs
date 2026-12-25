// SPDX-License-Identifier: MIT
//! Bounded history for retrieval and remote-copy registries.
//!
//! Retire finished records under the operation lock before observing a registry.
//! Preserve worker records that a live launch still references.
use crate::{
    control_registry::{self, Folder, Row},
    storage_runtime::Guard,
};
use enzimos_platform::{Result, files, require};
use serde_json::{Value, json};
/// Recent records always kept in every registry handled here.
pub(crate) const KEEP: usize = 8;
const LIMIT: usize = 1024 * 1024;
const RETRIEVALS: &str = "backup-retrievals";
/// Worker launch registries paired with their worker request registries.
pub(crate) const REMOTE: (&str, &str) = ("backup-remote-launches", "backup-remote-workers");
fn identity(v: &Value, id: &str) -> Result<()> {
    require(v["id"] == id, "registry record identity")
}
/// A worker request is finished once its kernel scope closed, or when its
/// launch belongs to an earlier boot.
pub(crate) fn worker_finished(worker: &Value, launch: Option<&Value>, boot: &str) -> bool {
    worker["phase"] == "worker-kernel-closed"
        || launch.is_some_and(|l| l["boot_id"].as_str().is_some_and(|b| b != boot))
}
/// A launch never advances past `starting`; it is finished when its worker
/// closed or when it belongs to an earlier boot.
pub(crate) fn launch_finished(launch: &Value, worker: Option<&Value>, boot: &str) -> bool {
    launch["boot_id"].as_str().is_some_and(|b| b != boot)
        || worker.is_some_and(|w| w["phase"] == "worker-kernel-closed")
}
/// A copying retrieval from an earlier boot was interrupted with its worker.
pub(crate) fn retrieval_finished(receipt: &Value, boot: &str) -> bool {
    receipt["phase"] == "complete"
        || receipt["phase"] == "copying" && receipt["boot_id"].as_str().is_some_and(|b| b != boot)
}
fn open(guard: &Guard, folder: &str) -> Result<Option<Folder>> {
    Folder::open(
        guard.control(),
        guard.control_mount_id(),
        0,
        folder,
        LIMIT,
        identity,
    )
}
fn retire_rows(folder: &mut Folder, rows: Vec<Row>, trigger: usize) -> Result<Vec<String>> {
    let mut retired = Vec::new();
    for id in control_registry::select(rows, KEEP, trigger) {
        if folder.retire(&id)? {
            retired.push(id);
        }
    }
    if !retired.is_empty() {
        folder.sync()?;
    }
    Ok(retired)
}
/// Retire finished launch/worker pairs (workers first, so a launch is never
/// removed while its worker record still needs it to prove its boot).
pub(crate) fn retire_launches(
    guard: &Guard,
    lock: &files::Lock,
    pair: (&str, &str),
) -> Result<Value> {
    crate::operation::root_only()?;
    guard.recheck()?;
    lock.recheck()?;
    let boot = crate::operation::boot_id()?;
    let Some(mut launches) = open(guard, pair.0)? else {
        return Ok(json!({"launches":[],"workers":[]}));
    };
    let mut workers = open(guard, pair.1)?;
    // Decide launch completion from the workers as observed before retirement.
    let finished = launches
        .members
        .iter()
        .filter(|(id, m)| {
            m.value.as_ref().is_some_and(|l| {
                launch_finished(l, workers.as_ref().and_then(|w| w.value(id)), &boot)
            })
        })
        .map(|(id, _)| id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut workers_retired = Vec::new();
    if let Some(workers) = &mut workers {
        let rows = workers.rows(|id, w| worker_finished(w, launches.value(id), &boot));
        // Workers are retired alongside their launches (trigger on launch count).
        if launches.len() >= 24 {
            workers_retired = retire_rows(workers, rows, 0)?;
        }
    }
    let rows = launches.rows(|id, _| {
        finished.contains(id) && workers.as_ref().is_none_or(|w| !w.members.contains_key(id))
    });
    let launches_retired = retire_rows(&mut launches, rows, 24)?;
    guard.recheck()?;
    lock.recheck()?;
    Ok(json!({"launches":launches_retired,"workers":workers_retired}))
}
/// Retire complete and interrupted (earlier-boot) retrieval receipts.
pub(crate) fn retire_retrievals(guard: &Guard, lock: &files::Lock) -> Result<Vec<String>> {
    crate::operation::root_only()?;
    lock.recheck()?;
    let boot = crate::operation::boot_id()?;
    let retired = control_registry::retire_terminal(
        guard,
        RETRIEVALS,
        KEEP,
        12,
        LIMIT,
        |v, id| {
            crate::backup_remote_receipt::record(v)?;
            identity(v, id)
        },
        |_, r| retrieval_finished(r, &boot),
    )?;
    lock.recheck()?;
    Ok(retired)
}
