// SPDX-License-Identifier: MIT
//! Bounded Settings projection of the live update ledger and dated restore points.
use super::{CURRENT, LIMIT, State, boot, pending, worker};
use crate::{kernel_arguments, operation};
use enzimos_platform::{Result, files, json};
use serde_json::{Value, json as value};
use std::path::Path;

pub(super) const TRY_ONCE: &str = "try-once.json";
const RESTORE: &str = "restore-transition.json";
const ROWS: usize = 512;

/// Why a restart is needed, from the package names that touched boot inputs.
fn restart_reason(name: &str) -> &'static str {
    if name.ends_with("-ucode") || name.starts_with("linux-firmware") {
        "firmware"
    } else if name.starts_with("linux") && !name.starts_with("linux-api-headers") {
        "kernel"
    } else if matches!(
        name,
        "systemd" | "systemd-libs" | "mkinitcpio" | "cryptsetup" | "lvm2" | "mdadm" | "pacman"
    ) {
        "startup"
    } else {
        "boot-files"
    }
}

fn rows(list: &Value) -> Value {
    Value::Array(
        list.as_array()
            .into_iter()
            .flatten()
            .take(ROWS)
            .map(|row| value!({"name":row["name"],"version":row["version"]}))
            .collect(),
    )
}

fn review(state: &State, records: &[Value]) -> Result<Value> {
    let Some(review) = state.read("review.json", LIMIT)? else {
        return Ok(Value::Null);
    };
    if !super::runtime_repair::current(&review) {
        return Ok(Value::Null);
    }
    let digest = json::sha256(&json::canonical(&review)?);
    // A review that a finished transaction already applied offers nothing more.
    if records
        .iter()
        .any(|row| row["phase"] == "applied" && row["review_sha256"] == digest.as_str())
    {
        return Ok(
            value!({"status":"installed","checked_seconds":review["checked_at"],
            "review_sha256":digest,"count":0,"removal_count":0,"packages":[],"removals":[],
            "predicted":null}),
        );
    }
    let packages = review["packages"].as_array().cloned().unwrap_or_default();
    let removals = review["removals"].as_array().cloned().unwrap_or_default();
    Ok(
        value!({"status":review["status"],"runtime_action":review["runtime_action"],"runtime_repair":review["runtime_repair"],"checked_seconds":review["checked_at"],
        "review_sha256":digest,
        "count":packages.len(),"removal_count":removals.len(),
        "download_bytes":review["download_bytes"],
        "packages":rows(&review["packages"]),"removals":rows(&review["removals"]),
        "predicted":if review["status"] == "available" { review["predicted"].clone() } else { Value::Null }}),
    )
}

fn kernel_args() -> String {
    files::read_kernel(Path::new("/proc/cmdline"), 65536)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

fn previewing(args: &str, record: &Value) -> bool {
    let Some(id) = record["snapshot"]["id"].as_u64() else {
        return false;
    };
    let root = format!("subvolid={id}");
    kernel_arguments::values(args, "enzimos.live-preview").contains(&"1")
        && kernel_arguments::values(args, "rootflags")
            .iter()
            .any(|flags| flags.split(',').any(|flag| flag == root))
}

fn restored_as(args: &str) -> Option<String> {
    kernel_arguments::values(args, "enzimos.live-restored")
        .first()
        .map(|id| (*id).to_owned())
}

fn is_baseline(record: &Value) -> bool {
    record["reason"] == "before-live-updates"
}

fn point(record: &Value, state: &str, interrupted: bool) -> Value {
    let packages = record["packages"].as_array().map_or(0, Vec::len);
    let removals = record["removals"].as_array().map_or(0, Vec::len);
    let kernel_changed = record["restart_reasons"].as_array().map_or_else(
        || {
            record["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(record["removals"].as_array().into_iter().flatten())
                .filter_map(|row| row["name"].as_str())
                .any(|name| restart_reason(name) == "kernel")
        },
        |reasons| reasons.iter().any(|reason| reason == "kernel"),
    );
    value!({"id":record["id"],"utc_seconds":record["utc_seconds"],"state":state,
        "changes":packages + removals,"kernel":record["publication"]["kernels"]["linux"],
        "kernel_changed":kernel_changed,"result":record["result"],"pinned":record["pinned"] == true,
        "baseline":is_baseline(record),
        "interrupted":interrupted && pending(record)})
}

/// The running system's outstanding activation, strongest first.
fn activation(records: &[Value], boot: &Value) -> Value {
    let mut restart = Vec::new();
    let mut sign_out = None::<Option<u64>>;
    let mut carried_sign_out = None::<Option<u64>>;
    for record in records
        .iter()
        .filter(|row| row["boot_id"] == *boot && row["phase"] == "applied")
    {
        if let Some(reasons) = record["restart_reasons"].as_array() {
            for reason in reasons.iter().filter_map(Value::as_str) {
                if !restart.contains(&reason) {
                    restart.push(reason);
                }
            }
        } else {
            for row in record["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(record["removals"].as_array().into_iter().flatten())
            {
                let affected = row["affected"].as_u64().unwrap_or(0);
                let name = row["name"].as_str().unwrap_or_default();
                if affected & 4 != 0 && !restart.contains(&restart_reason(name)) {
                    restart.push(restart_reason(name));
                }
            }
        }
        if record["result"] == "applied-restart" && restart.is_empty() {
            restart.push("boot-files");
        }
        if record["result"] == "applied-sign-out" {
            let applied = record["applied_seconds"].as_u64();
            if record["affected"]
                .as_u64()
                .is_none_or(|flags| flags & 2 != 0)
            {
                sign_out = Some(sign_out.flatten().max(applied));
            } else {
                // A later unrelated update can inherit the pending sign-out.
                carried_sign_out =
                    Some(carried_sign_out.flatten().into_iter().chain(applied).min());
            }
        }
    }
    if !restart.is_empty() {
        restart.sort_unstable();
        return value!({"action":"restart","reasons":restart});
    }
    sign_out.or(carried_sign_out).map_or(
        Value::Null,
        |since| value!({"action":"sign-out","reasons":["desktop"],"applied_seconds":since}),
    )
}

/// What a running supervised apply is doing, from the durable status record.
pub(super) fn stage(status: &Value) -> Option<&'static str> {
    let job = &status["job"];
    if !matches!(job["phase"].as_str(), Some("queued" | "running")) {
        return None;
    }
    let started = job["utc_seconds"].as_u64().unwrap_or(u64::MAX);
    if status["utc_seconds"].as_u64().is_none_or(|at| at < started) {
        return Some("downloading");
    }
    Some(match status["phase"].as_str() {
        Some("intent" | "snapshot-verified" | "boot-ready" | "boot-selected") => "saving",
        Some("commit-entered") => "installing",
        _ => "finishing",
    })
}

fn last_applied_seconds(records: &[Value]) -> Option<u64> {
    records
        .iter()
        .find(|row| row["phase"] == "applied" && !is_baseline(row))
        .and_then(|row| {
            row["applied_seconds"]
                .as_u64()
                .or_else(|| row["utc_seconds"].as_u64())
        })
}

fn removable_count(bootable: &[(&Value, &str)]) -> usize {
    bootable
        .iter()
        .skip(1)
        .filter(|(record, state)| {
            *state == "previous" && record["pinned"] != true && !pending(record)
        })
        .count()
}

/// Settings view of the opt-in live update mode.
///
/// # Errors
///
/// Refuses unreadable or invalid local state.
pub(super) fn settings() -> Result<Value> {
    operation::root_only()?;
    if !super::enabled()? {
        // Waiting for, or refused, the switch from the staged updater.
        return Ok(value!({"schema":1,"mode":"switching","adoption":super::adoption()?}));
    }
    if super::adoption_retry_needed()? {
        return Ok(value!({"schema":1,"mode":"switching",
            "adoption":{"state":"deferred","reason":"previous-update-unfinished"}}));
    }
    let args = kernel_args();
    let preview = kernel_arguments::values(&args, "enzimos.live-preview").contains(&"1");
    let status = super::status()?;
    let integrity = super::runtime_repair::report();
    let Some(state) = State::optional()? else {
        return Ok(
            value!({"schema":1,"mode":"managed","runtime":integrity,"preview":preview,"stage":null,"status":status,"review":null,
            "points":[],"keep":boot::KEEP,"activation":null}),
        );
    };
    let boot_id = value!(operation::boot_id()?);
    let mut records = Vec::new();
    for name in files::directory_names(&state.dir, 256)? {
        if let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| id.starts_with("pre-update-"))
            && let Some(record) = state.read(&format!("{id}.json"), LIMIT)?
            && record["id"] == id
        {
            records.push(record);
        }
    }
    if let Some(current) = state.read(CURRENT, LIMIT)?
        && !records.iter().any(|row| row["id"] == current["id"])
    {
        records.push(current);
    }
    records.sort_by_key(|row| std::cmp::Reverse(row["utc_seconds"].as_u64()));
    let once = state
        .read(TRY_ONCE, 65536)?
        .filter(|row| row["boot_id"] == boot_id);
    let restore = state.read(RESTORE, LIMIT)?;
    let running_clone = restored_as(&args);
    let mut points = Vec::new();
    let mut bootable = Vec::new();
    for record in records.iter().filter(|row| row["bootable"] == true) {
        let id = &record["id"];
        let from_restore = restore.as_ref().filter(|r| r["source"] == *id);
        let state = if previewing(&args, record)
            || from_restore.is_some_and(|r| {
                r["phase"] == "boot-ready" && running_clone.as_deref() == r["id"].as_str()
            }) {
            "current"
        } else if once.as_ref().is_some_and(|row| row["id"] == *id)
            || from_restore
                .is_some_and(|r| r["phase"] == "boot-ready" && r["created_boot"] == boot_id)
        {
            "ready-after-restart"
        } else if from_restore.is_some_and(|r| r["phase"] == "boot-ready") {
            "didnt-start"
        } else {
            "previous"
        };
        bootable.push((record, state));
        points.push(point(record, state, status["interrupted"] == true));
    }
    let applied = last_applied_seconds(&records);
    let awaiting_keep = restore.as_ref().is_some_and(|r| {
        r["phase"] == "boot-ready" && running_clone.as_deref() == r["id"].as_str()
    });
    let removable_points = removable_count(&bootable);
    let esp = files::directory(Path::new("/boot"), Some(0))
        .ok()
        .and_then(|dir| crate::update_resources::available(&dir).ok());
    Ok(
        value!({"schema":1,"mode":"managed","runtime":integrity,"preview":preview,"stage":stage(&status),"status":status,
        "review":review(&state, &records)?,"points":points,"keep":boot::KEEP,
        "removable_points":removable_points,
        "boot_free_bytes":esp,"last_applied_seconds":applied,
        "restored":running_clone.as_ref().map(|_| value!({"awaiting_keep":awaiting_keep,
            "id":restore.as_ref().map(|r| r["id"].clone()),"source":restore.as_ref().map(|r| r["source"].clone())})),
        "repair":match status["result"].as_str() {
            Some("boot-publication-failed") => value!("boot-files"),
            Some("failed-hook-changed-root") => value!("hook-changed-root"),
            _ => Value::Null,
        },
        "activation":activation(&records, &boot_id),
        "job":worker::status(&state)?}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_reasons_name_the_changed_boot_input() {
        assert_eq!(restart_reason("linux"), "kernel");
        assert_eq!(restart_reason("linux-lts"), "kernel");
        assert_eq!(restart_reason("linux-firmware-intel"), "firmware");
        assert_eq!(restart_reason("intel-ucode"), "firmware");
        assert_eq!(restart_reason("systemd"), "startup");
        assert_eq!(restart_reason("dkms"), "boot-files");
    }

    #[test]
    fn activation_reports_only_the_current_boot() {
        let boot = value!("this");
        let kernel = value!({"boot_id":"this","phase":"applied","result":"applied-restart",
            "packages":[{"name":"linux","affected":5}],"removals":[]});
        let desktop = value!({"boot_id":"this","phase":"applied","result":"applied-sign-out",
            "applied_seconds":10,"packages":[{"name":"enzimos-desktop-runtime","affected":3}],"removals":[]});
        let earlier = value!({"boot_id":"old","phase":"applied","result":"applied-restart",
            "packages":[{"name":"linux","affected":4}],"removals":[]});
        assert_eq!(activation(&[earlier.clone()], &boot), Value::Null);
        assert_eq!(
            activation(&[kernel, desktop.clone(), earlier], &boot),
            value!({"action":"restart","reasons":["kernel"]})
        );
        assert_eq!(
            activation(std::slice::from_ref(&desktop), &boot),
            value!({"action":"sign-out","reasons":["desktop"],"applied_seconds":10})
        );
        let mut newer = desktop.clone();
        newer["applied_seconds"] = value!(20);
        newer["affected"] = value!(2);
        let mut unrelated = newer.clone();
        unrelated["applied_seconds"] = value!(30);
        unrelated["affected"] = value!(0);
        assert_eq!(
            activation(&[unrelated, newer, desktop], &boot),
            value!({"action":"sign-out","reasons":["desktop"],"applied_seconds":20})
        );
    }

    #[test]
    fn preview_matches_only_its_snapshot() {
        let args = "ro rootflags=compress=zstd,subvolid=301 enzimos.live-preview=1\n";
        assert!(previewing(args, &value!({"snapshot":{"id":301}})));
        assert!(!previewing(args, &value!({"snapshot":{"id":30}})));
        assert!(!previewing(
            "ro rootflags=compress=zstd,subvolid=301",
            &value!({"snapshot":{"id":301}})
        ));
        assert!(!previewing(
            "rootflags=subvolid=301 -- enzimos.live-preview=1",
            &value!({"snapshot":{"id":301}})
        ));
        assert_eq!(
            restored_as("a=\"enzimos.live-restored=x\" enzimos.live-restored=y\n").as_deref(),
            Some("y")
        );
    }

    #[test]
    fn stage_follows_the_current_transaction() {
        let job = value!({"phase":"running","utc_seconds":100});
        let at = |phase: &str, seconds: u64| {
            stage(&value!({"phase":phase,"utc_seconds":seconds,"job":job}))
        };
        assert_eq!(at("applied", 50), Some("downloading"));
        assert_eq!(at("boot-ready", 101), Some("saving"));
        assert_eq!(at("commit-entered", 101), Some("installing"));
        assert_eq!(at("live-boot-ready", 101), Some("finishing"));
        assert_eq!(
            stage(&value!({"phase":"applied","job":{"phase":"complete"}})),
            None
        );
    }

    #[test]
    fn removable_count_matches_manual_prune_exclusions() {
        let newest = value!({"id":"pre-update-4","phase":"applied","pinned":false});
        let older_ok = value!({"id":"pre-update-3","phase":"applied","pinned":false});
        let older_pinned = value!({"id":"pre-update-2","phase":"applied","pinned":true});
        let older_pending = value!({"id":"pre-update-1","phase":"boot-ready","pinned":false});
        let older_selected = value!({"id":"pre-update-0","phase":"applied","pinned":false});
        assert_eq!(
            removable_count(&[
                (&newest, "previous"),
                (&older_ok, "previous"),
                (&older_pinned, "previous"),
                (&older_pending, "previous"),
                (&older_selected, "ready-after-restart"),
            ]),
            1
        );
    }

    #[test]
    fn baseline_adoption_is_marked_and_excluded_from_last_applied() {
        let baseline = value!({
            "id": "pre-update-1",
            "phase": "applied",
            "reason": "before-live-updates",
            "utc_seconds": 100,
            "applied_seconds": 101,
            "packages": [],
            "removals": [],
            "publication": {"kernels": {"linux": "6.12"}}
        });
        assert_eq!(point(&baseline, "previous", false)["baseline"], value!(true));
        assert_eq!(last_applied_seconds(std::slice::from_ref(&baseline)), None);

        let update = value!({
            "id": "pre-update-2",
            "phase": "applied",
            "utc_seconds": 200,
            "applied_seconds": 205,
            "packages": [{"name": "bash"}],
            "removals": [],
            "publication": {"kernels": {"linux": "6.12"}}
        });
        assert_eq!(point(&update, "previous", false)["baseline"], value!(false));
        assert_eq!(last_applied_seconds(&[update, baseline]), Some(205));
    }
}
