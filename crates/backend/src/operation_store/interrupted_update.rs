// SPDX-License-Identifier: MIT
//! A rolling update job that stopped without a result ends once its outcome is known.
use enzimos_platform::{Result, json};
use enzimos_policy::update_interruption::Settled;
use serde_json::{Value, json as value};

/// Result message of an attempt that stopped before publishing its generation.
pub(super) const STOPPED: &str =
    "The update stopped before it finished. The running system was not changed.";

/// An update-apply job of the rolling path whose result was never recorded.
pub(super) fn candidate(row: &Value) -> bool {
    let observation = &row["plan"]["observation"];
    row["state"] == "uncertain"
        && (row["operation"] == "update-apply" || depthcharge_live(row))
        && matches!(
            observation["source"].as_str(),
            Some("rolling" | "migration")
        )
        && observation["rolling_review"].is_object()
}

pub(super) fn depthcharge_live(row: &Value) -> bool {
    row["operation"] == "live-update-apply"
        && row["plan"]["observation"]["boot_management"] == "depthcharge-android-v4"
}

/// The completed record for `row` once its attempt has `settled`.
pub(super) fn resolved(row: &Value, settled: Settled) -> Result<Option<Value>> {
    if !candidate(row) {
        return Ok(None);
    }
    super::record::validate(row)?;
    let generation = format!("api-{}", json::string(&row["request_id"])?);
    let mut next = row.clone();
    next["state"] = value!("completed");
    next["progress"] = value!("completed");
    next["result"] = match (depthcharge_live(row), settled) {
        (true, Settled::Prepared(_)) => value!({"id":generation,"status":"applied-restart"}),
        (true, Settled::Stopped) => value!({"id":generation,"status":"failed",
            "message":STOPPED,"interrupted":false}),
        (false, Settled::Prepared(status)) => value!({
            "generation":generation,"status":status,"reboot_requested":false
        }),
        (false, Settled::Stopped) => value!({
            "generation":generation,"status":"failed-no-change","message":STOPPED,
            "reboot_requested":false
        }),
    };
    super::record::validate(&next)?;
    Ok(Some(next))
}
