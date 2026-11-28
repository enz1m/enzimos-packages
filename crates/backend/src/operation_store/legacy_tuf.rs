// SPDX-License-Identifier: MIT
use enzimos_platform::{Result, json};
use enzimos_policy::update_apply_record;
use serde_json::{Value, json as value};

const BACKEND: &str = "/usr/lib/enzimos-backend/enzimos-system-backend";
const REFUSAL: &str = "last update source differs from live root";

pub(super) fn candidate(row: &Value) -> bool {
    let plan = &row["plan"];
    row["state"] == "uncertain"
        && row["progress"] == "capturing"
        && row["operation"] == "update-apply"
        && plan["observation"]["implementation_image"] == BACKEND
}

pub(super) fn resolved(
    row: &Value,
    receipt: &Value,
    filesystem_uuid: &Value,
) -> Result<Option<Value>> {
    if !candidate(row) {
        return Ok(None);
    }
    super::record::validate(row)?;
    let id = format!("api-{}", json::string(&row["request_id"])?);
    let plan = &row["plan"];
    let observed = &plan["observation"];
    if receipt["id"] != id
        || receipt["schema"] != 2
        || receipt["phase"] != "failed-before-change"
        || receipt["result"] != "failed-no-change"
        || receipt["filesystem_uuid"] != *filesystem_uuid
        || receipt["plan"] != *observed
        || receipt["boot_id"] != plan["boot_id"]
        || receipt["actor"]["executable_sha256"] != plan["implementation_sha256"]
        || plan["operation"] != "update-apply"
        || plan["request_id"] != row["request_id"]
        || plan["record_sha256"] != json::fingerprint(observed)?
    {
        return Ok(None);
    }
    update_apply_record::validate(receipt, &id)?;
    let failed_step = value!({
        "phase":"failed-before-change",
        "sha256":json::fingerprint(&value!({"reason":REFUSAL}))?
    });
    if !receipt["steps"].as_array().is_some_and(|steps| {
        steps.len() == 2 && steps[0]["phase"] == "resolved" && steps[1] == failed_step
    }) {
        return Ok(None);
    }

    let mut next = row.clone();
    next["state"] = value!("completed");
    next["progress"] = value!("completed");
    next["result"] = value!({
        "generation":id,
        "status":"failed-no-change",
        "message":REFUSAL,
        "reboot_requested":false
    });
    Ok(Some(next))
}
