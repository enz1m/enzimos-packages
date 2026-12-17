// SPDX-License-Identifier: MIT
//! Durable operation states bind a server-made plan and never replay uncertainty.
use super::{
    system_selection,
    system_wire::{OPERATIONS, hex},
};
use enzimos_platform::{Error, Result, json, require};
use serde_json::{Value, json as value};
pub(crate) const MAX_DOCUMENT: usize = 8192;
pub(crate) const PROGRESS: [&str; 7] = [
    "planned",
    "queued",
    "validating",
    "capturing",
    "transferring",
    "finishing",
    "completed",
];
fn invalid() -> Error {
    Error("job-record-invalid".into())
}
// The System1 canonical encoding includes a trailing newline in the digest.
pub(crate) fn canonical(body: &Value) -> Result<Vec<u8>> {
    let mut bytes = json::canonical(body)?;
    bytes.push(b'\n');
    Ok(bytes)
}
pub(crate) fn seal(body: &Value) -> Result<String> {
    Ok(json::sha256(&canonical(body)?))
}
pub(crate) fn destination_name(path: &str, id: &str) -> Result<String> {
    enzimos_platform::delivery_name::restored(path, id)
}

pub(crate) fn validate(body: &Value) -> Result<()> {
    json::fields(
        body,
        "schema request_id owner_uid operation state progress plan plan_sha256 result",
    )
    .map_err(|_| invalid())?;
    require(
        body["schema"].as_u64() == Some(3)
            && body["request_id"].as_str().is_some_and(|s| hex(s, 32))
            && body["owner_uid"]
                .as_u64()
                .is_some_and(|n| n < u64::from(u32::MAX))
            && body["operation"]
                .as_str()
                .is_some_and(|s| OPERATIONS.contains(&s)),
        "job-record-invalid",
    )?;
    let state = body["state"].as_str().ok_or_else(invalid)?;
    require(
        matches!(
            state,
            "planned" | "queued" | "running" | "completed" | "cancelled" | "uncertain"
        ) && body["progress"]
            .as_str()
            .is_some_and(|s| PROGRESS.contains(&s)),
        "job-record-invalid",
    )?;
    require(
        body["plan"].is_object()
            && canonical(body)?.len() <= MAX_DOCUMENT
            && body["plan_sha256"].as_str().is_some_and(|s| hex(s, 64))
            && body["plan_sha256"] == seal(&body["plan"])?,
        "job-plan-invalid",
    )?;
    let operation = enzimos_platform::json::string(&body["operation"])?;
    let schema = OPERATIONS
        .iter()
        .position(|s| *s == operation)
        .ok_or_else(|| Error("job-plan-invalid".into()))? as u64
        + 3;
    // Update checks recorded before they took a selection carry none; keep those records
    // readable. New plans are made through the selection check, so they always carry one.
    let selection = &body["plan"]["selection"];
    let recorded_without_selection = operation == "live-update-check" && selection.is_null();
    if system_selection::has_client_selection(schema) && !recorded_without_selection {
        system_selection::validate(schema, selection)?;
    }
    if operation == "own-file-restore" {
        let plan = &body["plan"];
        let selection = &plan["selection"];
        let name = destination_name(
            selection["path"].as_str().ok_or_else(invalid)?,
            selection["id"].as_str().ok_or_else(invalid)?,
        )?;
        require(
            plan["uid"] == body["owner_uid"]
                && plan["uid"]
                    .as_u64()
                    .is_some_and(|n| (1000..(1 << 31)).contains(&n))
                && plan["account"].is_object()
                && plan["account"]["uid"] == body["owner_uid"]
                && plan["filename"] == name,
            "job-plan-invalid",
        )?;
    }
    if state == "completed" {
        require(body["progress"] == "completed", "job-result-invalid")?;
        super::operation_result::validate(body)?;
    } else {
        require(
            body["result"].is_null() && body["progress"] != "completed",
            "job-result-invalid",
        )?;
    }
    require(
        match state {
            "planned" | "queued" => body["progress"] == state,
            "running" => matches!(
                body["progress"].as_str(),
                Some("validating" | "capturing" | "transferring" | "finishing")
            ),
            _ => true,
        },
        "job-record-invalid",
    )
}
pub(crate) fn initial(id: &str, uid: u32, operation: &str, plan: Value) -> Result<Value> {
    let digest = seal(&plan)?;
    let body = value!({"schema":3,"request_id":id,"owner_uid":uid,"operation":operation,"state":"planned",
        "progress":"planned","plan":plan,"plan_sha256":digest,"result":null});
    validate(&body)?;
    Ok(body)
}
pub(crate) fn transition(before: &Value, after: &Value) -> Result<()> {
    validate(before)?;
    validate(after)?;
    for key in [
        "schema",
        "request_id",
        "owner_uid",
        "operation",
        "plan",
        "plan_sha256",
    ] {
        require(before[key] == after[key], "job-plan-changed")?;
    }
    let a = enzimos_platform::json::string(&before["state"])?;
    let b = enzimos_platform::json::string(&after["state"])?;
    require(
        matches!(
            (a, b),
            ("planned", "queued" | "cancelled")
                | ("queued", "running" | "cancelled" | "uncertain")
                | ("running", "running" | "completed" | "uncertain")
        ),
        "job-transition-refused",
    )?;
    if a == "running" && b == "running" {
        let index = |body: &Value| {
            PROGRESS
                .iter()
                .position(|s| body["progress"] == *s)
                .ok_or_else(|| Error("job-transition-refused".into()))
        };
        require(index(after)? >= index(before)?, "job-transition-refused")?;
    }
    if matches!(b, "uncertain" | "cancelled") {
        require(
            before["progress"] == after["progress"],
            "job-transition-refused",
        )?;
    }
    Ok(())
}
pub(crate) fn public(body: &Value) -> Result<Value> {
    validate(body)?;
    let mut result = serde_json::Map::new();
    for name in [
        "schema",
        "request_id",
        "operation",
        "state",
        "progress",
        "plan_sha256",
        "result",
    ] {
        result.insert(name.into(), body[name].clone());
    }
    let observation = &body["plan"]["observation"];
    #[cfg(feature = "update-worker")]
    if body["operation"] == "update-apply" && observation["rolling_review"]["status"] == "available"
    {
        result.insert(
            "rolling_review_sha256".into(),
            Value::String(enzimos_policy::rolling_apply::plan_review_digest(
                observation,
            )?),
        );
    }
    if matches!(
        body["operation"].as_str(),
        Some("ai-component-change" | "hardware-driver-change" | "mesh-provider-change")
    ) {
        result.insert(
            "ai_component_review".into(),
            value!({"packages":observation["packages"],"removals":observation["removals"]}),
        );
    }
    Ok(Value::Object(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_checks_recorded_without_a_selection_stay_readable() {
        let id = "0123456789abcdef0123456789abcdef";
        let plan = |selection: Value| value!({"operation":"live-update-check","selection":selection});
        assert!(initial(id, 1000, "live-update-check", plan(Value::Null)).is_ok());
        assert!(initial(id, 1000, "live-update-check", value!({"operation":"live-update-check"})).is_ok());
        assert!(
            initial(id, 1000, "live-update-check", plan(value!({"allow_metered":true}))).is_ok()
        );
        assert!(
            initial(id, 1000, "live-update-check", plan(value!({"allow_metered":"yes"}))).is_err()
        );
        assert!(initial(id, 1000, "live-update-apply", plan(Value::Null)).is_err());
    }
}
