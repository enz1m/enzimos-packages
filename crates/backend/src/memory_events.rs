// SPDX-License-Identifier: MIT
//! Recent memory events for the authenticated account. Never return journal text.
use enzimos_platform::{Result, process, require};
use serde_json::{Value, json};
use std::time::Duration;

pub(super) fn read(uid: u32) -> Result<Value> {
    let output = process::run(
        "/usr/bin/journalctl",
        &[
            "--quiet",
            "--no-pager",
            "--boot",
            "--since=-2min",
            "--output=json",
            "--output-fields=MESSAGE,_TRANSPORT,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_UID",
            "--grep=^(sending SIG(TERM|KILL) to process |oom-kill:|inference-memory: )",
            "-n",
            "96",
            "_TRANSPORT=kernel",
            "+",
            "_SYSTEMD_UNIT=earlyoom.service",
            "+",
            "_SYSTEMD_USER_UNIT=enzimos-inference.service",
            &format!("_UID={uid}"),
        ],
        &[],
        Duration::from_secs(4),
        512 * 1024,
    )?;
    // journalctl --grep returns one for an empty selection.
    require(
        output.status.success() || (output.status.code() == Some(1) && output.stdout.is_empty()),
        "memory events unavailable",
    )?;
    let mut events: Vec<_> = output
        .stdout
        .split(|b| *b == b'\n')
        .filter_map(|line| parse(&serde_json::from_slice(line).ok()?, uid))
        .collect();
    events.sort_by_key(|event| event["time"].as_u64());
    Ok(json!({"schema":1,"events":events}))
}

fn parse(row: &Value, uid: u32) -> Option<Value> {
    let time: u64 = row["__MONOTONIC_TIMESTAMP"].as_str()?.parse().ok()?;
    let message = row["MESSAGE"].as_str()?;
    let (pid, name, group) = if row["_TRANSPORT"] == "kernel" {
        let line = message.strip_prefix("oom-kill:")?;
        let (before, owner) = line.rsplit_once(",uid=")?;
        if owner.parse::<u32>().ok()? != uid {
            return None;
        }
        let (before, pid) = before.rsplit_once(",pid=")?;
        let (before, name) = before.split_once(",task=")?;
        let group = before
            .split_once(",task_memcg=")
            .map_or("", |(_, group)| group);
        (pid, name, group)
    } else if row["_SYSTEMD_UNIT"] == "earlyoom.service" {
        let text = message
            .strip_prefix("sending SIGTERM to process ")
            .or_else(|| message.strip_prefix("sending SIGKILL to process "))?;
        let (pid, rest) = text.split_once(" uid ")?;
        let (owner, rest) = rest.split_once(" \"")?;
        if owner.parse::<u32>().ok()? != uid {
            return None;
        }
        (pid, rest.split_once("\":")?.0, "")
    } else if row["_SYSTEMD_USER_UNIT"] == "enzimos-inference.service"
        && row["_UID"].as_str()?.parse::<u32>().ok()? == uid
    {
        let kind = match message {
            "inference-memory: stopped" => "stopped",
            "inference-memory: refused" => "refused",
            _ => return None,
        };
        return Some(json!({"time":time,"kind":kind}));
    } else {
        return None;
    };
    let pid = pid.parse::<u32>().ok().filter(|pid| *pid > 1)?;
    let name: String = name
        .chars()
        .take(16)
        .filter(|c| c.is_ascii_alphanumeric() || "._- ".contains(*c))
        .collect();
    let group = if group.starts_with(&format!("/user.slice/user-{uid}.slice/"))
        && group.len() <= 512
        && group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/@._-\\:".contains(&b))
    {
        group
    } else {
        ""
    };
    Some(json!({"time":time,"kind":"closed","pid":pid,"name":name,"group":group}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_victims_account_gets_bounded_metadata() {
        let mut row = json!({"__MONOTONIC_TIMESTAMP":"45","_SYSTEMD_UNIT":"earlyoom.service",
            "MESSAGE":"sending SIGTERM to process 56 uid 1000 \"enzim-mail\": oom_score 900, cmdline \"private\""});
        assert_eq!(
            parse(&row, 1000),
            Some(json!({"kind":"closed","time":45,"pid":56,"name":"enzim-mail","group":""}))
        );
        assert!(parse(&row, 1001).is_none());
        row["_SYSTEMD_UNIT"] = json!("other.service");
        assert!(parse(&row, 1000).is_none());
        row["_TRANSPORT"] = json!("kernel");
        row["MESSAGE"] = json!(
            "oom-kill:constraint=CONSTRAINT_NONE,task_memcg=/user.slice/user-1000.slice/app.slice/app-flatpak-org.example.App-12.scope,task=app,pid=22,uid=1000"
        );
        assert_eq!(parse(&row, 1000).unwrap()["pid"], 22);
        assert!(parse(&row, 1001).is_none());
        let ai = json!({"__MONOTONIC_TIMESTAMP":"46","_SYSTEMD_USER_UNIT":"enzimos-inference.service","_UID":"1000","MESSAGE":"inference-memory: stopped"});
        assert_eq!(parse(&ai, 1000).unwrap()["kind"], "stopped");
        assert!(parse(&ai, 1001).is_none());
    }
}
