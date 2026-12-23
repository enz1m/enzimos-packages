// SPDX-License-Identifier: MIT
//! Whether a person has a working desktop: signed in, with the same Shell running for a while.
use crate::operation;
use enzimos_platform::{Result, process};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};

const STABLE: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_secs(10);
const READY: &str = "enzimos-session-ready.target";
const PCI: &str = "/sys/bus/pci/devices";

/// Whether any display device has a driver.
pub(super) fn display_driver() -> bool {
    fs::read_dir(PCI)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let path = entry.path();
            fs::read_to_string(path.join("class")).is_ok_and(|class| class.starts_with("0x03"))
                && path.join("driver").exists()
        })
}

/// Shell processes of ordinary accounts as (account, process, start time).
fn shells() -> Vec<(u32, u32, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        if fs::read_to_string(path.join("comm")).is_ok_and(|name| name.trim() == "enzimos-shell")
            && let Ok(metadata) = fs::metadata(&path)
            && (1000..60000).contains(&metadata.uid())
            && let Ok(stat) = fs::read_to_string(path.join("stat"))
            && let Some(start) = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        {
            found.push((metadata.uid(), pid, start.to_owned()));
        }
    }
    found
}

/// The Shell starts this target once its first frame covers the screen.
fn ready(uid: u32) -> bool {
    process::run(
        "/usr/bin/systemctl",
        &[
            "--user",
            "-M",
            &format!("{uid}@"),
            "is-active",
            "--quiet",
            READY,
        ],
        &[],
        Duration::from_secs(20),
        4096,
    )
    .is_ok_and(|output| output.status.success())
}

/// Wait until one Shell has stayed up for the whole stable time. A desktop without a
/// display driver does not count when the installer had one.
pub(super) fn wait(driver_expected: &Value) -> Result<()> {
    operation::root_only()?;
    let mut since: BTreeMap<(u32, u32, String), Instant> = BTreeMap::new();
    loop {
        let running = shells()
            .into_iter()
            .filter(|(uid, _, _)| ready(*uid))
            .collect::<Vec<_>>();
        since.retain(|shell, _| running.contains(shell));
        for shell in running {
            since.entry(shell).or_insert_with(Instant::now);
        }
        if since.values().any(|start| start.elapsed() >= STABLE)
            && (*driver_expected != true || display_driver())
        {
            return Ok(());
        }
        std::thread::sleep(POLL);
    }
}
