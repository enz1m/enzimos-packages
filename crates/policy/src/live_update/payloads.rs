// SPDX-License-Identifier: MIT
//! Retire live boot payloads once a later publication replaced every reference.
use super::{LIMIT, State, field, retention};
use crate::{boot_volume::Volume, root_rebind_boot};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, fs, path::Path};

const LIST: &str = "live-payloads.json";
const PARENT: &str = "enzimos/live-system";
const BOUND: usize = 64;

fn artifacts(row: &Value) -> impl Iterator<Item = &String> {
    row["artifacts"]
        .as_object()
        .into_iter()
        .flat_map(|paths| paths.keys())
}

/// A file at the boot volume root is named by a whole path word, which a
/// longer path ending in the same name does not match.
fn mentions(body: &str, path: &str) -> bool {
    if path.contains('/') {
        return body.contains(path);
    }
    body.split_whitespace()
        .any(|word| word.trim_start_matches("boot():").trim_start_matches('/') == path)
}

/// Publications other than `current` whose files no loader text names. A file
/// the current publication shares, such as an identical signed UKI, stays with it.
fn superseded(rows: &[Value], texts: &BTreeMap<String, String>, current: &str) -> Vec<String> {
    let kept = rows
        .iter()
        .filter(|row| row["id"] == current)
        .flat_map(artifacts)
        .collect::<Vec<_>>();
    rows.iter()
        .filter(|row| row["id"] != current)
        .filter(|row| {
            let directory = format!("{PARENT}/{}/", row["id"].as_str().unwrap_or_default());
            !texts.values().any(|body| {
                body.contains(&directory)
                    || artifacts(row).any(|path| !kept.contains(&path) && mentions(body, path))
            })
        })
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect()
}

fn remove(volume: &Volume, row: &Value, current: &Value, lock: &files::Lock) -> Result<()> {
    let id = crate::identity::safe_id(field(row, "id")?)?;
    for (name, digest) in json::object(&row["artifacts"])? {
        if current["artifacts"].get(name).is_some() {
            continue;
        }
        match fs::symlink_metadata(volume.path(Path::new(name))?) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => retention::remove_artifact(volume, name, digest, lock)?,
        }
    }
    let relative = format!("{PARENT}/{id}");
    match fs::symlink_metadata(volume.path(Path::new(&relative))?) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    require(
        files::directory_names(&volume.directory(Path::new(&relative))?, 1)?.is_empty(),
        "superseded live boot directory has foreign files",
    )?;
    lock.recheck()?;
    volume.writable()?;
    fs::remove_dir(volume.path(Path::new(&relative))?)?;
    volume.directory(Path::new(PARENT))?.sync_all()?;
    Ok(())
}

/// Record the applied publication, then remove earlier ones nothing references.
/// An update without boot changes rechecks the payloads an earlier one retained.
pub(super) fn retire(state: &State, record: &Value, lock: &files::Lock) -> Result<()> {
    let mut rows = match state.read(LIST, LIMIT)? {
        Some(list) => list
            .as_array()
            .cloned()
            .ok_or_else(|| Error("invalid live payload list".into()))?,
        None => Vec::new(),
    };
    let (current_id, current) = if let Some(publication) = record.get("live_publication") {
        let id = field(record, "id")?.to_owned();
        if !rows.iter().any(|row| row["id"] == id.as_str()) {
            rows.push(value!({"id":id,"artifacts":publication["artifacts"]}));
        }
        // The first live publication replaces the installer's kernels and images.
        let mut installed = value!({});
        for anchor in record["live_anchors"]
            .as_object()
            .into_iter()
            .flat_map(|a| a.values())
        {
            for (path, digest) in anchor["files"].as_object().into_iter().flatten() {
                installed[path] = digest.clone();
            }
        }
        let original = format!("installed-{id}");
        if installed.as_object().is_some_and(|files| !files.is_empty())
            && !rows.iter().any(|row| row["id"] == original.as_str())
        {
            rows.push(value!({"id":original,"artifacts":installed}));
        }
        (id, value!({"artifacts":publication["artifacts"]}))
    } else {
        let Some(latest) = rows.iter().rev().find(|row| {
            row["id"]
                .as_str()
                .is_some_and(|id| !id.starts_with("installed-"))
        }) else {
            return Ok(());
        };
        if rows.len() < 2 {
            return Ok(());
        }
        (field(latest, "id")?.to_owned(), latest.clone())
    };
    require(rows.len() <= BOUND, "live boot payload list bound")?;
    state.write(LIST, &Value::Array(rows.clone()))?;
    let volume = Volume::observe()?;
    require(
        volume.uuid == field(&record["boot"], "uuid")?,
        "live payload ESP changed",
    )?;
    let retired = superseded(&rows, &root_rebind_boot::texts(&volume)?, &current_id);
    for row in rows.iter().filter(|row| {
        row["id"]
            .as_str()
            .is_some_and(|id| retired.iter().any(|r| r == id))
    }) {
        remove(&volume, row, &current, lock)?;
    }
    rows.retain(|row| {
        !row["id"]
            .as_str()
            .is_some_and(|id| retired.iter().any(|r| r == id))
    });
    state.write(LIST, &Value::Array(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, uki: &str) -> Value {
        value!({"id":id,"artifacts":{
            format!("{PARENT}/{id}/vmlinuz-linux"):"a",
            format!("enzimos/secure-boot/{uki}.efi"):"b"}})
    }

    #[test]
    fn retires_live_payloads_only_after_every_reference_moved() {
        let rows = [
            row("first", "u1"),
            row("restored", "u2"),
            row("shared", "u3"),
            row("second", "u3"),
        ];
        let texts = BTreeMap::from([
            (
                "loader/entries/linux.conf".to_owned(),
                format!("linux /{PARENT}/second/vmlinuz-linux\nuki /enzimos/secure-boot/u3.efi\n"),
            ),
            (
                "loader/entries/enzimos-restored-x-linux.conf".to_owned(),
                "uki /enzimos/secure-boot/u2.efi\n".to_owned(),
            ),
        ]);
        assert_eq!(superseded(&rows, &texts, "second"), ["first", "shared"]);
        assert!(superseded(&rows[..1], &texts, "first").is_empty());
    }

    #[test]
    fn installer_images_retire_only_when_no_entry_names_them() {
        let installed = value!({"id":"installed-second","artifacts":{
            "vmlinuz-linux":"a","initramfs-linux.img":"b"}});
        let rows = [row("second", "u3"), installed];
        let live = BTreeMap::from([(
            "loader/entries/linux.conf".to_owned(),
            format!(
                "linux /{PARENT}/second/vmlinuz-linux\ninitrd /{PARENT}/second/initramfs-linux.img\n"
            ),
        )]);
        assert_eq!(superseded(&rows, &live, "second"), ["installed-second"]);
        let fallback = BTreeMap::from([(
            "limine/limine.conf".to_owned(),
            "/fallback\n    path: boot():/vmlinuz-linux\n".to_owned(),
        )]);
        assert!(superseded(&rows, &fallback, "second").is_empty());
    }
}
