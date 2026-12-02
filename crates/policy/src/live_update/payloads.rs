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
                    || artifacts(row).any(|path| !kept.contains(&path) && body.contains(path))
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
pub(super) fn retire(state: &State, record: &Value, lock: &files::Lock) -> Result<()> {
    let Some(publication) = record.get("live_publication") else {
        return Ok(());
    };
    let id = field(record, "id")?;
    let mut rows = match state.read(LIST, LIMIT)? {
        Some(list) => list
            .as_array()
            .cloned()
            .ok_or_else(|| Error("invalid live payload list".into()))?,
        None => Vec::new(),
    };
    if !rows.iter().any(|row| row["id"] == id) {
        rows.push(value!({"id":id,"artifacts":publication["artifacts"]}));
    }
    require(rows.len() <= BOUND, "live boot payload list bound")?;
    state.write(LIST, &Value::Array(rows.clone()))?;
    let volume = Volume::observe()?;
    require(
        volume.uuid == field(&record["boot"], "uuid")?,
        "live payload ESP changed",
    )?;
    let retired = superseded(&rows, &root_rebind_boot::texts(&volume)?, id);
    for row in rows.iter().filter(|row| {
        row["id"]
            .as_str()
            .is_some_and(|id| retired.iter().any(|r| r == id))
    }) {
        remove(&volume, row, publication, lock)?;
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
}
