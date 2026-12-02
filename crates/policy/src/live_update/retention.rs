// SPDX-License-Identifier: MIT
//! Retire only a verified, unreferenced dated point after removing its menu entries.
use super::{CURRENT, LIMIT, State, boot, field, pending, restore};
use crate::{boot_entries, boot_volume::Volume, namespaces, root_rebind_boot, subvolume};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{fs, os::fd::AsFd, path::Path};

const RECEIPT: &str = "retirement.json";
const MENU: &str = "limine/limine.conf";

pub(super) fn idle(state: &State) -> Result<()> {
    require(
        state
            .read(RECEIPT, LIMIT)?
            .is_none_or(|record| record["phase"] == "complete"),
        "interrupted dated restore point retirement requires review",
    )
}

pub(super) fn remove_artifact(
    volume: &Volume,
    name: &str,
    digest: &Value,
    lock: &files::Lock,
) -> Result<()> {
    let path = Path::new(name);
    let artifact = volume.artifact(path, 256 * super::MIB)?;
    require(value!(artifact.sha) == *digest, "retired artifact changed")?;
    let parent = volume.directory(
        path.parent()
            .ok_or_else(|| Error("artifact parent absent".into()))?,
    )?;
    let mut authorize = || {
        lock.recheck()?;
        volume.writable()
    };
    let removed = artifact
        .quarantine_original(&parent, artifact.bytes, &mut authorize)?
        .unlink(&mut authorize)?;
    artifact.require_owned_removal(&removed)?;
    parent.sync_all()?;
    Ok(())
}

pub(super) fn make_room(state: &State, control: &str, lock: &files::Lock) -> Result<bool> {
    idle(state)?;
    let volume = Volume::observe()?;
    let directories = boot::restore_directories(&volume)?;
    if directories.len() < boot::KEEP {
        return Ok(false);
    }
    let current = state.read(CURRENT, LIMIT)?.unwrap_or(Value::Null);
    let mut candidates = Vec::new();
    for dir in directories {
        let id = dir
            .to_str()
            .ok_or_else(|| Error("dated directory name encoding".into()))?;
        let candidate = state
            .read(&format!("{id}.json"), LIMIT)?
            .ok_or_else(|| Error("restore point has no retention receipt".into()))?;
        if candidate["id"] != current["id"]
            && candidate["bootable"] == true
            && !pending(&candidate)
            && candidate["pinned"] != true
        {
            candidates.push(candidate);
        }
    }
    candidates.sort_by_key(|row| row["utc_seconds"].as_u64());
    for candidate in candidates {
        let id = field(&candidate, "id")?;
        if let Some(plan) = Plan::observe(&volume, &candidate, control)? {
            let (_, snapshot) = restore::point(state, id)?;
            boot::verify(&candidate)?;
            let mut receipt =
                value!({"schema":1,"id":id,"snapshot":candidate["snapshot"],"phase":"intent"});
            state.write(RECEIPT, &receipt)?;
            plan.remove_entries(&volume, lock)?;
            receipt["phase"] = value!("entries-removed");
            state.write(RECEIPT, &receipt)?;
            for (name, sha) in json::object(&candidate["publication"]["artifacts"])? {
                remove_artifact(&volume, name, sha, lock)?;
            }
            let relative = format!("enzimos/live-restore/{id}");
            let directory = volume.directory(Path::new(&relative))?;
            require(
                files::directory_names(&directory, 1)?.is_empty(),
                "retired restore directory has foreign files",
            )?;
            drop(directory);
            volume.writable()?;
            fs::remove_dir(volume.path(Path::new(&relative))?)?;
            volume
                .directory(Path::new("enzimos/live-restore"))?
                .sync_all()?;
            ensure_unmounted(control, id)?;
            lock.recheck()?;
            subvolume::destroy_readonly_original(
                state.dir.as_fd(),
                snapshot.as_fd(),
                &candidate["snapshot"],
            )?;
            let path = Path::new(super::STATE).join(format!("{id}.json"));
            require(
                state.read(&format!("{id}.json"), LIMIT)?.as_ref() == Some(&candidate),
                "restore receipt changed during retirement",
            )?;
            fs::remove_file(path)?;
            state.dir.sync_all()?;
            receipt["phase"] = value!("complete");
            state.write(RECEIPT, &receipt)?;
            return Ok(true);
        }
    }
    Err(Error(
        "dated restore point retention has no unreferenced candidate".into(),
    ))
}

fn ensure_unmounted(control: &str, id: &str) -> Result<()> {
    let root = format!("/{control}/live-update-v1/{id}");
    let target = format!("{}/{}", super::STATE, id);
    namespaces::observe_active()?.refuse_subtrees(&target, &target, &root)
}

struct Plan {
    uefi_entries: Vec<(String, Value)>,
    bios: Option<(String, String)>,
}

impl Plan {
    fn observe(volume: &Volume, point: &Value, control: &str) -> Result<Option<Self>> {
        let id = crate::identity::safe_id(field(point, "id")?)?;
        let mut texts = root_rebind_boot::texts(volume)?;
        let mut uefi_entries = Vec::new();
        let mut bios = None;
        let entries = &point["publication"]["entries"];
        if point["boot"]["uefi"] == true {
            for flavor in ["linux", "linux-lts"] {
                let name = field(&entries[flavor], "name")?;
                if texts.remove(name).is_none() {
                    return Err(Error("retirement loader entry missing".into()));
                }
                uefi_entries.push((name.to_owned(), entries[flavor]["sha256"].clone()));
            }
        } else {
            let body = &texts[MENU];
            let parsed = boot_entries::menu(body)?;
            let selected = &parsed.entries[parsed.selected - 1].title;
            let name = field(&entries["linux"], "name")?;
            let group = name.rsplit_once('/').map(|(group, _)| group);
            let kept = parsed
                .entries
                .iter()
                .filter(|entry| {
                    entries["linux"]["name"] != entry.title
                        && entries["linux-lts"]["name"] != entry.title
                        && group != Some(entry.title.as_str())
                })
                .collect::<Vec<_>>();
            let Some(number) = kept.iter().position(|entry| &entry.title == selected) else {
                return Ok(None);
            };
            let mut next = parsed.header;
            for entry in kept {
                next.push_str(&entry.text);
            }
            let next = crate::recovery_boot::replace_default(
                &next,
                "default_entry: ",
                &(number + 1).to_string(),
            )?;
            boot_entries::menu(&next)?;
            bios = Some((body.clone(), next.clone()));
            texts.insert(MENU.into(), next);
        }
        let paths = json::object(&point["publication"]["artifacts"])?;
        let root_id = format!("subvolid={}", json::unsigned(&point["snapshot"]["id"])?);
        if texts.values().any(|body| {
            body.contains(id)
                || body.contains(&root_id)
                || paths.keys().any(|path| body.contains(path))
        }) {
            return Ok(None);
        }
        if ensure_unmounted(control, id).is_err() {
            return Ok(None);
        }
        let relative = format!("enzimos/live-restore/{id}");
        let directory = volume.directory(Path::new(&relative))?;
        let members = files::directory_names(&directory, 4)?;
        require(
            members.len() == 4
                && members.iter().all(|member| {
                    member
                        .to_str()
                        .is_some_and(|name| paths.contains_key(&format!("{relative}/{name}")))
                }),
            "restore directory inventory changed",
        )?;
        Ok(Some(Self { uefi_entries, bios }))
    }

    fn remove_entries(self, volume: &Volume, lock: &files::Lock) -> Result<()> {
        if let Some((before, after)) = &self.bios {
            boot::write(volume, MENU, Some(before), after, lock)?;
        }
        for (name, sha) in self.uefi_entries {
            remove_artifact(volume, &name, &sha, lock)?;
        }
        Ok(())
    }
}
