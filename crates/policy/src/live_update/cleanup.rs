// SPDX-License-Identifier: MIT
//! Retire a restored root after a later confirmed restore superseded it.
use super::{LIMIT, State, boot, field, restore, retention};
use crate::{boot_entries, boot_volume::Volume, namespaces, storage_runtime};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    fs,
    os::fd::AsFd,
    path::{Path, PathBuf},
};

const RECEIPT: &str = "retirement.json";
const MENU: &str = "limine/limine.conf";
const LOADER: &str = "loader/loader.conf";
const FLAVORS: [&str; 2] = ["linux", "linux-lts"];

fn restored_id(name: &str) -> Option<&str> {
    let id = name.strip_suffix(".json")?;
    let suffix = id.strip_prefix("restored-")?;
    (suffix.len() == 24 && suffix.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

/// The menu without the root's own entries, or `None` while it remains the default.
fn bios_without(body: &str, id: &str) -> Result<Option<String>> {
    boot::menu_without(body, |title: &str| {
        title.starts_with("enzimOS restored ")
            && FLAVORS
                .iter()
                .any(|flavor| title.ends_with(&format!("({flavor}, {id})")))
    })
}

/// Plan the retirement of one superseded root, or `None` while anything names it.
fn plan(
    texts: &BTreeMap<String, String>,
    record: &Value,
    id: &str,
    one_shot: &str,
) -> Result<Option<Value>> {
    let mut rest = texts.clone();
    let mut entries = Vec::new();
    let mut artifacts = value!({});
    let mut bios = Value::Null;
    if record["boot"]["uefi"] == true {
        let loader = boot_entries::fields(&texts[LOADER], false)?;
        for flavor in FLAVORS {
            let leaf = format!("enzimos-{id}-{flavor}.conf");
            if loader.get("default") == Some(&leaf) || one_shot == leaf {
                return Ok(None);
            }
            if let Some(body) = rest.remove(&format!("loader/entries/{leaf}")) {
                entries.push(value!([
                    format!("loader/entries/{leaf}"),
                    json::sha256(body.as_bytes())
                ]));
                // An interrupted publication recorded no digests.
                if record["publication"].is_null()
                    && let Some(uki) = boot_entries::fields(&body, false)?.get("uki")
                {
                    artifacts[uki.trim_start_matches('/')] = Value::Null;
                }
            }
        }
    } else {
        let Some(next) = bios_without(&texts[MENU], id)? else {
            return Ok(None);
        };
        if next != texts[MENU] {
            bios = value!([texts[MENU], next]);
            rest.insert(MENU.into(), next);
        }
    }
    if rest.values().any(|body| body.contains(id)) {
        return Ok(None);
    }
    if let Some(map) = record["publication"]["artifacts"].as_object() {
        for (path, sha) in map {
            if path.starts_with("enzimos/secure-boot/") && path.ends_with(".efi") {
                artifacts[path] = sha.clone();
            }
        }
    }
    Ok(Some(
        value!({"schema":1,"kind":"restored-root","id":id,"phase":"intent",
        "root":record["root"],"entries":entries,"bios":bios,"artifacts":artifacts,
        "record_sha256":json::fingerprint(record)?}),
    ))
}

fn unmounted(top: &Path, id: &str) -> Result<()> {
    let path = top.join(id);
    let path = path
        .to_str()
        .ok_or_else(|| Error("restored root path encoding".into()))?;
    namespaces::observe_active()?.refuse_subtrees(path, path, &format!("/{id}"))
}

/// Retire every restored root that a later restore replaced. A confirmed one
/// goes only once its replacement was confirmed too.
pub(super) fn superseded_roots(state: &State, control: &str, lock: &files::Lock) -> Result<()> {
    retention::resume(state, control, lock)?;
    let Some(transition) = state.read(restore::RECEIPT, LIMIT)? else {
        return Ok(());
    };
    let confirmed = transition["phase"] == "confirmed";
    if !confirmed && restore::idle(state).is_err() {
        return Ok(());
    }
    let guard = storage_runtime::Guard::observe()?;
    let running = field(&guard.configuration, "root_subvol")?.to_owned();
    for name in files::directory_names(&state.dir, 256)? {
        let Some(id) = name.to_str().and_then(restored_id) else {
            continue;
        };
        let Some(record) = state.read(&format!("{id}.json"), LIMIT)? else {
            continue;
        };
        if record["id"] != id || id == running {
            continue;
        }
        let superseded = if record["phase"] == "confirmed" {
            confirmed
        } else {
            transition["id"] != id
        };
        if !superseded {
            continue;
        }
        let volume = Volume::observe()?;
        let one_shot = if record["boot"]["uefi"] == true {
            crate::loader_default::optional_variable("LoaderEntryOneShot")?.unwrap_or_default()
        } else {
            String::new()
        };
        let Some(mut receipt) = plan(&boot::reference_texts(&volume)?, &record, id, &one_shot)?
        else {
            continue;
        };
        let mut top = storage_runtime::TopMount::open(&guard)?;
        let nested = nested_subvolumes(top.path(), id);
        let mounted = unmounted(top.path(), id);
        top.close()?;
        let Some(nested) = nested? else {
            continue;
        };
        if mounted.is_err() {
            continue;
        }
        receipt["nested"] = Value::Array(nested);
        for (path, sha) in receipt["artifacts"].as_object_mut().into_iter().flatten() {
            if sha.is_null() {
                *sha = retention::member_digest(&volume, path)?;
            }
        }
        lock.recheck()?;
        state.write(RECEIPT, &receipt)?;
        retire_root(state, &mut receipt, lock)?;
    }
    Ok(())
}

/// A superseded root's own Snapper snapshots, which only it can use.
fn snapper_member(id: &str, path: &str) -> bool {
    let Some(rest) = path
        .strip_prefix(id)
        .and_then(|rest| rest.strip_prefix("/.snapshots"))
    else {
        return false;
    };
    rest.is_empty()
        || rest
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix("/snapshot"))
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn listed_paths(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| line.split_once(" path "))
        .map(|(_, path)| path.trim().to_owned())
        .collect()
}

/// The subvolumes nested directly in the root `id` or in its own Snapper
/// snapshots, without those snapshots. `locate` finds a listed path on disk.
pub(crate) fn foreign_subvolumes(
    id: &str,
    locate: &dyn Fn(&str) -> PathBuf,
) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut pending = vec![id.to_owned()];
    while let Some(path) = pending.pop() {
        let absolute = locate(&path);
        if !absolute.exists() {
            continue;
        }
        let text = absolute
            .to_str()
            .ok_or_else(|| Error("system copy path encoding".into()))?;
        let listing = crate::operation::update_query(
            "/usr/bin/btrfs",
            &["subvolume", "list", "-o", text],
            16 * 1024 * 1024,
        )?;
        for child in listed_paths(&String::from_utf8_lossy(&listing)) {
            if snapper_member(id, &child) {
                pending.push(child);
            } else {
                found.push(child);
            }
        }
    }
    Ok(found)
}

/// Nested subvolumes deepest first, or `None` when any is not the root's own
/// Snapper snapshot tree and deletion must not proceed.
pub(super) fn nested_subvolumes(top: &Path, id: &str) -> Result<Option<Vec<Value>>> {
    let mut pending = vec![id.to_owned()];
    let mut found = Vec::new();
    while let Some(path) = pending.pop() {
        let absolute = top.join(&path);
        if !absolute.exists() {
            continue;
        }
        let text = absolute
            .to_str()
            .ok_or_else(|| Error("restored root path encoding".into()))?;
        let listing = crate::operation::update_query(
            "/usr/bin/btrfs",
            &["subvolume", "list", "-o", text],
            1024 * 1024,
        )?;
        for child in listed_paths(&String::from_utf8_lossy(&listing)) {
            if !snapper_member(id, &child) || found.len() >= 4096 {
                return Ok(None);
            }
            let directory = files::directory(&top.join(&child), Some(0))?;
            let (identity, _) = crate::subvolume::observe(directory.as_fd(), &child)?;
            found.push(identity);
            pending.push(child);
        }
    }
    found.sort_by_key(|row| std::cmp::Reverse(row["path"].as_str().map_or(0, str::len)));
    Ok(Some(found))
}

/// Delete the root `id` with its own nested subvolumes, each by its observed identity.
pub(super) fn destroy_root(
    top: &Path,
    id: &str,
    root: &Value,
    nested: &[Value],
    lock: &files::Lock,
) -> Result<()> {
    unmounted(top, id)?;
    let parent = files::directory(top, Some(0))?;
    for nested in nested {
        let path = json::string(&nested["path"])?;
        require(snapper_member(id, path), "unexpected nested subvolume")?;
        if top.join(path).exists() {
            let child = files::directory(&top.join(path), Some(0))?;
            lock.recheck()?;
            crate::subvolume::destroy_nested_original(parent.as_fd(), child.as_fd(), nested)?;
        }
    }
    if let Some(original) = retention::optional_directory(&parent, id)? {
        lock.recheck()?;
        crate::subvolume::destroy_writable_original(parent.as_fd(), original.as_fd(), root)?;
    }
    Ok(())
}

pub(super) fn retire_root(state: &State, receipt: &mut Value, lock: &files::Lock) -> Result<()> {
    let id = crate::identity::safe_id(field(receipt, "id")?)?.to_owned();
    require(
        restored_id(&format!("{id}.json")).is_some(),
        "retirement names a root that is not a restored clone",
    )?;
    let volume = Volume::observe()?;
    if receipt["phase"] == "intent" {
        for row in receipt["entries"].as_array().cloned().unwrap_or_default() {
            let name = json::string(&row[0])?;
            if fs::symlink_metadata(volume.path(Path::new(name))?).is_ok() {
                retention::remove_artifact(&volume, name, &row[1], lock)?;
            }
        }
        if let Some([before, after]) = receipt["bios"].as_array().map(Vec::as_slice) {
            let (before, after) = (json::string(before)?, json::string(after)?);
            let actual = boot::text(&volume, MENU)?;
            if actual != after {
                boot::write(&volume, MENU, Some(before), after, lock)?;
            }
        }
        receipt["phase"] = value!("entries-removed");
        state.write(RECEIPT, receipt)?;
    }
    if receipt["phase"] == "entries-removed" {
        let texts = boot::reference_texts(&volume)?;
        require(
            !texts.values().any(|body| body.contains(&id)),
            "retiring restored root is referenced again",
        )?;
        if let Some(artifacts) = receipt["artifacts"].as_object() {
            let shared = retention::shared_artifact_digests(state, &id)?;
            for (name, sha) in artifacts {
                if !retention::artifact_referenced(&texts, &shared, name, sha) {
                    retention::remove_present(&volume, name, sha, lock)?;
                }
            }
        }
        let guard = storage_runtime::Guard::observe()?;
        require(
            guard.configuration["root_subvol"] != id,
            "retiring restored root is running",
        )?;
        let mut top = storage_runtime::TopMount::open(&guard)?;
        let nested = receipt["nested"].as_array().map_or(&[][..], Vec::as_slice);
        let result = destroy_root(top.path(), &id, &receipt["root"], nested, lock);
        top.close()?;
        result?;
        receipt["phase"] = value!("root-removed");
        state.write(RECEIPT, receipt)?;
    }
    if let Some(record) = state.read(&format!("{id}.json"), LIMIT)? {
        require(
            value!(json::fingerprint(&record)?) == receipt["record_sha256"],
            "restored root receipt changed during retirement",
        )?;
        fs::remove_file(Path::new(super::STATE).join(format!("{id}.json")))?;
        state.dir.sync_all()?;
    }
    receipt["phase"] = value!("complete");
    state.write(RECEIPT, receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retires_only_superseded_restored_entries() {
        let id = "restored-0123456789abcdef01234567";
        let other = "restored-89abcdef0123456789abcdef";
        let menu = format!(
            "timeout: 5\ndefault_entry: 3\n/enzimOS linux\n/enzimOS restored point1 UTC (linux, {id})\n/enzimOS restored point2 UTC (linux, {other})\n/enzimOS restored point1 UTC (linux-lts, {id})\n"
        );
        let next = bios_without(&menu, id).unwrap().unwrap();
        assert!(!next.contains(id));
        let parsed = boot_entries::menu(&next).unwrap();
        assert!(
            parsed.entries[parsed.selected - 1]
                .title
                .ends_with(&format!("{other})"))
        );
        assert!(bios_without(&menu, other).unwrap().is_none());

        let texts = BTreeMap::from([
            (
                LOADER.to_owned(),
                format!("default enzimos-{other}-linux.conf\n"),
            ),
            (MENU.to_owned(), "timeout: 5\n".to_owned()),
            (
                format!("loader/entries/enzimos-{id}-linux.conf"),
                format!("options rootflags=subvol={id}\n"),
            ),
        ]);
        let record = value!({"boot":{"uefi":true},"root":{"id":300}});
        let planned = plan(&texts, &record, id, "").unwrap().unwrap();
        assert_eq!(planned["entries"].as_array().unwrap().len(), 1);
        assert!(
            plan(&texts, &record, id, &format!("enzimos-{id}-linux.conf"))
                .unwrap()
                .is_none()
        );
        assert!(plan(&texts, &record, other, "").unwrap().is_none());
        assert!(restored_id("restored-short.json").is_none());

        assert!(snapper_member(id, &format!("{id}/.snapshots")));
        assert!(snapper_member(id, &format!("{id}/.snapshots/12/snapshot")));
        assert!(!snapper_member(id, &format!("{id}/var/lib/machines")));
        assert!(!snapper_member(id, &format!("{id}/.snapshots/12/other")));
        assert!(!snapper_member(other, &format!("{id}/.snapshots")));
        assert_eq!(
            listed_paths(&format!(
                "ID 273 gen 82 top level 272 path {id}/.snapshots\n"
            )),
            [format!("{id}/.snapshots")]
        );
    }
}
