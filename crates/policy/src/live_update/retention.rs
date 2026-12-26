// SPDX-License-Identifier: MIT
//! Retire only a verified, unreferenced dated point after removing its menu entries.
//!
//! Every retirement writes one receipt before it changes anything. Each step
//! tolerates its own earlier completion, so the next update or repair resumes
//! an interrupted retirement from that receipt.
use super::{CURRENT, LIMIT, State, boot, field, pending, restore};
use crate::{boot_volume::Volume, namespaces, subvolume};
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::fd::AsFd,
    path::Path,
};

const RECEIPT: &str = "retirement.json";
const MENU: &str = "limine/limine.conf";
const PARENT: &str = "enzimos/live-restore";
const IMAGES: [&str; 4] = [
    "vmlinuz-linux",
    "vmlinuz-linux-lts",
    "initramfs-linux.img",
    "initramfs-linux-lts.img",
];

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

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// A child directory, such as a snapshot subvolume, if it exists.
pub(super) fn optional_directory(parent: &fs::File, name: &str) -> Result<Option<fs::File>> {
    use std::os::fd::AsRawFd;
    crate::identity::safe_id(name)?;
    if !exists(Path::new(&format!(
        "/proc/self/fd/{}/{name}",
        parent.as_raw_fd()
    )))? {
        return Ok(None);
    }
    files::directory_relative(parent, Path::new(name), Some(0)).map(Some)
}

/// A cut can leave an interrupted copy empty, which has no content digest.
const EMPTY: &str = "empty";

/// The digest that [`remove_present`] later checks before removal.
pub(super) fn member_digest(volume: &Volume, name: &str) -> Result<Value> {
    let path = volume.path(Path::new(name))?;
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.is_file() && metadata.len() == 0 {
        return Ok(value!(EMPTY));
    }
    Ok(value!(
        volume.artifact(Path::new(name), 256 * super::MIB)?.sha
    ))
}

/// Remove a file only if it is still present with the recorded digest.
pub(super) fn remove_present(
    volume: &Volume,
    name: &str,
    digest: &Value,
    lock: &files::Lock,
) -> Result<()> {
    let path = volume.path(Path::new(name))?;
    if !exists(&path)? {
        return Ok(());
    }
    if digest != EMPTY {
        return remove_artifact(volume, name, digest, lock);
    }
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(&path)?;
    require(
        metadata.is_file() && metadata.len() == 0 && metadata.nlink() == 1 && metadata.uid() == 0,
        "retired empty file changed",
    )?;
    lock.recheck()?;
    volume.writable()?;
    fs::remove_file(&path)?;
    volume
        .directory(
            Path::new(name)
                .parent()
                .ok_or_else(|| Error("artifact parent absent".into()))?,
        )?
        .sync_all()?;
    Ok(())
}

/// Interrupted copies leave `.copy-` temporaries beside the expected images.
pub(super) fn partial_member(name: &str) -> bool {
    IMAGES.contains(&name)
        || name.strip_prefix(".copy-").is_some_and(|suffix| {
            suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// A dated point's boot directory, with every member's digest.
fn directory_files(volume: &Volume, id: &str) -> Result<BTreeMap<String, Value>> {
    let relative = format!("{PARENT}/{id}");
    let mut found = BTreeMap::new();
    if !exists(&volume.path(Path::new(&relative))?)? {
        return Ok(found);
    }
    for member in files::directory_names(&volume.directory(Path::new(&relative))?, 16)? {
        let name = member
            .to_str()
            .filter(|name| partial_member(name))
            .ok_or_else(|| Error("restore directory has foreign files".into()))?;
        let path = format!("{relative}/{name}");
        let digest = member_digest(volume, &path)?;
        found.insert(path, digest);
    }
    Ok(found)
}

fn remove_directory(volume: &Volume, id: &str, lock: &files::Lock) -> Result<()> {
    let relative = format!("{PARENT}/{id}");
    if !exists(&volume.path(Path::new(&relative))?)? {
        return Ok(());
    }
    require(
        files::directory_names(&volume.directory(Path::new(&relative))?, 1)?.is_empty(),
        "retired restore directory has foreign files",
    )?;
    lock.recheck()?;
    volume.writable()?;
    fs::remove_dir(volume.path(Path::new(&relative))?)?;
    volume.directory(Path::new(PARENT))?.sync_all()?;
    Ok(())
}

/// Remove the point's boot directory if all of its artifacts were removed.
/// Shared artifacts kept for another entry remain in place until unreferenced.
fn remove_directory_if_empty(
    volume: &Volume,
    id: &str,
    allowed: &serde_json::Map<String, Value>,
    lock: &files::Lock,
) -> Result<()> {
    let relative = format!("{PARENT}/{id}");
    if !exists(&volume.path(Path::new(&relative))?)? {
        return Ok(());
    }
    let remaining = directory_files(volume, id)?;
    if remaining.is_empty() {
        return remove_directory(volume, id, lock);
    }
    require(
        remaining.keys().all(|member| allowed.contains_key(member)),
        "retired restore directory has foreign files",
    )
}

/// Digests of boot artifacts referenced by other bootable points, restored roots
/// or live publications.
pub(super) fn shared_artifact_digests(
    state: &State,
    excluding_id: &str,
) -> Result<BTreeSet<String>> {
    let mut digests = BTreeSet::new();
    let mut collect = |artifacts: &Value| {
        if let Some(map) = artifacts.as_object() {
            for sha in map.values().filter_map(Value::as_str) {
                digests.insert(sha.to_owned());
            }
        }
    };
    for name in files::directory_names(&state.dir, 256)? {
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if id == excluding_id {
            continue;
        }
        if id.starts_with("pre-update-")
            && let Some(row) = state.read(name, LIMIT)?
            && row["bootable"] == true
        {
            collect(&row["publication"]["artifacts"]);
        } else if id.starts_with("restored-")
            && let Some(row) = state.read(name, LIMIT)?
        {
            collect(&row["publication"]["artifacts"]);
        }
    }
    if let Some(row) = state.read(restore::RECEIPT, LIMIT)? {
        collect(&row["publication"]["artifacts"]);
    }
    if let Some(rows) = state.read("live-payloads.json", LIMIT)? {
        for row in rows.as_array().into_iter().flatten() {
            collect(&row["artifacts"]);
        }
    }
    Ok(digests)
}

/// Whether a boot artifact is still named by any remaining loader text or
/// shares its digest with another retained publication.
pub(super) fn artifact_referenced(
    texts: &BTreeMap<String, String>,
    shared_digests: &BTreeSet<String>,
    name: &str,
    sha: &Value,
) -> bool {
    texts.values().any(|body| body.contains(name))
        || sha
            .as_str()
            .is_some_and(|digest| shared_digests.contains(digest))
}

/// Destroy the point's read-only snapshot if it still exists with the recorded identity.
fn destroy_snapshot(state: &State, control: &str, id: &str, expected: &Value) -> Result<()> {
    let Some(snapshot) = optional_directory(&state.dir, id)? else {
        return Ok(());
    };
    require(!expected.is_null(), "retired snapshot identity unknown")?;
    ensure_unmounted(control, id)?;
    subvolume::destroy_readonly_original(state.dir.as_fd(), snapshot.as_fd(), expected)
}

fn remove_receipt(state: &State, id: &str, expected: Option<&Value>) -> Result<()> {
    let name = format!("{id}.json");
    let Some(found) = state.read(&name, LIMIT)? else {
        return Ok(());
    };
    if let Some(expected) = expected {
        require(
            &found == expected,
            "restore receipt changed during retirement",
        )?;
    }
    fs::remove_file(Path::new(super::STATE).join(name))?;
    state.dir.sync_all()?;
    Ok(())
}

fn advance(state: &State, receipt: &mut Value, phase: &str) -> Result<()> {
    receipt["phase"] = value!(phase);
    state.write(RECEIPT, receipt)
}

pub(super) fn resume_interrupted(state: &State, lock: &files::Lock) -> Result<()> {
    if state
        .read(RECEIPT, LIMIT)?
        .is_some_and(|receipt| receipt["phase"] != "complete")
    {
        let _recovery = super::space::recovery_lock()?;
        let mut held = crate::pacman_lock::PacmanLock::reconcile(lock)?;
        resume(state, &super::state_control()?, lock)?;
        held.close()?;
    }
    Ok(())
}

fn finish_missing(
    state: &State,
    volume: &Volume,
    receipt: &mut Value,
    lock: &files::Lock,
) -> Result<()> {
    let id = crate::identity::safe_id(field(receipt, "id")?)?;
    require(
        optional_directory(&state.dir, id)?.is_none(),
        "retired restore point left snapshot without a receipt",
    )?;
    let texts = boot::reference_texts(volume)?;
    let remaining = directory_files(volume, id)?;
    let shared = shared_artifact_digests(state, id)?;
    require(
        remaining.iter().all(|(path, sha)| {
            receipt
                .get("retained")
                .is_none_or(|allowed| allowed[path] == *sha)
                && artifact_referenced(&texts, &shared, path, sha)
        }),
        "retired restore point left unexpected boot files",
    )?;
    lock.recheck()?;
    advance(state, receipt, "complete")
}

/// Finish an interrupted retirement before any other boot or package change.
pub(super) fn resume(state: &State, control: &str, lock: &files::Lock) -> Result<()> {
    let Some(mut receipt) = state.read(RECEIPT, LIMIT)? else {
        return Ok(());
    };
    match (receipt["phase"].as_str(), receipt["kind"].as_str()) {
        (Some("complete"), _) => Ok(()),
        (_, None | Some("restore-point")) => retire_point(state, control, &mut receipt, lock),
        (_, Some("orphan")) => retire_orphan(state, control, &mut receipt, lock),
        (_, Some("restored-root")) => super::cleanup::retire_root(state, &mut receipt, lock),
        _ => Err(Error("unknown restore point retirement receipt".into())),
    }
}

fn retire_point(
    state: &State,
    control: &str,
    receipt: &mut Value,
    lock: &files::Lock,
) -> Result<()> {
    let id = crate::identity::safe_id(field(receipt, "id")?)?.to_owned();
    let volume = Volume::observe()?;
    let Some(candidate) = state.read(&format!("{id}.json"), LIMIT)? else {
        return finish_missing(state, &volume, receipt, lock);
    };
    require(
        candidate["snapshot"] == receipt["snapshot"],
        "retirement receipt names a different snapshot",
    )?;
    if receipt["phase"] == "intent" {
        // A cut can fall between the two entry removals.
        let plan = Plan::observe(&volume, &candidate, control, true)?
            .ok_or_else(|| Error("retiring restore point is referenced again".into()))?;
        plan.remove_entries(&volume, lock)?;
        advance(state, receipt, "entries-removed")?;
    }
    if receipt["phase"] == "entries-removed" {
        let texts = boot::reference_texts(&volume)?;
        let shared = shared_artifact_digests(state, &id)?;
        let artifacts = json::object(&candidate["publication"]["artifacts"])?;
        for (name, sha) in artifacts {
            if artifact_referenced(&texts, &shared, name, sha) {
                continue;
            }
            remove_present(&volume, name, sha, lock)?;
        }
        remove_directory_if_empty(&volume, &id, artifacts, lock)?;
        let retained = directory_files(&volume, &id)?;
        require(
            retained.iter().all(|(path, sha)| {
                artifacts.get(path) == Some(sha) && artifact_referenced(&texts, &shared, path, sha)
            }),
            "retained boot files changed",
        )?;
        receipt["retained"] = value!(retained);
        advance(state, receipt, "payloads-removed")?;
    }
    lock.recheck()?;
    destroy_snapshot(state, control, &id, &candidate["snapshot"])?;
    remove_receipt(state, &id, Some(&candidate))?;
    advance(state, receipt, "complete")
}

fn retire_orphan(
    state: &State,
    control: &str,
    receipt: &mut Value,
    lock: &files::Lock,
) -> Result<()> {
    let id = crate::identity::safe_id(field(receipt, "id")?)?.to_owned();
    let volume = Volume::observe()?;
    for (name, sha) in json::object(&receipt["files"])? {
        remove_present(&volume, name, sha, lock)?;
    }
    remove_directory(&volume, &id, lock)?;
    lock.recheck()?;
    destroy_snapshot(state, control, &id, &receipt["snapshot"])?;
    remove_receipt(state, &id, None)?;
    advance(state, receipt, "complete")
}

/// Dated directories on the boot volume. Orphans are reclaimed before counting.
fn dated_directories(volume: &Volume) -> Result<Vec<String>> {
    let relative = Path::new(PARENT);
    if !exists(&volume.path(relative)?)? {
        return Ok(Vec::new());
    }
    files::directory_names(&volume.directory(relative)?, 64)?
        .into_iter()
        .map(|name| {
            name.into_string()
                .map_err(|_| Error("dated directory name encoding".into()))
        })
        .collect()
}

fn snapshot_names(state: &State) -> Result<Vec<String>> {
    Ok(files::directory_names(&state.dir, 256)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.starts_with("pre-update-") && !name.ends_with(".json"))
        .collect())
}

/// An interrupted capture or publication can leave a snapshot or a partial boot
/// directory with no bootable receipt. Reclaim one only when no loader text,
/// mount, running root or pending transaction can name it.
fn orphan(
    state: &State,
    volume: &Volume,
    texts: &BTreeMap<String, String>,
    control: &str,
    root: &Value,
    id: &str,
) -> Result<Option<Value>> {
    crate::identity::safe_id(id)?;
    if state
        .read(restore::RECEIPT, LIMIT)?
        .is_some_and(|row| row["source"] == id)
    {
        return Ok(None);
    }
    let current = state.read(CURRENT, LIMIT)?;
    if current
        .as_ref()
        .is_some_and(|row| row["id"] == id && pending(row))
    {
        return Ok(None);
    }
    let receipt = state.read(&format!("{id}.json"), LIMIT)?;
    if receipt
        .as_ref()
        .is_some_and(|row| row["bootable"] == true || pending(row))
    {
        return Ok(None);
    }
    let snapshot = match optional_directory(&state.dir, id)? {
        Some(saved) => {
            let (observed, readonly) = subvolume::observe(saved.as_fd(), id)?;
            if !readonly {
                return Ok(None);
            }
            observed
        }
        None => Value::Null,
    };
    let subvolid = snapshot["id"]
        .as_u64()
        .map(|number| format!("subvolid={number}"));
    let files = directory_files(volume, id)?;
    if snapshot["id"] == root["id"]
        || referenced(texts, id, subvolid.as_deref(), &files)
        || ensure_unmounted(control, id).is_err()
    {
        return Ok(None);
    }
    Ok(Some(
        value!({"schema":1,"kind":"orphan","id":id,"phase":"intent",
        "snapshot":snapshot,"files":files}),
    ))
}

/// Whether any loader text, including the default selector, names the point.
fn referenced(
    texts: &BTreeMap<String, String>,
    id: &str,
    subvolid: Option<&str>,
    files: &BTreeMap<String, Value>,
) -> bool {
    texts.values().any(|body| {
        body.contains(id)
            || subvolid.is_some_and(|word| body.contains(word))
            || files.keys().any(|path| body.contains(path))
    })
}

/// Reclaim every orphaned dated snapshot or boot directory, one receipt at a time.
pub(super) fn reclaim_orphans(state: &State, control: &str, lock: &files::Lock) -> Result<()> {
    resume(state, control, lock)?;
    let volume = Volume::observe()?;
    let root = crate::storage_runtime::Guard::observe()?.backup_root_binding()?["root"].clone();
    let mut ids = dated_directories(&volume)?;
    ids.extend(snapshot_names(state)?);
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        let texts = boot::reference_texts(&volume)?;
        let Some(mut receipt) = orphan(state, &volume, &texts, control, &root, &id)? else {
            continue;
        };
        lock.recheck()?;
        state.write(RECEIPT, &receipt)?;
        retire_orphan(state, control, &mut receipt, lock)?;
    }
    Ok(())
}

// Btrfs allocates subvolume numbers in creation order on this filesystem.
pub(super) fn point_order(row: &Value) -> Option<u64> {
    row["snapshot"]["id"].as_u64()
}

fn bootable_points(state: &State) -> Result<Vec<Value>> {
    let mut points = Vec::new();
    for name in files::directory_names(&state.dir, 256)? {
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| id.starts_with("pre-update-"))
        else {
            continue;
        };
        let Ok(Some(candidate)) = state.read(&format!("{id}.json"), LIMIT) else {
            continue;
        };
        if candidate["id"] == id
            && candidate["bootable"] == true
            && optional_directory(&state.dir, id)?.is_some()
        {
            points.push(candidate);
        }
    }
    Ok(points)
}

pub(super) fn make_room(
    state: &State,
    control: &str,
    lock: &files::Lock,
    needed: u64,
) -> Result<bool> {
    match retire_for_room(state, control, lock, needed) {
        Err(error)
            if crate::update_resources::available(&Volume::observe()?.directory)? >= needed =>
        {
            super::housekeeping(Err(error));
            // A part of it may be done, so the caller observes the boot files again.
            Ok(true)
        }
        result => result,
    }
}

fn retire_for_room(state: &State, control: &str, lock: &files::Lock, needed: u64) -> Result<bool> {
    reclaim_orphans(state, control, lock)?;
    let volume = Volume::observe()?;
    let mut points = bootable_points(state)?;
    let enough_space =
        || crate::update_resources::available(&volume.directory).map(|free| free >= needed);
    // The newest point stays until the new one is applied, so it is not
    // counted against KEEP here.
    if points.len() <= boot::KEEP && enough_space()? {
        return Ok(false);
    }
    let current = state.read(CURRENT, LIMIT)?.unwrap_or(Value::Null);
    points.sort_by_key(point_order);
    let mut remaining = points.len();
    let mut retired = false;
    points.pop();
    for candidate in points {
        if candidate["id"] == current["id"] || pending(&candidate) || candidate["pinned"] == true {
            continue;
        }
        if retire_candidate(state, control, &volume, &candidate, lock)? {
            retired = true;
            remaining -= 1;
            if remaining <= boot::KEEP && enough_space()? {
                return Ok(true);
            }
        }
    }
    let free = crate::update_resources::available(&volume.directory)?;
    if free < needed {
        super::space::explain(free, needed);
    }
    require(free >= needed, super::space::ESP_SPACE)?;
    // Pinned or still referenced points beyond KEEP never block an update
    // that fits.
    Ok(retired)
}

/// Retire one verified, unreferenced point. `false` when something still
/// references it.
fn retire_candidate(
    state: &State,
    control: &str,
    volume: &Volume,
    candidate: &Value,
    lock: &files::Lock,
) -> Result<bool> {
    let id = field(candidate, "id")?;
    if Plan::observe(volume, candidate, control, false)?.is_none() {
        return Ok(false);
    }
    restore::point(state, id)?;
    boot::verify(candidate)?;
    let mut receipt = value!({"schema":1,"kind":"restore-point","id":id,
        "snapshot":candidate["snapshot"],"phase":"intent"});
    state.write(RECEIPT, &receipt)?;
    retire_point(state, control, &mut receipt, lock)?;
    Ok(true)
}

/// Retire every unpinned point older than the newest bootable one.
fn retire_older(state: &State, control: &str, lock: &files::Lock) -> Result<u64> {
    let volume = Volume::observe()?;
    let mut points = bootable_points(state)?;
    let current = state.read(CURRENT, LIMIT)?.unwrap_or(Value::Null);
    points.sort_by_key(point_order);
    let Some(newest) = points.pop() else {
        return Ok(0);
    };
    let mut removed = 0u64;
    for candidate in points {
        if candidate["id"] == newest["id"]
            || candidate["id"] == current["id"]
            || pending(&candidate)
            || candidate["pinned"] == true
        {
            continue;
        }
        if retire_candidate(state, control, &volume, &candidate, lock)? {
            removed += 1;
        }
    }
    Ok(removed)
}

/// After an update is applied its own point is the newest, so older ones go.
pub(super) fn trim_after_apply(state: &State, control: &str, lock: &files::Lock) -> Result<u64> {
    resume(state, control, lock)?;
    retire_older(state, control, lock)
}

/// Explicitly remove older unpinned restore points while keeping at least the
/// newest bootable point. Used when Settings asks to make room manually.
pub(super) fn prune(state: &State, control: &str, lock: &files::Lock) -> Result<Value> {
    resume(state, control, lock)?;
    super::cleanup::superseded_roots(state, control, lock)?;
    reclaim_orphans(state, control, lock)?;
    let removed = retire_older(state, control, lock)?;
    let remaining = bootable_points(state)?.len() as u64;
    Ok(value!({"status":"removed","removed":removed,"remaining":remaining}))
}

fn ensure_unmounted(control: &str, id: &str) -> Result<()> {
    let root = format!("/{control}/live-update-v1/{id}");
    let target = format!("{}/{}", super::STATE, id);
    namespaces::observe_active()?.refuse_subtrees(&target, &target, &root)
}

/// Whether any remaining loader text or one-shot variable still names this
/// point's own entries or snapshot subvolume. Shared boot payloads are handled
/// separately by reference counting in [`artifact_referenced`].
fn point_referenced(
    texts: &BTreeMap<String, String>,
    entry_names: &[String],
    root_id: &str,
    one_shot: &str,
) -> bool {
    let leaves = entry_names
        .iter()
        .map(|name| {
            name.strip_prefix("loader/entries/")
                .unwrap_or(name.as_str())
        })
        .collect::<Vec<_>>();
    if !one_shot.is_empty() && leaves.contains(&one_shot) {
        return true;
    }
    texts
        .values()
        .any(|body| body.contains(root_id) || leaves.iter().any(|leaf| body.contains(leaf)))
}

struct Plan {
    uefi_entries: Vec<(String, Value)>,
    bios: Option<(String, String)>,
}

impl Plan {
    /// With `resuming`, entries an interrupted retirement already removed are skipped.
    fn observe(
        volume: &Volume,
        point: &Value,
        control: &str,
        resuming: bool,
    ) -> Result<Option<Self>> {
        let id = crate::identity::safe_id(field(point, "id")?)?;
        let mut texts = boot::reference_texts(volume)?;
        let mut uefi_entries = Vec::new();
        let mut entry_names = Vec::new();
        let mut bios = None;
        let entries = &point["publication"]["entries"];
        let one_shot = if point["boot"]["uefi"] == true {
            for flavor in ["linux", "linux-lts"] {
                let name = field(&entries[flavor], "name")?;
                entry_names.push(name.to_owned());
                if texts.remove(name).is_some() {
                    uefi_entries.push((name.to_owned(), entries[flavor]["sha256"].clone()));
                } else if !resuming {
                    return Err(Error("retirement loader entry missing".into()));
                }
            }
            crate::loader_default::optional_variable("LoaderEntryOneShot")?.unwrap_or_default()
        } else {
            let body = texts[MENU].clone();
            let name = field(&entries["linux"], "name")?;
            entry_names.push(name.to_owned());
            entry_names.push(field(&entries["linux-lts"], "name")?.to_owned());
            let group = name.rsplit_once('/').map(|(group, _)| group);
            let owned = |title: &str| {
                entries["linux"]["name"] == title
                    || entries["linux-lts"]["name"] == title
                    || group == Some(title)
            };
            let Some(next) = boot::menu_without(&body, owned)? else {
                return Ok(None);
            };
            if next != body {
                bios = Some((body, next.clone()));
                texts.insert(MENU.into(), next);
            } else if !resuming {
                return Err(Error("retirement BIOS entry missing".into()));
            }
            String::new()
        };
        let paths = json::object(&point["publication"]["artifacts"])?;
        let root_id = format!("subvolid={}", json::unsigned(&point["snapshot"]["id"])?);
        if point_referenced(&texts, &entry_names, &root_id, &one_shot) {
            return Ok(None);
        }
        if ensure_unmounted(control, id).is_err() {
            return Ok(None);
        }
        let members = directory_files(volume, id)?;
        require(
            (resuming || members.len() == 4)
                && members.keys().all(|member| paths.contains_key(member)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_copies_are_the_only_foreign_members_reclaimed() {
        assert!(partial_member("vmlinuz-linux-lts"));
        assert!(partial_member(".copy-0123456789abcdef0123456789abcdef"));
        assert!(!partial_member(".copy-short"));
        assert!(!partial_member("notes.txt"));
        assert!(!partial_member("../vmlinuz-linux"));
    }

    #[test]
    fn an_orphan_named_by_any_loader_text_is_kept() {
        let id = "pre-update-1-00000000-0000-4000-8000-000000000000";
        let files = BTreeMap::from([(format!("{PARENT}/{id}/vmlinuz-linux"), value!("a"))]);
        let quiet = BTreeMap::from([(
            "loader/loader.conf".to_owned(),
            "default linux.conf\n".to_owned(),
        )]);
        assert!(!referenced(&quiet, id, Some("subvolid=300"), &files));
        for body in [
            format!("default enzimos-{id}-linux.conf\n"),
            "options rootflags=subvolid=300 ro\n".to_owned(),
            format!("linux /{PARENT}/{id}/vmlinuz-linux\n"),
        ] {
            let texts = BTreeMap::from([("loader/entries/x.conf".to_owned(), body)]);
            assert!(referenced(&texts, id, Some("subvolid=300"), &files));
        }
    }

    #[test]
    fn shared_boot_files_do_not_block_point_retirement_and_stay_retained() {
        let id = "pre-update-1-00000000-0000-4000-8000-000000000000";
        let entries = vec![
            format!("loader/entries/enzimos-{id}-linux.conf"),
            format!("loader/entries/enzimos-{id}-linux-lts.conf"),
        ];
        // A restored root entry that reuses the point's kernel/initrd does not
        // reference the snapshot or the point's own loader entries.
        let restored = BTreeMap::from([
            (
                "loader/loader.conf".to_owned(),
                "default enzimos-restored-0123456789abcdef01234567-linux.conf\n".to_owned(),
            ),
            (
                "loader/entries/enzimos-restored-0123456789abcdef01234567-linux.conf".to_owned(),
                format!(
                    "linux /{PARENT}/{id}/vmlinuz-linux\noptions rootflags=subvol=restored-0123456789abcdef01234567\n"
                ),
            ),
        ]);
        assert!(!point_referenced(&restored, &entries, "subvolid=300", ""));
        // Default or one-shot selection of the point's entry, or a snapshot reference, blocks it.
        assert!(point_referenced(
            &restored,
            &entries,
            "subvolid=300",
            &format!("enzimos-{id}-linux.conf"),
        ));
        let default_point = BTreeMap::from([(
            "loader/loader.conf".to_owned(),
            format!("default enzimos-{id}-linux.conf\n"),
        )]);
        assert!(point_referenced(
            &default_point,
            &entries,
            "subvolid=300",
            ""
        ));

        // Shared artifacts are kept by path or by digest; unshared ones are removed.
        let shared = BTreeSet::from(["shared-uki-digest".to_owned()]);
        assert!(artifact_referenced(
            &restored,
            &shared,
            &format!("{PARENT}/{id}/vmlinuz-linux"),
            &value!("kernel-digest"),
        ));
        assert!(artifact_referenced(
            &restored,
            &shared,
            "enzimos/secure-boot/other.efi",
            &value!("shared-uki-digest"),
        ));
        assert!(!artifact_referenced(
            &restored,
            &shared,
            &format!("{PARENT}/{id}/vmlinuz-linux-lts"),
            &value!("unused-digest"),
        ));
    }
}
