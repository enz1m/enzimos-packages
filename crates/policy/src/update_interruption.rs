// SPDX-License-Identifier: MIT
//! Review and discard what an interrupted system update left behind.
//!
//! Discard incomplete rolling-update publications alongside the retained running generation.
//! A durable incomplete publication or fallback birth blocks further transitions.
//!
//! Only pieces named by a rolling update or a manual restore point are
//! recognized. Each removal is checked against its own durable record: the
//! publication journal reproduces the exact loader entries, BIOS menu and
//! signed images the attempt could have written, so nothing else on the ESP
//! is touched. Any other state is reported for review and left unchanged.
use crate::{
    birth, boot_entries, boot_options, boot_retirement_plan, boot_volume::Volume, catalog,
    control_registry, generation_publication as journal, operation, root_rebind_boot,
    storage_runtime::Guard,
};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    os::fd::{AsFd, AsRawFd},
    path::Path,
    time::Duration,
};

/// The public failure code when an interrupted change is not one this
/// module can discard.
pub const REVIEW_REQUIRED: &str = "interrupted-change-needs-review";
const PUBLICATIONS: &str = "boot-publications";
const BIRTHS: &str = "root-births";
// The receipt a rolling update writes last, after arming its next restart.
const RECEIPT: &str = "rolling-apply.json";
// The board publisher's record of the slot it wrote last.
const BOARD_PENDING: &str = "lapis/update-pending.json";
const TOP: &str = "/run/enzimos/root-birth-top";
const STAGED_ROOT: &str = "/run/enzimos/rolling-root-";
/// Private staging an update removes when it ends normally: `(parent, prefix)`.
const STAGING: [(&str, &str); 3] = [
    (operation::STATE, ".rolling-boot-"),
    (operation::STATE, ".rolling-predecessor-"),
    ("/var/cache/pacman/pkg", ".enzimos-rolling-"),
];
/// Interrupted copies onto the ESP, under their temporary name.
const ESP_IMAGES: &str = "/boot/enzimos/secure-boot";

/// Generations and fallback births that rolling updates and manual restore
/// points create: `api-<request>`, `old-api-<request>`, `old-manual-<id>`.
fn recognized(id: &str) -> bool {
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    id.strip_prefix("api-").is_some_and(|r| hex(r, 32))
        || id.strip_prefix("old-api-").is_some_and(|r| hex(r, 32))
        || id.strip_prefix("old-manual-").is_some_and(|r| hex(r, 24))
}

struct Observed {
    guard: Guard,
    publications: BTreeMap<String, Value>,
    births: BTreeMap<String, Value>,
    catalog: Value,
    mounts: Vec<String>,
    staging: Vec<(String, String)>,
    esp_copies: Vec<String>,
    unrecognized: Vec<String>,
}

fn names(parent: &str, prefix: &str) -> Result<Vec<String>> {
    let Ok(directory) = files::directory(Path::new(parent), Some(0)) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for name in files::directory_names(&directory, 4096)? {
        if let Some(name) = name.to_str().filter(|n| n.starts_with(prefix)) {
            found.push(name.to_owned());
        }
    }
    found.sort();
    Ok(found)
}

/// Mounts an update or birth opens under the operation lock; one that remains
/// while nothing holds the lock belongs to a process that was stopped.
fn stale_mounts(guard: &Guard, unrecognized: &mut Vec<String>) -> Result<Vec<String>> {
    let mut mounts = Vec::new();
    for row in crate::storage_runtime::rows()? {
        if row.target == TOP {
            let receipts = control_registry::read(guard, "root-retirements", 16, |_, _| Ok(()))?;
            if row.root == "/"
                && row.filesystem == "btrfs"
                && receipts
                    .values()
                    .all(|r| matches!(r["phase"].as_str(), Some("complete" | "abandoned")))
            {
                mounts.push(row.target.clone());
            } else {
                unrecognized.push(format!("mount:{}", row.target));
            }
        } else if let Some(suffix) = row.target.strip_prefix(STAGED_ROOT) {
            if suffix.len() == 32
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                && row
                    .root
                    .strip_prefix("/enzimos-old-")
                    .is_some_and(recognized)
            {
                mounts.push(row.target.clone());
            } else {
                unrecognized.push(format!("mount:{}", row.target));
            }
        }
    }
    mounts.sort();
    mounts.dedup();
    Ok(mounts)
}

impl Observed {
    fn read() -> Result<Self> {
        let guard = Guard::observe()?;
        let filesystem = json::string(&guard.configuration["filesystem_uuid"])?.to_owned();
        let publications = control_registry::read(&guard, PUBLICATIONS, 128, journal::validate)?
            .into_iter()
            .filter(|(_, row)| row["phase"] != "complete")
            .collect::<BTreeMap<_, _>>();
        let births = control_registry::read(&guard, BIRTHS, 80, |v, id| {
            birth::validate(v, id, &filesystem)
        })?
        .into_iter()
        .filter(|(_, row)| !matches!(row["phase"].as_str(), Some("ready" | "retired")))
        .collect::<BTreeMap<_, _>>();
        let catalog = read_catalog(&guard)?;
        let mut unrecognized = Vec::new();
        let mounts = stale_mounts(&guard, &mut unrecognized)?;
        let mut staging = Vec::new();
        for (parent, prefix) in STAGING {
            for name in names(parent, prefix)? {
                staging.push((parent.to_owned(), name));
            }
        }
        let esp_copies = names(ESP_IMAGES, ".copy-")?;
        if crate::boot_management::observe()? == crate::boot_management::Management::Depthcharge
            && (!publications.is_empty() || !esp_copies.is_empty())
        {
            unrecognized.push("depthcharge:unexpected-efi-publication".into());
        }
        for (id, row) in &publications {
            if !recognized(id)
                || !(row["rolling_trial"] == true || row["retained_snapshot"] == true)
            {
                unrecognized.push(format!("publication:{id}"));
            }
        }
        for id in births.keys() {
            if !recognized(id) {
                unrecognized.push(format!("birth:{id}"));
            }
        }
        for (id, row) in json::object(&catalog["generations"])? {
            if row["state"] != "ready" && !publications.contains_key(id) {
                unrecognized.push(format!("catalog:{id}"));
            }
        }
        Ok(Self {
            guard,
            publications,
            births,
            catalog,
            mounts,
            staging,
            esp_copies,
            unrecognized,
        })
    }
    fn has_version_remainders(&self) -> bool {
        !self.publications.is_empty()
            || !self.births.is_empty()
            || !self.mounts.is_empty()
            || !self.staging.is_empty()
    }

    fn empty(&self) -> bool {
        !self.has_version_remainders() && self.esp_copies.is_empty() && self.unrecognized.is_empty()
    }
    fn review(&self) -> Result<Value> {
        let publications = self
            .publications
            .iter()
            .map(|(id, row)| {
                value!({"generation":id,"phase":row["phase"],"journal_sha256":row["journal_sha256"]})
            })
            .collect::<Vec<_>>();
        let births = self
            .births
            .iter()
            .map(|(id, row)| {
                Ok(value!({"id":id,"phase":row["phase"],"record_sha256":json::fingerprint(row)?}))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(
            value!({"schema":1,"publications":publications,"births":births,
            "catalog_sha256":json::fingerprint(&self.catalog)?,"mounts":self.mounts,
            "staging":self.staging.iter().map(|(p, n)| format!("{p}/{n}")).collect::<Vec<_>>(),
            "esp_copies":self.esp_copies}),
        )
    }
}

fn read_catalog(guard: &Guard) -> Result<Value> {
    let Some(directory) = files::optional_directory_relative(
        guard.control(),
        Path::new("generation-registry"),
        Some(0),
    )?
    else {
        return catalog::empty(json::string(&guard.configuration["filesystem_uuid"])?);
    };
    match files::optional_relative(&directory, Path::new("catalog.json"))? {
        Some(file) => json::decode(
            &files::read_file(&file, catalog::MAX_CATALOG, Some(0), true)?,
            catalog::MAX_CATALOG,
        ),
        None => catalog::empty(json::string(&guard.configuration["filesystem_uuid"])?),
    }
}

/// What an interrupted boot or update operation left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// An incomplete version or its update staging can be discarded.
    Recoverable,
    /// Only temporary boot files remain and their originating operation is unknown.
    BootFilesOnly,
    /// A remainder requires an administrator’s review.
    ReviewRequired,
}

impl Status {
    fn from_remainders(unknown: bool, version: bool, boot_files: bool) -> Option<Self> {
        match (unknown, version, boot_files) {
            (true, _, _) => Some(Self::ReviewRequired),
            (false, true, _) => Some(Self::Recoverable),
            (false, false, true) => Some(Self::BootFilesOnly),
            (false, false, false) => None,
        }
    }
}

/// Report recoverable remainders only while the operation lock is idle.
///
/// # Errors
///
/// Fails when the control records cannot be read.
pub fn status() -> Result<Option<Status>> {
    if operation::busy()? {
        return Ok(None);
    }
    let observed = Observed::read()?;
    Ok(Status::from_remainders(
        !observed.unrecognized.is_empty(),
        observed.has_version_remainders(),
        !observed.esp_copies.is_empty(),
    ))
}

/// The reviewed discard plan for the current interrupted update.
///
/// # Errors
///
/// Fails when an operation is running, nothing was interrupted or a remainder
/// is not one this module recognizes.
pub fn observation() -> Result<Value> {
    let lock = operation::lock()?;
    let review = review_locked(&lock)?.ok_or_else(|| Error("no interrupted update".into()))?;
    lock.recheck()?;
    Ok(review)
}

/// The discard plan while `lock` is held, or `None` when nothing is left.
///
/// # Errors
///
/// Fails when a remainder is not recognized.
pub fn review_locked(lock: &files::Lock) -> Result<Option<Value>> {
    lock.recheck()?;
    let observed = Observed::read()?;
    if observed.empty() {
        return Ok(None);
    }
    require(observed.unrecognized.is_empty(), REVIEW_REQUIRED)?;
    observed.guard.recheck()?;
    Ok(Some(observed.review()?))
}

/// Remove copies of update staging from `root`, a snapshot taken while an
/// update ran; in a new version they would look like an interrupted update.
///
/// # Errors
///
/// Fails when a copy is not a root-owned staging tree on the snapshot or its
/// removal fails.
pub(crate) fn drop_staging_copies(
    root: &File,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    for (parent, prefix) in STAGING {
        let relative = Path::new(parent.trim_start_matches('/'));
        let Some(directory) = files::optional_directory_relative(root, relative, Some(0))? else {
            continue;
        };
        for name in files::directory_names(&directory, 4096)? {
            if let Some(name) = name.to_str().filter(|n| n.starts_with(prefix)) {
                crate::generation_retention::remove_staging_tree(&directory, name, authorize)?;
            }
        }
    }
    Ok(())
}

/// How a rolling update attempt ended after its backend job stopped without
/// recording a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// Its new generation was published and can be started: the status is
    /// `prepared-not-rebooted` when the next restart tries it, otherwise
    /// `prepared-manual-boot` (it is started from the boot menu).
    Prepared(&'static str),
    /// It stopped before publishing its new generation. Whatever it left is
    /// discarded by Clean up or the next install, never resumed.
    Stopped,
}

/// How the rolling update that would publish `generation` ended, or `None`
/// while an unrecognized remainder needs review.
///
/// It published exactly when `generation` is a ready catalog row with a
/// complete boot publication. In the boot `boot_id` that ran it, a published
/// update whose job stopped before its receipt is finished here.
///
/// # Errors
///
/// Fails when the control records cannot be read or the update cannot be
/// finished.
pub fn settle_locked(
    lock: &files::Lock,
    generation: &str,
    boot_id: &str,
    source: &str,
) -> Result<Option<Settled>> {
    lock.recheck()?;
    require(
        generation.starts_with("api-") && recognized(generation),
        "rolling update generation name",
    )?;
    if crate::boot_management::observe()? == crate::boot_management::Management::Depthcharge {
        if operation::boot_id()? != boot_id {
            return Ok(None);
        }
        let publication = crate::boot_management::publisher(&["status"], &mut || lock.recheck())?;
        return Ok(Some(
            if crate::rolling_apply::depthcharge_armed(&publication, generation) {
                Settled::Prepared("prepared-not-rebooted")
            } else {
                Settled::Stopped
            },
        ));
    }
    let observed = Observed::read()?;
    if !observed.unrecognized.is_empty() {
        return Ok(None);
    }
    let publication =
        control_registry::read(&observed.guard, PUBLICATIONS, 128, journal::validate)?
            .remove(generation);
    let published = observed.catalog["generations"][generation]["state"] == "ready"
        && publication.is_some_and(|row| row["phase"] == "complete");
    if !published {
        return Ok(Some(Settled::Stopped));
    }
    let receipt = match files::optional_relative(observed.guard.control(), Path::new(RECEIPT))? {
        Some(file) => json::decode(&files::read_file(&file, 8192, Some(0), true)?, 8192)?,
        None => Value::Null,
    };
    let status = if receipt["generation"] == generation {
        if receipt["status"] == "prepared-not-rebooted" {
            "prepared-not-rebooted"
        } else {
            "prepared-manual-boot"
        }
    } else {
        crate::rolling_apply::finish_published(&observed.guard, generation, boot_id, source, lock)?
            .unwrap_or("prepared-manual-boot")
    };
    observed.guard.recheck()?;
    lock.recheck()?;
    Ok(Some(Settled::Prepared(status)))
}

/// Discard the reviewed interrupted update.
///
/// # Errors
///
/// Fails when the state differs from `expected` or a removal is refused.
pub fn recover(expected: &Value, authorize: &mut dyn FnMut() -> Result<()>) -> Result<Value> {
    authorize()?;
    let lock = operation::lock()?;
    let discarded = discard_locked(&lock, expected, authorize)?;
    Ok(value!({"status":"update-recovery-completed","discarded":discarded}))
}

/// Discard the interrupted update described by `expected` while `lock` is held.
///
/// # Errors
///
/// Fails when the state differs from `expected` or a removal is refused.
pub fn discard_locked(
    lock: &files::Lock,
    expected: &Value,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<String>> {
    let observed = Observed::read()?;
    require(
        observed.unrecognized.is_empty() && observed.review()? == *expected,
        "interrupted update changed since review",
    )?;
    let options = String::from_utf8(files::read_kernel(Path::new("/proc/cmdline"), 65536)?)
        .map_err(|_| Error("boot options encoding".into()))?;
    let running = boot_options::marker(&options, "enzimos.generation").ok();
    let live_root = json::string(&observed.guard.configuration["root_subvol"])?.to_owned();
    let mut discarded = Vec::new();
    for target in &observed.mounts {
        authorize()?;
        lock.recheck()?;
        operation::query(
            "/usr/bin/umount",
            &["--", target],
            Duration::from_secs(60),
            65536,
            &[0],
        )?;
        if target.starts_with(STAGED_ROOT) {
            std::fs::remove_dir(target)?;
        }
        let leaf = Path::new(target)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error("mount name".into()))?;
        discarded.push(format!("mount:{leaf}"));
    }
    for (generation, record) in &observed.publications {
        authorize()?;
        lock.recheck()?;
        require(
            running.as_deref() != Some(generation.as_str())
                && record["material"]["root_identity"]["path"] != live_root.as_str(),
            "running generation cannot be discarded",
        )?;
        discard_publication(&observed.guard, generation, record, lock, authorize)?;
        discarded.push(generation.clone());
    }
    for (id, record) in &observed.births {
        authorize()?;
        lock.recheck()?;
        require(
            record["target_name"] != live_root.as_str(),
            "running root cannot be discarded",
        )?;
        discard_birth(&observed.guard, id, record, authorize)?;
        discarded.push(format!("birth:{id}"));
    }
    for (parent, name) in &observed.staging {
        authorize()?;
        lock.recheck()?;
        let directory = files::directory(Path::new(parent), Some(0))?;
        crate::generation_retention::remove_staging_tree(&directory, name, authorize)?;
        discarded.push(format!("staging:{name}"));
    }
    if !observed.esp_copies.is_empty() {
        let volume = Volume::observe()?;
        volume.writable()?;
        let directory = volume.directory(Path::new("enzimos/secure-boot"))?;
        for name in &observed.esp_copies {
            authorize()?;
            remove_member(&volume, &directory, name)?;
            discarded.push(format!("esp:{name}"));
        }
        directory.sync_all()?;
    }
    authorize()?;
    require(
        Observed::read()?.empty(),
        "interrupted update remains after discard",
    )?;
    Ok(discarded)
}

fn text<'a>(texts: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    texts
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| Error("boot metadata missing".into()))
}

fn replace_metadata(volume: &Volume, name: &str, before: &str, after: &str) -> Result<()> {
    let path = volume.path(Path::new(name))?;
    let original = volume.artifact(Path::new(name), boot_entries::MAX_TEXT as u64)?;
    require(
        files::read_file(&original.file, boot_entries::MAX_TEXT, Some(0), true)?
            == before.as_bytes(),
        "boot metadata changed during discard",
    )?;
    let prepared = enzimos_platform::publication::Prepared::write(&path, after.as_bytes(), 0)?;
    prepared.require_original(&original.file)?;
    prepared.commit(true)
}

#[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
fn unlink(parent: &File, name: &str, directory: bool) -> Result<()> {
    let leaf = CString::new(name).map_err(|_| Error("discard name encoding".into()))?;
    require(
        // SAFETY: The name is NUL-terminated and `parent` stays open.
        unsafe {
            libc::unlinkat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                if directory { libc::AT_REMOVEDIR } else { 0 },
            )
        } == 0,
        "discard removal failed",
    )
}

/// Remove `relative` from the ESP only while it holds exactly `expected`.
fn remove_exact(volume: &Volume, relative: &str, expected: &[u8]) -> Result<bool> {
    let path = Path::new(relative);
    let parent = volume.directory(path.parent().unwrap_or_else(|| Path::new("")))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error("discard filename".into()))?;
    let Some(file) = files::optional_relative(&parent, Path::new(name))? else {
        return Ok(false);
    };
    require(
        mount_identity::id(file.as_fd(), true)? == volume.unique
            && files::read_file(&file, boot_entries::MAX_TEXT, Some(0), true)? == expected,
        "unfinished generation entry differs from its journal",
    )?;
    unlink(&parent, name, false)?;
    parent.sync_all()?;
    Ok(true)
}

/// Remove an owned file whose bytes the journal does not fix (a signed image
/// or a staged artifact): only a regular file on the ESP mount.
fn remove_member(volume: &Volume, parent: &File, name: &str) -> Result<bool> {
    let Some(file) = files::optional_relative(parent, Path::new(name))? else {
        return Ok(false);
    };
    let metadata = file.metadata()?;
    require(
        metadata.is_file() && mount_identity::id(file.as_fd(), true)? == volume.unique,
        "unfinished generation member is not an owned file",
    )?;
    unlink(parent, name, false)?;
    Ok(true)
}

fn discard_publication(
    guard: &Guard,
    generation: &str,
    record: &Value,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let volume = Volume::observe()?;
    volume.writable()?;
    let material = &record["material"];
    let certificate = record["certificate_sha256"].as_str();
    let entries = journal::entries(generation, material, certificate)?;
    let bios_before = json::string(&record["bios_before"])?;
    let bios_after = journal::bios(generation, material, bios_before)?;
    // A write stopped before its rename leaves `<name>.new` beside the target.
    authorize()?;
    for (name, body) in &entries {
        remove_exact(&volume, &format!("{name}.new"), body.as_bytes())?;
    }
    remove_exact(&volume, "limine/limine.conf.new", bios_after.as_bytes())?;
    let texts = root_rebind_boot::texts(&volume)?;
    let limine = text(&texts, "limine/limine.conf")?;
    if limine == bios_after {
        authorize()?;
        lock.recheck()?;
        replace_metadata(&volume, "limine/limine.conf", &bios_after, bios_before)?;
    } else {
        require(
            !boot_retirement_plan::mentions(&value!(limine), generation)?,
            "BIOS menu changed after the interrupted update",
        )?;
    }
    // Rolling publications leave the UEFI default unchanged.
    require(
        !boot_retirement_plan::mentions(&value!(text(&texts, "loader/loader.conf")?), generation)?,
        "loader default names the interrupted generation",
    )?;
    let mut images = Vec::new();
    for (name, body) in &entries {
        if let Some(image) = boot_entries::fields(body, false)?.get("uki") {
            images.push(image.trim_start_matches('/').to_owned());
        }
        authorize()?;
        remove_exact(&volume, name, body.as_bytes())?;
    }
    for (name, body) in &texts {
        if name.starts_with("loader/entries/") && !entries.contains_key(name) {
            require(
                !boot_retirement_plan::mentions(&value!(body), generation)?,
                "another loader entry names the interrupted generation",
            )?;
        }
    }
    // Keep any signed image still referenced by another loader entry.
    let remaining = root_rebind_boot::texts(&volume)?;
    for image in images {
        require(
            image.starts_with("enzimos/secure-boot/") && image.ends_with(".efi"),
            "unexpected signed image path",
        )?;
        if remaining.values().any(|body| body.contains(&image)) {
            continue;
        }
        let path = Path::new(&image);
        let parent = volume.directory(path.parent().unwrap_or_else(|| Path::new("")))?;
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error("signed image filename".into()))?;
        authorize()?;
        remove_member(&volume, &parent, leaf)?;
        remove_member(&volume, &parent, &format!("{leaf}.new"))?;
        parent.sync_all()?;
    }
    let folder = format!("enzimos/generations/{generation}");
    if matches!(std::fs::symlink_metadata(volume.path(Path::new(&folder))?), Ok(m) if m.is_dir()) {
        let directory = volume.directory(Path::new(&folder))?;
        for name in files::directory_names(&directory, 64)? {
            let name = name
                .into_string()
                .map_err(|_| Error("generation member encoding".into()))?;
            authorize()?;
            remove_member(&volume, &directory, &name)?;
        }
        directory.sync_all()?;
        drop(directory);
        let parent = volume.directory(Path::new("enzimos/generations"))?;
        unlink(&parent, generation, true)?;
        parent.sync_all()?;
    }
    // Keep the generation name retired so it cannot be reused.
    authorize()?;
    lock.recheck()?;
    let mut registry = catalog::Transaction::begin()?;
    if let Some(row) = registry.data["generations"].get(generation).cloned() {
        let mut after = registry.data.clone();
        if after.get("retired").is_none() {
            after["retired"] = value!({});
        }
        after["retired"][generation] = value!({"ordinal":row["ordinal"],
            "material_sha256":json::fingerprint(&row["material"])?,"retired_boot":operation::boot_id()?});
        json::object_mut(&mut after["generations"])?.remove(generation);
        registry.data = after;
        registry.commit()?;
    }
    drop(registry);
    // Retain the journal until cleanup finishes so an interrupted discard can resume.
    authorize()?;
    lock.recheck()?;
    retire_record(guard, PUBLICATIONS, generation, journal::validate)
}

fn retire_record(
    guard: &Guard,
    folder: &str,
    id: &str,
    validate: impl FnMut(&Value, &str) -> Result<()>,
) -> Result<()> {
    let mut registry = control_registry::Folder::open(
        guard.control(),
        guard.control_mount_id(),
        0,
        folder,
        catalog::MAX_CATALOG,
        validate,
    )?
    .ok_or_else(|| Error("interrupted update record folder missing".into()))?;
    require(
        registry.value(id).is_some() && registry.retire(id)?,
        "interrupted update record changed",
    )?;
    registry.sync()
}

/// Finished rolling update copies that neither the generation catalog nor
/// `kept` names.
fn unused_copies(
    births: &BTreeMap<String, Value>,
    generations: &Value,
    kept: &BTreeSet<String>,
) -> Vec<String> {
    births
        .iter()
        .filter(|(id, row)| {
            id.starts_with("api-")
                && recognized(id)
                && row["phase"] == "ready"
                && generations.get(id.as_str()).is_none()
                && row["target_name"]
                    .as_str()
                    .is_some_and(|name| !kept.contains(name))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// The roots both boot slots name. Refuses unless one slot names the running
/// root and is confirmed.
fn slot_roots(slots: [crate::board_slots::Slot; 2], running: &str) -> Result<BTreeSet<String>> {
    require(
        slots.iter().any(|s| s.confirmed && s.root == running),
        "the running boot slot is not confirmed",
    )?;
    Ok(slots.into_iter().map(|slot| slot.root).collect())
}

/// Remove the copies earlier updates left on a board with two boot slots.
/// Call only after `published` was written to the inactive slot.
pub(crate) fn drop_unused_copies(
    lock: &files::Lock,
    published: &str,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<String>> {
    require(
        crate::boot_management::observe()? == crate::boot_management::Management::Depthcharge,
        "unused copies are only known on a board with boot slots",
    )?;
    let guard = Guard::observe()?;
    let filesystem = json::string(&guard.configuration["filesystem_uuid"])?;
    let running = json::string(&guard.configuration["root_subvol"])?;
    let mut kept = slot_roots(crate::board_slots::observe()?, running)?;
    require(
        kept.contains(published),
        "no boot slot holds the published update",
    )?;
    let pending = files::open_relative(guard.control(), Path::new(BOARD_PENDING))?;
    let pending = json::decode(&files::read_file(&pending, 8192, Some(0), true)?, 8192)?;
    kept.insert(json::string(&pending["root"])?.to_owned());
    let births = control_registry::read(&guard, BIRTHS, 80, |v, id| {
        birth::validate(v, id, filesystem)
    })?;
    let catalog = read_catalog(&guard)?;
    let unused = unused_copies(&births, &catalog["generations"], &kept);
    let mut dropped = Vec::new();
    for id in unused {
        authorize()?;
        lock.recheck()?;
        let record = &births[&id];
        let removed = holds_data(json::string(&record["target_name"])?).and_then(|holds| {
            require(!holds, "it holds data in its own subvolumes")?;
            discard_birth(&guard, &id, record, authorize)
        });
        match removed {
            Ok(()) => dropped.push(id),
            Err(error) => eprintln!("unused copy {id} kept: {}", error.0),
        }
    }
    Ok(dropped)
}

/// Whether the copy `target` has a nested subvolume that newer roots lack:
/// any but its own Snapper snapshots and the empty folders systemd creates.
fn holds_data(target: &str) -> Result<bool> {
    let store = crate::birth_runtime::Store::open(false)?;
    let mut top = crate::birth_runtime::top(&store)?;
    let holds = crate::live_update::foreign_subvolumes(target, &|path| top.path().join(path)).map(
        |children| {
            children.iter().any(|child| {
                !["machines", "portables"]
                    .iter()
                    .any(|name| *child == format!("{target}/var/lib/{name}"))
                    || !empty(&top.path().join(child))
            })
        },
    );
    top.close()?;
    holds
}

fn empty(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// The running root's folders whose content a new system copy would lack.
/// A snapshot replaces each nested subvolume with an empty folder.
pub(crate) fn left_behind() -> Result<Vec<String>> {
    let guard = Guard::observe()?;
    let running = json::string(&guard.configuration["root_subvol"])?;
    let prefix = format!("{running}/");
    let locate = |path: &str| Path::new("/").join(path.strip_prefix(&prefix).unwrap_or_default());
    let mut folders = BTreeSet::new();
    for child in crate::live_update::foreign_subvolumes(running, &locate)? {
        let path = child
            .strip_prefix(&prefix)
            .ok_or_else(|| Error("nested subvolume outside the running root".into()))?;
        if let Some(folder) = data_folder(path)
            && !empty(&locate(&child))
        {
            folders.insert(folder);
        }
    }
    Ok(folders.into_iter().collect())
}

/// The folder to name for a nested subvolume, or `None` for temporary data
/// and saved system copies.
fn data_folder(path: &str) -> Option<String> {
    const SERVICES: [&str; 9] = [
        "containerd",
        "containers",
        "docker",
        "incus",
        "libvirt",
        "lxc",
        "lxd",
        "machines",
        "portables",
    ];
    let path = Path::new(path);
    if ["tmp", "var/tmp", "var/cache", ".snapshots"]
        .iter()
        .any(|folder| path.starts_with(folder))
    {
        return None;
    }
    let service = SERVICES
        .iter()
        .map(|name| Path::new("var/lib").join(name))
        .find(|folder| path.starts_with(folder));
    Some(format!("/{}", service.as_deref().unwrap_or(path).display()))
}

fn discard_birth(
    guard: &Guard,
    id: &str,
    record: &Value,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let filesystem = json::string(&guard.configuration["filesystem_uuid"])?;
    let target = json::string(&record["target_name"])?;
    let store = crate::birth_runtime::Store::open(false)?;
    let mut top = crate::birth_runtime::top(&store)?;
    let path = top.path().join(target);
    let present = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
        Ok(_) => true,
    };
    if present {
        let snapshot = &record["snapshot"]["object"];
        require(
            !snapshot.is_null(),
            "fallback root exists without its recorded source snapshot",
        )?;
        let (_, object, _) = crate::birth_runtime::observe(&path, target, filesystem)?;
        require(
            if record["root"].is_null() {
                object["parent_uuid"] == snapshot["uuid"]
            } else {
                object == record["root"]
            },
            "fallback root differs from its record",
        )?;
        require(
            !crate::storage_runtime::rows()?.iter().any(|row| {
                row.root == format!("/{target}") || row.root.starts_with(&format!("/{target}/"))
            }),
            "interrupted fallback root is mounted",
        )?;
        authorize()?;
        let spelled = path
            .to_str()
            .ok_or_else(|| Error("fallback path encoding".into()))?;
        operation::query(
            "/usr/bin/btrfs",
            &["subvolume", "delete", "--recursive", spelled],
            Duration::from_secs(300),
            65536,
            &[0],
        )?;
    }
    top.close()?;
    // Snapshot numbers belong to the root they were made from.
    if record["source"]["path"] == guard.configuration["root_subvol"]
        && let Some(number) = record["snapshot"]["number"].as_u64()
    {
        let relative = format!(
            "{}/.snapshots/{number}/snapshot",
            json::string(&record["source"]["path"])?
        );
        let snapshot = Path::new("/.snapshots")
            .join(number.to_string())
            .join("snapshot");
        if std::fs::symlink_metadata(&snapshot).is_ok() {
            let (_, object, readonly) =
                crate::birth_runtime::observe(&snapshot, &relative, filesystem)?;
            require(
                readonly && object == record["snapshot"]["object"],
                "fallback source snapshot differs from its record",
            )?;
            authorize()?;
            operation::query(
                "/usr/bin/snapper",
                &["--no-dbus", "-c", "root", "delete", &number.to_string()],
                Duration::from_secs(120),
                65536,
                &[0],
            )?;
        }
    }
    authorize()?;
    retire_record(guard, BIRTHS, id, |v, id| {
        birth::validate(v, id, filesystem)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_copies_no_slot_or_record_names_are_unused() {
        let id = |digit: &str| format!("api-{}", digit.repeat(32));
        let row = |id: &str, phase: &str| {
            (
                id.to_owned(),
                value!({"phase":phase,"target_name":format!("enzimos-old-{id}")}),
            )
        };
        let manual = "old-manual-0123456789abcdef01234567";
        let births = BTreeMap::from([
            row(&id("1"), "ready"),
            row(&id("2"), "ready"),
            row(&id("3"), "ready"),
            row(&id("4"), "ready"),
            row(&id("5"), "root-recorded"),
            row(manual, "ready"),
        ]);
        let catalog = value!({id("4"):{"state":"ready"}});
        let name = |digit| format!("enzimos-old-{}", id(digit));
        let (running, published) = (name("1"), name("2"));

        let mut disk = vec![0; 64 * 512];
        let mut put = |at: usize, bytes: &[u8]| disk[at..at + bytes.len()].copy_from_slice(bytes);
        put(512, b"EFI PART");
        put(512 + 72, &2_u64.to_le_bytes());
        put(512 + 80, &6_u32.to_le_bytes());
        put(512 + 84, &128_u32.to_le_bytes());
        let labels = [
            "boot_a",
            "vendor_boot_a",
            "vbmeta_a",
            "boot_b",
            "vendor_boot_b",
            "vbmeta_b",
        ];
        for (index, label) in labels.iter().enumerate() {
            let entry = 1024 + index * 128;
            let start = 8 + index * 8;
            put(entry + 32, &(start as u64).to_le_bytes());
            put(
                entry + 48,
                &(if index == 2 { 0x010e_u64 } else { 0x001f } << 48).to_le_bytes(),
            );
            for (at, byte) in label.bytes().enumerate() {
                put(entry + 56 + at * 2, &[byte, 0]);
            }
            let line = format!(
                "quiet rootflags=subvol={} panic=20",
                if index < 3 { &running } else { &published }
            );
            match index % 3 {
                0 => {
                    put(start * 512, b"ANDROID!");
                    put(start * 512 + 44, line.as_bytes());
                }
                1 => {
                    put(start * 512, b"VNDRBOOT");
                    put(start * 512 + 28, line.as_bytes());
                }
                _ => (),
            }
        }
        let slots = || {
            crate::board_slots::read(&|at, length| {
                let at = usize::try_from(at).unwrap();
                Ok(disk[at..at + length].to_vec())
            })
            .unwrap()
        };
        assert!(slot_roots(slots(), &published).is_err());
        let kept = slot_roots(slots(), &running).unwrap();
        assert_eq!(kept, BTreeSet::from([running, published]));
        assert_eq!(unused_copies(&births, &catalog, &kept), [id("3")]);
    }

    #[test]
    fn names_the_folder_a_nested_subvolume_belongs_to() {
        for (path, folder) in [
            (
                "var/lib/docker/btrfs/subvolumes/0123",
                Some("/var/lib/docker"),
            ),
            ("var/lib/machines", Some("/var/lib/machines")),
            ("var/lib/dockerfiles", Some("/var/lib/dockerfiles")),
            ("srv/media", Some("/srv/media")),
            ("var/cache/builds", None),
            (".snapshots/3/snapshot/srv/media", None),
        ] {
            assert_eq!(data_folder(path).as_deref(), folder, "{path}");
        }
    }

    #[test]
    fn recognizes_only_update_and_restore_point_names() {
        let request = "0123456789abcdef0123456789abcdef";
        assert!(recognized(&format!("api-{request}")));
        assert!(recognized(&format!("old-api-{request}")));
        assert!(recognized("old-manual-0123456789abcdef01234567"));
        for other in [
            "api-short",
            "initial",
            "old-initial",
            "manual-0123456789abcdef01234567",
            &format!("old-old-api-{request}"),
            &format!("api-{request}0"),
        ] {
            assert!(!recognized(other), "{other}");
        }
    }
}
