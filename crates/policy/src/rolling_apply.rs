// SPDX-License-Identifier: MIT
//! Apply to a private bootable snapshot. Its predecessor stays selectable throughout.
use crate::{
    boot_entries,
    boot_management::{self, Management},
    boot_options,
    boot_volume::Volume,
    catalog, fallback, generation_publish_runtime, generation_stage, kernel_arguments, migration,
    operation,
    rolling_update::{self, Check, DESKTOP, MIGRATION_TRANSACTION, Source, TRANSACTION},
    root_rebind_boot,
    storage_runtime::{Guard, TopMount},
    subvolume,
    transition_idle::Snapshot,
    update_plan,
};
use enzimos_platform::{Error, Result, files, json, process, require, stream_copy};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    fs,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

const RESULT: &str = "rolling-apply.json";
const MAX: usize = 2 * 1024 * 1024;
const BWRAP: &str = "/usr/bin/bwrap";
const GPG: &str = "/etc/pacman.d/gnupg";

fn text<'a>(doc: &'a Value, key: &str) -> Result<&'a str> {
    json::string(&doc[key])
}

fn path(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error("rolling update path encoding".into()))
}

fn receipt(guard: &Guard) -> Result<Option<Value>> {
    let Some(file) = files::optional_relative(guard.control(), Path::new(RESULT))? else {
        return Ok(None);
    };
    let body = json::decode(&files::read_file(&file, 8192, Some(0), true)?, 8192)?;
    json::fields(
        &body,
        if body.get("runtime_repair").is_some() {
            "schema source generation boot_id status runtime_repair"
        } else {
            "schema source generation boot_id status"
        },
    )?;
    require(
        body["schema"] == 1
            && matches!(body["source"].as_str(), Some("migration" | "rolling"))
            && matches!(
                body["status"].as_str(),
                Some("prepared-not-rebooted" | "prepared-manual-boot")
            ),
        "invalid rolling result",
    )?;
    crate::identity::safe_id(text(&body, "generation")?)?;
    crate::identity::uuid(text(&body, "boot_id")?)?;
    Ok(Some(body))
}

/// Return the current rolling review and whether a restart is pending.
///
/// # Errors
/// Fails if the source, stored review or receipt cannot be read.
pub fn status() -> Result<Value> {
    let guard = Guard::observe()?;
    if let Some(receipt) = receipt(&guard)?
        && receipt["boot_id"] == operation::boot_id()?
        && receipt_pending(&guard, &receipt)?
    {
        return Ok(receipt);
    }
    rolling_update::status()
}

/// Whether the update a receipt from this boot recorded still waits for its
/// restart. Once its publication is withdrawn, the receipt no longer holds
/// back a new check and apply.
fn still_prepared(publication: Option<&Value>) -> bool {
    publication
        .is_some_and(|record| record["phase"] == "complete" && record["rolling_trial"] == true)
}

fn receipt_pending(guard: &Guard, receipt: &Value) -> Result<bool> {
    let generation = text(receipt, "generation")?;
    if boot_management::observe()? == Management::Depthcharge {
        let published = boot_management::publisher(&["status"], &mut || Ok(()))?;
        return Ok(depthcharge_armed(&published, generation));
    }
    Ok(still_prepared(publication(guard, generation)?.as_ref()))
}

/// Whether the depthcharge publisher still has `generation` armed for the
/// next restart. A disarmed trial no longer counts as prepared.
pub(crate) fn depthcharge_armed(published: &Value, generation: &str) -> bool {
    published["activation"]["action"] == "restart"
        && published["generation"].as_str() == generation.strip_prefix("api-")
}

pub(crate) fn depthcharge_settings() -> Result<Value> {
    let update = status()?;
    let published = boot_management::publisher(&["status"], &mut || Ok(()))?;
    let pending = published["activation"]["action"] == "restart";
    let rows = |key| {
        update[key]
            .as_array()
            .into_iter()
            .flatten()
            .take(512)
            .map(|row| value!({"name":row["name"],"version":row["version"]}))
            .collect::<Vec<_>>()
    };
    let reason = if update["packages"]
        .as_array()
        .is_some_and(|packages| packages.iter().any(|row| row["name"] == "linux"))
    {
        "kernel"
    } else {
        "boot-files"
    };
    let held = update["held"].as_array();
    let held_removals: Vec<_> = update["removals"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| &row["name"])
        .filter(|name| held.is_some_and(|names| names.contains(name)))
        .collect();
    let review = if pending {
        value!({"status":"installed"})
    } else {
        value!({"status":update["status"],"checked_seconds":update["checked_at"],
            "runtime_action":update["runtime_action"],"runtime_repair":update["runtime_repair"],
            "review_sha256":review_digest(&update)?,
            "count":update["packages"].as_array().map_or(0, Vec::len),
            "removal_count":update["removals"].as_array().map_or(0, Vec::len),
            "held":update["held"],"held_removals":held_removals,
            "download_bytes":update["download_bytes"],"packages":rows("packages"),
            "removals":rows("removals"),"predicted":{"action":"restart","reasons":[reason]}})
    };
    let missing = crate::live_update::changes_missing();
    Ok(
        value!({"schema":1,"mode":"managed","boot_management":"depthcharge-android-v4",
        "runtime":crate::live_update::runtime_repair::report(),"repair_pending":pending && update["runtime_repair"]==true,
        "changes_missing":missing.is_some(),"missing_folders":missing.unwrap_or_else(|| value!([])),
        "preview":false,"review":review,"points":[],"keep":0,"job":if pending {value!({"phase":"complete"})} else {Value::Null},"activation":published["activation"]}),
    )
}

fn publication(guard: &Guard, generation: &str) -> Result<Option<Value>> {
    crate::identity::safe_id(generation)?;
    let Some(publications) = files::optional_directory_relative(
        guard.control(),
        Path::new("boot-publications"),
        Some(0),
    )?
    else {
        return Ok(None);
    };
    let Some(file) =
        files::optional_relative(&publications, Path::new(&format!("{generation}.json")))?
    else {
        return Ok(None);
    };
    let record = json::decode(&files::read_file(&file, 65536, Some(0), true)?, 65536)?;
    crate::generation_publication::validate(&record, generation)?;
    Ok(Some(record))
}

pub(crate) fn migration_predecessor(guard: &Guard) -> Result<Option<String>> {
    let command = crate::boot_retirement_context::command_line()?;
    let Ok(generation) = boot_options::marker(&command, "enzimos.generation") else {
        return Ok(None);
    };
    let Some(record) = publication(guard, &generation)? else {
        return Ok(None);
    };
    if record["rolling_trial"] != true
        || record["phase"] != "complete"
        || record["created_boot"] == operation::boot_id()?
    {
        return Ok(None);
    }
    let volume = Volume::observe()?;
    let options = if Path::new(crate::recovery_activation_runtime::EFI).is_dir() {
        let id = crate::loader_default::literal(text(&record, "defaults_before")?)?
            .ok_or_else(|| Error("migration predecessor loader entry missing".into()))?;
        let body = root_rebind_boot::body(
            &volume,
            &format!("loader/entries/{id}"),
            boot_entries::MAX_TEXT,
        )?;
        let body = std::str::from_utf8(&body)
            .map_err(|_| Error("migration predecessor loader encoding".into()))?;
        let mut fields = boot_entries::fields(body, false)?;
        crate::signed_entry::verify(&fields)?;
        fields.remove("options")
    } else {
        let menu = boot_entries::menu(text(&record, "bios_before")?)?;
        boot_entries::fields(&menu.entries[menu.selected - 1].text, true)?.remove("cmdline")
    }
    .ok_or_else(|| Error("migration predecessor boot options missing".into()))?;
    let previous = boot_options::subvolume_from_options(&options)?;
    require(
        previous != boot_options::subvolume_from_options(&command)?,
        "migration predecessor still names the trial root",
    )?;
    guard.recheck()?;
    volume.recheck()?;
    Ok(Some(previous))
}

pub(crate) fn repair_loader_config(lock: &files::Lock) -> Result<()> {
    use crate::loader_default;
    let volume = Volume::observe()?;
    if !Path::new(crate::recovery_activation_runtime::EFI).exists() {
        crate::limine_default::recover(&volume, lock)?;
    }
    let original = loader_default::read(&volume)?;
    if original
        .as_ref()
        .is_some_and(|text| !text.trim().is_empty())
    {
        return Ok(());
    }

    let guard = Guard::observe()?;
    let command = crate::boot_retirement_context::command_line()?;
    let generation = boot_options::marker(&command, "enzimos.generation").ok();
    let trial = if let Some(id) = generation {
        publication(&guard, &id)?.filter(|row| row["rolling_trial"] == true)
    } else {
        None
    };
    let config = match trial {
        Some(trial) => {
            let previous = text(&trial, "defaults_before")?;
            if loader_default::literal(previous)?.is_some() {
                previous.to_owned()
            } else {
                return Err(Error("trial predecessor loader default missing".into()));
            }
        }
        None => {
            let name = loader_default::fallback_entry(&volume)?;
            format!("default {name}\ntimeout menu-hidden\nreboot-on-error yes\n")
        }
    };
    let name = loader_default::literal(&config)?
        .ok_or_else(|| Error("repaired loader default missing".into()))?;
    let entry = format!("loader/entries/{name}");
    let body = root_rebind_boot::body(&volume, &entry, boot_entries::MAX_TEXT)?;
    let body = std::str::from_utf8(&body).map_err(|_| Error("loader entry encoding".into()))?;
    crate::signed_entry::verify(&boot_entries::fields(body, false)?)?;
    volume.writable()?;
    lock.recheck()?;
    guard.recheck()?;
    if loader_default::read(&volume)? != original {
        return Err(Error("loader configuration changed before repair".into()));
    }
    let dir = volume.directory(Path::new("loader"))?;
    files::atomic_relative(
        &dir,
        Path::new("loader.conf"),
        config.as_bytes(),
        files::public_file_mode(&dir)?,
        Some(0),
        true,
        boot_entries::MAX_TEXT,
    )?;
    volume.recheck()
}

fn confirmable_trial(catalog: &Value, generation: &str, publication: &Value, boot: &str) -> bool {
    let Some(rows) = catalog["generations"].as_object() else {
        return false;
    };
    let Some(row) = rows.get(generation) else {
        return false;
    };
    row["state"] == "ready"
        && publication["phase"] == "complete"
        && publication["rolling_trial"] == true
        && publication["created_boot"] != boot
        && crate::boot_retirement_plan::newest_confirmed(rows)
            .is_none_or(|(_, ordinal)| row["ordinal"].as_u64().is_some_and(|o| o >= ordinal))
}

/// Confirm a running rolling publication from a later boot, including a manual selection.
/// # Errors
/// Fails if the recorded trial cannot be observed or confirmed.
pub fn confirm_trial(lock: &files::Lock) -> Result<Value> {
    let no_trial = value!({"status":"no-running-rolling-trial"});
    if rolling_update::source()? == Source::Tuf {
        return Ok(no_trial);
    }
    let guard = Guard::observe()?;
    crate::live_update::finish_legacy_retirements(&guard, lock, &mut || Ok(()))?;
    let boot = operation::boot_id()?;
    let options = crate::boot_retirement_context::command_line()?;
    let current = boot_options::marker(&options, "enzimos.generation").ok();
    let mut confirmed = None;
    if let Some(generation) = &current
        && let Some(record) = publication(&guard, generation)?
    {
        let catalog = catalog::Transaction::begin()?;
        if confirmable_trial(&catalog.data, generation, &record, &boot) {
            catalog.recheck()?;
            drop(catalog);
            confirmed = Some(crate::generation_confirmation::confirm_locked(lock)?);
        }
    }

    if let Some(receipt) = receipt(&guard)?
        && receipt["boot_id"] != boot
        && current.as_deref() != Some(text(&receipt, "generation")?)
        && let Some(record) = publication(&guard, text(&receipt, "generation")?)?
        && record["rolling_trial"] == true
    {
        Snapshot::online()?.recheck()?;
        crate::rolling_boot::restore_predecessor(
            &record,
            text(&guard.configuration, "root_subvol")?,
            lock,
        )?;
    }
    Ok(confirmed.unwrap_or(no_trial))
}

/// Arm the next restart to try published `generation` and write its receipt,
/// the steps its stopped job did not reach. `None` after a restart since
/// `boot_id`, when the boot selection is no longer the job's to make.
///
/// # Errors
///
/// Fails when the publication is not a complete rolling trial or the boot
/// trial cannot be armed.
pub(crate) fn finish_published(
    guard: &Guard,
    generation: &str,
    boot_id: &str,
    source: &str,
    lock: &files::Lock,
) -> Result<Option<&'static str>> {
    lock.recheck()?;
    if operation::boot_id()? != boot_id {
        return Ok(None);
    }
    require(
        matches!(source, "rolling" | "migration"),
        "rolling update source",
    )?;
    let record = publication(guard, generation)?
        .ok_or_else(|| Error("published rolling trial required".into()))?;
    require(
        record["phase"] == "complete" && record["rolling_trial"] == true,
        "published rolling trial required",
    )?;
    let volume = Volume::observe()?;
    volume.writable()?;
    let uefi = crate::rolling_boot::predecessor(
        text(&guard.configuration, "root_subvol")?,
        &volume,
        &root_rebind_boot::texts(&volume)?,
    )?;
    if uefi {
        crate::rolling_boot::arm(generation, &volume)?;
    }
    let status = if uefi {
        "prepared-not-rebooted"
    } else {
        "prepared-manual-boot"
    };
    lock.recheck()?;
    let receipt = value!({"schema":1,"source":source,"generation":generation,"boot_id":boot_id,
        "status":status});
    files::atomic_relative_retained(
        guard.control(),
        Path::new(RESULT),
        &json::canonical(&receipt)?,
        0o600,
        Some(0),
        true,
        8192,
    )?;
    Ok(Some(status))
}

/// Construct a review bound to the currently eligible rolling check.
///
/// # Errors
/// Fails if a fresh check is needed or the managed root is unavailable.
pub fn review(_lock: &files::Lock) -> Result<Value> {
    let source = rolling_update::source()?;
    require(source != Source::Tuf, "job-plan-changed")?;
    let guard = Guard::observe()?;
    let mut review = status()?;
    require(
        matches!(
            review["status"].as_str(),
            Some("available" | "up-to-date" | "postponed")
        ),
        "rolling update needs a fresh successful check",
    )?;
    json::object_mut(&mut review)?.remove("checked_at");
    let boot_id = operation::boot_id()?;
    guard.recheck()?;
    let rolling_review = if review["source"] == Source::Migration.name() {
        review_binding(&review)?
    } else {
        review
    };
    let mut observation = value!({"schema":1,"source":source.name(),"boot_id":boot_id,"storage":guard.configuration,
        "rolling_review":rolling_review});
    if boot_management::observe()? == Management::Depthcharge {
        observation["boot_management"] = value!("depthcharge-android-v4");
    }
    Ok(observation)
}

/// Construct a rolling review that fits in a durable Settings job record.
///
/// # Errors
/// Fails if the current review is unavailable or its binding is invalid.
pub fn review_for_job(lock: &files::Lock) -> Result<Value> {
    let mut plan = review(lock)?;
    plan["rolling_review"] = plan_review_binding(&plan)?;
    Ok(plan)
}

/// Identify a rolling check independently of when the refresh ran.
///
/// # Errors
/// Fails if the review cannot be serialized as canonical JSON.
pub fn review_digest(review: &Value) -> Result<String> {
    let mut review = review.clone();
    json::object_mut(&mut review)?.remove("checked_at");
    Ok(json::sha256(&json::canonical(&review)?))
}

fn review_binding(review: &Value) -> Result<Value> {
    Ok(value!({"status":review["status"],"sha256":review_digest(review)?}))
}

fn plan_review_binding(observation: &Value) -> Result<Value> {
    let review = &observation["rolling_review"];
    if observation["source"] != Source::Migration.name() && review.get("sha256").is_none() {
        return review_binding(review);
    }
    json::fields(review, "status sha256")?;
    crate::identity::sha(text(review, "sha256")?)?;
    Ok(review.clone())
}

/// Return the digest displayed to the operator for a prepared package job.
///
/// # Errors
/// Rejects compact bindings with an invalid schema or digest.
pub fn plan_review_digest(observation: &Value) -> Result<String> {
    Ok(text(&plan_review_binding(observation)?, "sha256")?.to_owned())
}

fn open_cache() -> Result<tempfile::TempDir> {
    let cache = Path::new(rolling_update::CACHE);
    files::directory(cache, Some(0))?;
    let staging = tempfile::Builder::new()
        .prefix(".enzimos-rolling-")
        .tempdir_in(cache)?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))?;
    Ok(staging)
}

fn boot_kernel(management: Management, package: &str) -> bool {
    package == "linux" || (management == Management::Existing && package == "linux-lts")
}

pub(crate) fn fetch(check: &Check, cache: &Path) -> Result<()> {
    let expected = cache
        .parent()
        .ok_or_else(|| Error("rolling cache directory".into()))?;
    let mut binding = tempfile::NamedTempFile::new_in(expected)?;
    use std::io::Write;
    binding.write_all(&json::canonical(&check.review)?)?;
    let output = check.transaction("download", cache, binding.path())?;
    if matches!(output.status.code(), Some(3 | 4)) {
        return Err(Error("job-plan-changed".into()));
    }
    if !output.status.success() {
        return Err(Error(process::refusal(check.transaction_path(), &output)));
    }
    Ok(())
}

// The isolated commit sees only these reviewed archives. Missing or corrupt
// cache members require a new check, never an implicit download during apply.
pub(crate) fn cached_archives(review: &Value, source: &Path, stage: Option<&Path>) -> Result<()> {
    let parent = files::directory(source, Some(0))?;
    let entries = files::directory_names(&parent, 131_072)?
        .into_iter()
        .filter_map(|entry| entry.into_string().ok())
        .collect::<std::collections::BTreeSet<_>>();
    for row in json::array(&review["packages"])? {
        let name = text(row, "name")?;
        let version = text(row, "version")?;
        let digest = text(row, "sha256")?;
        let mut found = false;
        let prefix = format!("{name}-");
        for filename in entries
            .range(prefix.clone()..)
            .take_while(|entry| entry.starts_with(&prefix))
            .filter(|filename| crate::package_archive::filename_matches(filename, name, version))
        {
            let mut file = files::open_relative(&parent, Path::new(filename))?;
            let (bytes, hash) =
                stream_copy::hash_borrowed(&file, 16 * 1024 * 1024 * 1024, Some(0))?;
            if hash != digest {
                continue;
            }
            if let Some(stage) = stage {
                let mut out = fs::File::create_new(stage.join(filename))?;
                require(
                    std::io::copy(&mut file, &mut out)? == bytes,
                    "archive changed while staging",
                )?;
                let signature = format!("{filename}.sig");
                if let Some(sig) = files::optional_relative(&parent, Path::new(&signature))? {
                    fs::write(
                        stage.join(signature),
                        files::read_file(&sig, 1024 * 1024, Some(0), true)?,
                    )?;
                }
            }
            found = true;
            break;
        }
        require(
            found,
            "reviewed archive missing or changed; check for updates again",
        )?;
    }
    Ok(())
}

pub(crate) fn download(check: &Check, cache: &Path, management: Management) -> Result<Value> {
    if management == Management::Depthcharge {
        require(check.review["download_bytes"] == 0, "job-plan-changed")?;
        cached_archives(&check.review, Path::new(rolling_update::CACHE), Some(cache))?;
    } else {
        fetch(check, cache)?;
    }
    let mut archives = std::collections::BTreeMap::new();
    for member in fs::read_dir(cache)? {
        let member = member?;
        let name = member.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| Error("Pacman download name encoding".into()))?;
        if name.ends_with(".sig") {
            continue;
        }
        require(
            name.contains(".pkg.tar."),
            "unfinished rolling package download",
        )?;
        let original = files::open_relative(&files::directory(cache, Some(0))?, Path::new(name))?;
        let digest = stream_copy::hash_borrowed(&original, 16 * 1024 * 1024 * 1024, Some(0))?.1;
        require(
            archives.insert(digest, original).is_none(),
            "duplicate rolling archive",
        )?;
    }
    let mut kernels = if management == Management::Depthcharge {
        let listing = operation::query(
            "/usr/bin/pacman",
            &["-Qlq", "linux"],
            Duration::from_secs(30),
            MAX,
            &[0],
        )?;
        value!({"linux": update_plan::kernel_listing(
            std::str::from_utf8(&listing).map_err(|_| Error("kernel listing encoding".into()))?,
        )?})
    } else {
        update_plan::installed_kernels()?
    };
    for pkg in json::array(&check.review["packages"])? {
        let package = text(pkg, "name")?;
        let archive = archives.remove(text(pkg, "sha256")?).ok_or_else(|| {
            Error(format!(
                "downloaded archive differs from reviewed {package}"
            ))
        })?;
        // The archive is verified above even when its kernel has no boot slot.
        if boot_kernel(management, package) {
            kernels[package] = value!(crate::package_archive::kernel_release(&archive, package)?);
        }
    }
    require(
        archives.is_empty() && kernels["linux"] != kernels["linux-lts"],
        "downloaded package set or kernel flavors differ from review",
    )?;
    Ok(kernels)
}

struct MountedRoot {
    path: PathBuf,
    mount: Option<u64>,
}
impl MountedRoot {
    fn mount(guard: &Guard, name: &str, expected: &Value) -> Result<Self> {
        let path =
            Path::new("/run/enzimos").join(format!("rolling-root-{}", files::random_hex(16)?));
        fs::create_dir(&path)?;
        let source = format!("UUID={}", text(&guard.configuration, "filesystem_uuid")?);
        let options = format!("subvol={name},nodev,nosuid");
        operation::query(
            "/usr/bin/mount",
            &["-t", "btrfs", "-o", &options, &source, self::path(&path)?],
            Duration::from_secs(30),
            65536,
            &[0],
        )?;
        let file = files::directory(&path, Some(0))?;
        let mount = enzimos_platform::mount_identity::id(file.as_fd(), true)?;
        let mut root = Self {
            path,
            mount: Some(mount),
        };
        let verified = subvolume::observe(file.as_fd(), name);
        drop(file);
        if !matches!(verified, Ok((observed, false)) if observed == *expected) {
            root.close()?;
            return Err(Error(
                "rolling snapshot mount differs from its birth".into(),
            ));
        }
        Ok(root)
    }

    fn close(&mut self) -> Result<()> {
        let file = files::directory(&self.path, Some(0))?;
        // The mount path was created privately in this process under the operation lock.
        if let Some(mount) = self.mount {
            require(
                enzimos_platform::mount_identity::id(file.as_fd(), true)? == mount,
                "rolling snapshot mount changed",
            )?;
        }
        drop(file);
        operation::query(
            "/usr/bin/umount",
            &["--", path(&self.path)?],
            Duration::from_secs(30),
            65536,
            &[0],
        )?;
        fs::remove_dir(&self.path)?;
        Ok(())
    }
}

pub(crate) fn run_worker(
    root: &Path,
    cache: &Path,
    work: &Path,
    command: &[&str],
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    run_worker_with_keyring(root, cache, work, GPG, command, checkpoint)
}

/// Like [`run_worker`], with the approved keyring at `gpg` inside the stage.
/// At any other place than Pacman's own, package scripts see no keyring to change.
pub(crate) fn run_worker_with_keyring(
    root: &Path,
    cache: &Path,
    work: &Path,
    gpg: &str,
    command: &[&str],
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    let keyring = work.with_file_name("gnupg");
    let mut binds = vec![
        "--unshare-net",
        "--ro-bind",
        path(cache)?,
        "/run/rolling-cache",
        "--ro-bind",
        path(work)?,
        "/run/rolling-inputs",
        "--tmpfs",
        GPG,
        "--bind",
        path(&keyring)?,
        gpg,
    ];
    let stage = work.with_file_name("boot");
    if boot_management::observe()? == Management::Depthcharge
        && stage.join("request.json").is_file()
    {
        binds.extend(["--bind", path(&stage)?, "/run/enzimos-lapis-stage"]);
    }
    let output = run_isolated(root, &binds, command, Duration::from_secs(1800), checkpoint)?;
    if matches!(command[0], TRANSACTION | MIGRATION_TRANSACTION)
        && matches!(output.status.code(), Some(3 | 4))
    {
        return Err(Error("job-plan-changed".into()));
    }
    if !output.status.success() {
        return Err(Error(process::refusal(command[0], &output)));
    }
    // Like Pacman, report a failed package script and go on.
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        if line.starts_with("error:") {
            eprintln!("package script: {line}");
        }
    }
    Ok(output.stdout)
}

/// Run a command of the system at `root` as its administrator, away from the
/// running system's services, processes and mounts. `binds` are more bwrap options.
pub(crate) fn run_isolated(
    root: &Path,
    binds: &[&str],
    command: &[&str],
    timeout: Duration,
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<process::Output> {
    let mut args = vec![
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "LC_ALL",
        "C",
        "--setenv",
        "HOME",
        "/root",
        "--setenv",
        "SNAP_PAC_SKIP",
        "y",
        "--bind",
        path(root)?,
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        "/sys",
        "/sys",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/tmp",
    ];
    args.extend(binds);
    args.extend(["--chdir", "/"]);
    // Pacman changes file ownership, sets file capabilities and chroots for
    // hooks. Keep those privileges inside the stage and leave mount authority
    // and block-device access outside.
    for capability in [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SYS_CHROOT",
        "CAP_SETFCAP",
    ] {
        args.extend(["--cap-add", capability]);
    }
    args.extend([
        "--",
        "/usr/bin/bash",
        "-c",
        rolling_update::PACMAN_CHILD,
        "rolling-stage",
    ]);
    args.extend(command);
    let parent = files::directory(Path::new("/usr/bin"), Some(0))?;
    let bwrap = files::open_relative(&parent, Path::new("bwrap"))?;
    process::run_pinned_with_checkpoint(
        BWRAP,
        &bwrap,
        &args,
        &[],
        timeout,
        if command == ["/usr/bin/pacman", "-Ql"] {
            32 * 1024 * 1024
        } else {
            MAX
        },
        &[],
        checkpoint,
    )
}

/// Binds that let [`run_isolated`] resolve host names. The folders are named because
/// Pacman's unprivileged download user must be able to enter them.
pub(crate) fn resolver() -> Result<[String; 7]> {
    let source = fs::canonicalize("/etc/resolv.conf")?;
    Ok([
        "--dir",
        "/run/systemd",
        "--dir",
        "/run/systemd/resolve",
        "--ro-bind",
        path(&source)?,
        "/run/systemd/resolve/stub-resolv.conf",
    ]
    .map(str::to_owned))
}

pub(crate) fn copy_sync(sync: &Path, review: &Value, root: &Path) -> Result<()> {
    let directory = root.join("var/lib/pacman");
    files::directory(&directory, Some(0))?;
    let destination = files::ensure_directory(&directory.join("sync"), 0o755, 0)?;
    let source = files::directory(sync, Some(0))?;
    for (repo, hash) in json::object(&review["databases"])? {
        crate::identity::safe_id(repo)?;
        let database = format!("{repo}.db");
        let signature = format!("{database}.sig");
        for (name, expected, max) in [
            (database, hash, 128 * 1024 * 1024),
            (signature, &review["signatures"][repo], 1024 * 1024),
        ] {
            if expected.is_null() {
                require(
                    files::optional_relative(&source, Path::new(&name))?.is_none(),
                    "unreviewed sync database signature",
                )?;
                if files::optional_relative(&destination, Path::new(&name))?.is_some() {
                    fs::remove_file(directory.join("sync").join(&name))?;
                }
                continue;
            }
            let mut original = files::open_relative(&source, Path::new(&name))?;
            let (size, digest) = stream_copy::hash_borrowed(&original, max, Some(0))?;
            require(
                digest == *expected,
                "reviewed sync database or signature changed",
            )?;
            stream_copy::verified_reader(
                &mut original,
                &destination,
                &name,
                size,
                &digest,
                0o644,
                0,
                true,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn observe_kernels(
    root: &Path,
    cache: &Path,
    work: &Path,
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    let mut observed = value!({});
    for flavor in ["linux", "linux-lts"] {
        let listing = run_worker(
            root,
            cache,
            work,
            &["/usr/bin/pacman", "-Qlq", flavor],
            checkpoint,
        )?;
        observed[flavor] = value!(update_plan::kernel_listing(
            std::str::from_utf8(&listing)
                .map_err(|_| Error("rolling kernel listing encoding".into()))?
        )?);
    }
    require(
        observed["linux"] != observed["linux-lts"],
        "rolling kernel flavors overlap",
    )?;
    Ok(observed)
}

pub(crate) fn stage_boot(
    root: &Path,
    stage: &Path,
    cache: &Path,
    work: &Path,
    kernels: &Value,
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    for flavor in ["linux", "linux-lts"] {
        let release = text(kernels, flavor)?;
        let kernel = format!("/usr/lib/modules/{release}/vmlinuz");
        let boot = format!("/boot/initramfs-{flavor}.img");
        // Run with the target's configuration, hooks and modules even when the kernel
        // was unchanged and its package hook generated nothing in the snapshot.
        run_worker(
            root,
            cache,
            work,
            &["/usr/bin/mkinitcpio", "-k", &kernel, "-g", &boot],
            checkpoint,
        )?;
        for (p, name) in [
            (kernel.trim_start_matches('/'), format!("vmlinuz-{flavor}")),
            (
                boot.trim_start_matches('/'),
                format!("initramfs-{flavor}.img"),
            ),
        ] {
            let source = files::open_relative(&files::directory(root, Some(0))?, Path::new(p))?;
            let (bytes, digest) = stream_copy::hash_borrowed(&source, 128 * 1024 * 1024, Some(0))?;
            stream_copy::verified_with_checkpoint(
                &mut source.try_clone()?,
                &files::directory(stage, Some(0))?,
                &name,
                bytes,
                &digest,
                0,
                checkpoint,
            )?;
        }
    }
    Ok(())
}

/// The `failed-no-change` message when the boot generation catalog has no
/// room for the two generations an update adds.
pub const BOOT_GENERATIONS_FULL: &str = "boot-generations-full";

/// Arch repositories move many times a day. A newer Arch package set keeps the
/// approval, and so does an enzimOS release that only has newer versions; changed
/// trust, repairs, new removals or further held packages do not.
fn same_consent(approved: &Value, fresh: &Value) -> bool {
    let names = |rows: &Value| -> BTreeSet<String> {
        let rows = rows.as_array().into_iter().flatten();
        rows.filter_map(|row| row["name"].as_str().or(row.as_str()).map(str::to_owned))
            .collect()
    };
    approved["status"] == "available"
        && fresh["status"] == "available"
        && [
            "config_sha256",
            "keyring_sha256",
            "runtime_repair",
            "runtime_action",
        ]
        .iter()
        .all(|key| fresh[*key] == approved[*key])
        && (["enzimos-os", "enzimos", "enzimos-lapis"]
            .iter()
            .all(|repo| {
                fresh["databases"][*repo] == approved["databases"][*repo]
                    && fresh["signatures"][*repo] == approved["signatures"][*repo]
            })
            || rolling_update::only_newer(approved, fresh))
        && ["removals", "held"]
            .iter()
            .all(|list| names(&fresh[*list]).is_subset(&names(&approved[*list])))
}

fn unchanged(id: &str, status: &str) -> Value {
    value!({"generation":id,"status":status,"reboot_requested":false})
}

fn retain_predecessor(
    id: &str,
    guard: &Guard,
    inventory: &Value,
    trial_boot: Option<&Path>,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let fallback_id = format!("old-{id}");
    crate::identity::safe_id(&fallback_id)?;
    let root_name = text(&guard.configuration, "root_subvol")?;
    let live = files::directory(Path::new("/"), Some(0))?;
    let (root_identity, readonly) = subvolume::observe(live.as_fd(), root_name)?;
    require(!readonly, "running root is read-only")?;
    let command = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let command = kernel_arguments::running(&command)?;
    let options = kernel_arguments::edit(&update_plan::options(command, root_name)?, |argument| {
        if argument.key() == Some("initrd") {
            kernel_arguments::Edit::Drop
        } else {
            kernel_arguments::Edit::Keep
        }
    });
    let kernels = update_plan::installed_kernels()?;
    let volume = Volume::observe()?;
    let catalog = catalog::Transaction::begin()?;
    let additional = if trial_boot.is_some() { 2 } else { 1 };
    require(
        json::object(&catalog.data["generations"])?.len() + additional
            <= crate::update_resources::BOOT_GENERATIONS,
        "boot generation retention requires review",
    )?;
    let (prefix, expected) = if kernel_arguments::arguments(command)
        .iter()
        .any(|argument| argument.parameter && argument.key() == Some("enzimos.generation"))
    {
        let generation = boot_options::marker(command, "enzimos.generation")?;
        let record = &catalog.data["generations"][&generation];
        require(
            record["state"] == "ready"
                && record["material"]["kernels"] == kernels
                && ["path", "id", "uuid"]
                    .iter()
                    .all(|key| root_identity[*key] == record["material"]["root_identity"][*key])
                && crate::recovery_context::fingerprint_entries(&volume, record)?
                    == record["entry_fingerprints"],
            "running predecessor differs from its boot publication",
        )?;
        (
            PathBuf::from(format!("enzimos/generations/{generation}")),
            Some(&record["material"]["files"]),
        )
    } else {
        (PathBuf::new(), None)
    };
    let mut artifacts = Vec::new();
    let mut old_bytes = 0u64;
    let mut new_bytes = 0u64;
    for name in generation_stage::NAMES {
        let artifact = volume.artifact(&prefix.join(name), 128 * 1024 * 1024)?;
        old_bytes += artifact.bytes;
        if let Some(trial_boot) = trial_boot {
            new_bytes += fs::metadata(trial_boot.join(name))?.len();
        }
        if let Some(expected) = expected {
            require(
                json::array(expected)?.iter().any(|row| {
                    row["name"] == name
                        && row["bytes"] == artifact.bytes
                        && row["sha256"] == artifact.sha
                }),
                "predecessor boot artifact changed",
            )?;
        }
        artifacts.push((name, artifact));
    }
    let signed = crate::secure_boot::configured()?;
    let mut needed = crate::update_resources::publication_required(old_bytes, signed)?;
    if trial_boot.is_some() {
        needed = needed
            .checked_add(crate::update_resources::publication_required(
                new_bytes, signed,
            )?)
            .ok_or_else(|| Error("rolling ESP reservation overflow".into()))?;
    }
    require(
        crate::update_resources::available(&volume.directory)? >= needed,
        "ESP has insufficient space for the verified boot publications",
    )?;
    let stage = tempfile::Builder::new()
        .prefix(".rolling-predecessor-")
        .tempdir_in(operation::STATE)?;
    let boot = stage.path().join("boot");
    let stage_directory = files::create_directory(&boot, 0o700, 0)?;
    let mut checkpoint = || {
        authorize()?;
        lock.recheck()?;
        guard.recheck()?;
        catalog.recheck()?;
        volume.writable()
    };
    for (name, artifact) in &artifacts {
        stream_copy::verified_with_checkpoint(
            &mut artifact.file.try_clone()?,
            &stage_directory,
            name,
            artifact.bytes,
            &artifact.sha,
            0,
            &mut || {
                checkpoint()?;
                artifact.recheck()
            },
        )?;
    }
    let mut birth = Value::Null;
    fallback::create_locked(&fallback_id, lock, |phase, row| {
        checkpoint()?;
        require(
            crate::recovery_lineage::same_root(&row["source"], &root_identity)
                && row["inventory_sha256"] == *inventory,
            "rolling predecessor changed before snapshot",
        )?;
        if phase == "ready" {
            birth = row["root"].clone();
        }
        Ok(())
    })?;
    checkpoint()?;
    drop(catalog);
    let name = text(&birth, "path")?;
    let options = boot_options::root_options(&options, name)?;
    let identity = value!({"path":name,"id":birth["id"],"uuid":birth["uuid"],
        "ownership":"not-established"});
    let mut top = TopMount::open(guard)?;
    let root = files::directory_relative(top.directory()?, Path::new(name), Some(0))?;
    crate::update_interruption::drop_staging_copies(&root, &mut || {
        authorize()?;
        lock.recheck()?;
        guard.recheck()
    })?;
    let source = generation_stage::Stage::observe(
        &boot,
        &fallback_id,
        &kernels,
        &options,
        &root,
        &top.path().join(name),
        &identity,
    )?;
    require(
        source.material["inventory_sha256"] == *inventory,
        "retained predecessor package inventory differs from its snapshot",
    )?;
    generation_publish_runtime::publish_retained(&source, &fallback_id, lock, authorize)?;
    drop(source);
    drop(root);
    top.close()
}

/// Create a bootable system restore point for the current installed root.
///
/// # Errors
/// Fails when authorization, inventory, storage or boot material cannot be verified.
pub fn create_restore_point(
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    authorize()?;
    lock.recheck()?;
    require(
        !crate::live_update::enabled()?,
        "manual legacy restore points are unavailable in live update mode",
    )?;
    let snapshot = Snapshot::online()?;
    require(
        matches!(fs::symlink_metadata("/var/lib/pacman/db.lck"), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "package transaction prevents a manual restore point",
    )?;
    let id = format!("manual-{}", files::random_hex(12)?);
    let inventory = value!(json::sha256(rolling_update::inventory()?.as_bytes()));
    snapshot.recheck()?;
    retain_predecessor(&id, &snapshot.guard, &inventory, None, lock, authorize)?;
    Ok(value!({"message":"System restore point created.","generation":format!("old-{id}")}))
}

fn prepare_generation(
    id: &str,
    guard: &Guard,
    check: &Check,
    cache: &Path,
    expected_kernels: &Value,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
    progress: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<PreparedGeneration> {
    let mut observed_birth = Value::Null;
    let captured = fallback::create_locked(id, lock, |phase, row| {
        authorize()?;
        lock.recheck()?;
        require(
            row["inventory_sha256"] == check.review["inventory_sha256"],
            "installed package inventory changed before rolling snapshot",
        )?;
        if phase == "ready" {
            observed_birth = row["root"].clone();
        }
        Ok(())
    })?;
    let management = boot_management::observe()?;
    let name = text(&captured, "subvolume")?;
    files::directory(Path::new(operation::STATE), Some(0))?;
    let work = tempfile::Builder::new()
        .prefix(".rolling-boot-")
        .tempdir_in(operation::STATE)?;
    let boot = work.path().join("boot");
    files::create_directory(&boot, 0o700, 0)?;
    let inputs = work.path().join("inputs");
    fs::create_dir(&inputs)?;
    // The live keyring is mounted from the authority subvolume and absent from the snapshot.
    let keyring = work.path().join("gnupg");
    files::create_directory(&keyring, 0o700, 0)?;
    require(
        rolling_update::keyring(Path::new(GPG), Some(&keyring))? == check.review["keyring_sha256"],
        "Pacman trust changed after the rolling check",
    )?;
    fs::copy(&check.configuration, inputs.join("pacman.conf"))?;
    fs::write(inputs.join("review.json"), json::canonical(&check.review)?)?;
    // This hook manages the separate TUF authority mount. Rolling Pacman still
    // runs the vendor's archlinux-keyring hooks against the staging keyring.
    std::os::unix::fs::symlink("/dev/null", inputs.join("90-enzimos-authority.hook"))?;
    // The Arch hook expects a mounted ESP. Rolling publication rebuilds both initramfs images
    // from the staged kernel modules after signing them.
    std::os::unix::fs::symlink("/dev/null", inputs.join("90-mkinitcpio-install.hook"))?;
    // The staged modules-load settings take effect on boot. The package hook
    // restarts the live systemd service, which is outside the staging sandbox.
    std::os::unix::fs::symlink("/dev/null", inputs.join("36-systemd-modules-load.hook"))?;

    let mut target = MountedRoot::mount(guard, name, &observed_birth)?;
    if management == Management::Depthcharge {
        files::atomic(
            &boot.join("request.json"),
            &json::canonical(&value!({
                "root":name,
                "root_device":fs::metadata(&target.path)?.dev(),
                "live_device":fs::metadata("/")?.dev(),
            }))?,
            0o600,
            Some(0),
            false,
        )?;
    }
    let staged = (|| {
        let root = files::directory(&target.path, Some(0))?;
        let owner = if management == Management::Depthcharge {
            require(
                !crate::secure_boot::configured()?,
                "EFI signing policy on a depthcharge installation",
            )?;
            None
        } else {
            Some(crate::secure_owner_source::Owner::observe()?)
        };
        let previous = generation_stage::inventory(&root)?;
        require(
            json::sha256(previous.as_bytes()) == check.review["inventory_sha256"],
            "rolling snapshot does not match reviewed package inventory",
        )?;
        copy_sync(&check.db.join("sync"), &check.review, &target.path)?;
        let mut checkpoint = || {
            authorize()?;
            lock.recheck()?;
            guard.recheck()
        };
        crate::update_interruption::drop_staging_copies(&root, &mut checkpoint)?;
        let mut command = vec![
            check.transaction_path(),
            "commit",
            "/run/rolling-inputs/pacman.conf",
            "/var/lib/pacman",
            GPG,
            "/run/rolling-cache",
            "/run/rolling-inputs/review.json",
        ];
        let adoption = &check.review["adoption"];
        let owners = |checkpoint: &mut dyn FnMut() -> Result<()>| {
            run_worker(
                &target.path,
                cache,
                &inputs,
                &["/usr/bin/pacman", "-Ql"],
                checkpoint,
            )
        };
        let preserved = if let Some(config) = &check.migration {
            let desktop = json::array(&check.review["packages"])?
                .iter()
                .find(|row| row["name"] == DESKTOP)
                .ok_or_else(|| Error("missing reviewed desktop archive".into()))?;
            require(
                migration::Config::observe(&target.path)?.binding() == config.binding()
                    && migration::plan(&target.path, &owners(&mut checkpoint)?, desktop)?
                        == *adoption,
                "job-plan-changed",
            )?;
            command.push("migration");
            migration::preserved_paths(adoption)?
        } else {
            Vec::new()
        };
        let preserved_dir = work.path().join("preserved");
        fs::create_dir(&preserved_dir)?;
        for (index, name) in preserved.iter().enumerate() {
            let original = target.path.join(name);
            fs::copy(&original, preserved_dir.join(index.to_string()))?;
            fs::remove_file(original)?;
        }
        progress("transferring")?;
        run_worker(&target.path, cache, &inputs, &command, &mut checkpoint)?;
        let installed = generation_stage::inventory(&root)?;
        verify_installed(&previous, &installed, &check.review)?;
        if check.review["runtime_repair"].is_array() {
            let remaining = crate::live_update::runtime_repair::verify(&root)?;
            require(
                json::array(&remaining)?.is_empty(),
                "damaged runtime in staged root",
            )?;
        }
        if let Some(config) = &check.migration {
            for (index, name) in preserved.iter().enumerate() {
                fs::copy(
                    preserved_dir.join(index.to_string()),
                    target.path.join(name),
                )?;
            }
            migration::finish(&target.path, &owners(&mut checkpoint)?, adoption)?;
            config.install(&target.path)?;
        }
        let kernels = if let Some(owner) = owner {
            let kernels = observe_kernels(&target.path, cache, &inputs, &mut checkpoint)?;
            require(
                kernels == *expected_kernels,
                "staged kernels differ from reviewed archives",
            )?;
            owner.recheck()?;
            if let Some(material) = owner.material() {
                crate::secure_modules::sign_installed(&root, &kernels, material, &mut || {
                    checkpoint()?;
                    owner.recheck()
                })?;
            }
            stage_boot(
                &target.path,
                &boot,
                cache,
                &inputs,
                &kernels,
                &mut checkpoint,
            )?;
            owner.recheck()?;
            kernels
        } else {
            let listing = run_worker(
                &target.path,
                cache,
                &inputs,
                &["/usr/bin/pacman", "-Qlq", "linux"],
                &mut checkpoint,
            )?;
            let release = update_plan::kernel_listing(
                std::str::from_utf8(&listing)
                    .map_err(|_| Error("staged depthcharge kernel listing encoding".into()))?,
            )?;
            let kernels = value!({"linux":release});
            require(
                kernels == *expected_kernels,
                "staged depthcharge kernel differs from review",
            )?;
            // Even a transaction that does not trigger a boot-input hook needs a boot set
            // pointing to the new root. Reuse an existing post-hook result when present.
            if !boot.join("boot.json").is_file() {
                run_worker(
                    &target.path,
                    cache,
                    &inputs,
                    &[boot_management::STAGER, "post"],
                    &mut checkpoint,
                )?;
            }
            let boot_manifest = json::decode(
                &files::read(&boot.join("boot.json"), 8192, Some(0), true)?,
                8192,
            )?;
            require(
                boot_manifest["kernel_release"] == kernels["linux"],
                "staged boot manifest differs from the reviewed kernel",
            )?;
            kernels
        };
        subvolume::sync(root.as_fd())?;
        Ok::<_, Error>(kernels)
    })();
    let closed = target.close();
    closed?;
    let kernels = staged?;
    Ok(PreparedGeneration {
        _work: work,
        boot,
        name: name.to_owned(),
        root: observed_birth,
        kernels,
    })
}

struct PreparedGeneration {
    _work: tempfile::TempDir,
    boot: PathBuf,
    name: String,
    root: Value,
    kernels: Value,
}

impl PreparedGeneration {
    fn publish_depthcharge(
        &self,
        id: &str,
        guard: &Guard,
        lock: &files::Lock,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Value> {
        let generation = id
            .strip_prefix("api-")
            .ok_or_else(|| Error("depthcharge update job identity".into()))?;
        require(
            self.name == format!("enzimos-old-{id}"),
            "depthcharge root identity",
        )?;
        let mut mounted = MountedRoot::mount(guard, &self.name, &self.root)?;
        let result = boot_management::publisher(
            &[
                "publish",
                path(&mounted.path)?,
                &self.name,
                path(&self.boot)?,
            ],
            &mut || {
                authorize()?;
                lock.recheck()?;
                guard.recheck()
            },
        );
        let close = mounted.close();
        let publication = result?;
        if let Err(error) = close {
            eprintln!(
                "depthcharge update published; staging mount cleanup: {}",
                error.0
            );
        }
        require(
            publication["generation"] == generation
                && publication["status"] == "prepared-not-rebooted"
                && publication["reboot_requested"] == false
                && publication["activation"]["action"] == "restart",
            "unexpected depthcharge publication result",
        )?;
        Ok(publication)
    }

    fn publish(
        self,
        id: &str,
        guard: &Guard,
        lock: &files::Lock,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Value> {
        let name = &self.name;
        let mut checkpoint = || {
            authorize()?;
            lock.recheck()?;
            guard.recheck()
        };
        checkpoint()?;
        let bytes = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
        let live = update_plan::options(
            kernel_arguments::running(&bytes)?,
            text(&guard.configuration, "root_subvol")?,
        )?;
        let bound = generation_options(&live, name)?;
        let options =
            crate::secure_pcr::rotated_options(&bound, || crate::disk_unlock::tpm_enrolled(guard))?;
        if options != bound {
            eprintln!(
                "rolling update {id}: the new generation binds a rotated RSA 2048 TPM policy key"
            );
        }
        let options =
            kernel_arguments::bounded(crate::display_handoff::for_running_system(&options))?;
        checkpoint()?;
        let identity = value!({"path":name,"id":self.root["id"],"uuid":self.root["uuid"],
        "ownership":"not-established"});
        let mut top = TopMount::open(guard)?;
        let root_path = top.path().join(name);
        let root = files::directory_relative(top.directory()?, Path::new(name), Some(0))?;
        let stage = generation_stage::Stage::observe(
            &self.boot,
            id,
            &self.kernels,
            &options,
            &root,
            &root_path,
            &identity,
        )?;
        let published =
            generation_publish_runtime::publish_trial(&stage, id, lock, &mut checkpoint);
        drop(stage);
        drop(root);
        let closed = top.close();
        let published = published?;
        if let Err(error) = closed {
            eprintln!(
                "rolling update published; inspection mount cleanup: {}",
                error.0
            );
        }
        Ok(published)
    }
}

pub(crate) fn verify_installed(previous: &str, installed: &str, review: &Value) -> Result<()> {
    fn inventory(body: &str) -> std::collections::BTreeMap<&str, &str> {
        body.lines().filter_map(|row| row.split_once(' ')).collect()
    }

    let mut expected = inventory(previous);
    for row in json::array(&review["removals"])? {
        let name = text(row, "name")?;
        require(
            expected.remove(name) == Some(text(row, "version")?),
            "reviewed removal differs from the snapshot inventory",
        )?;
    }
    for row in json::array(&review["packages"])? {
        expected.insert(text(row, "name")?, text(row, "version")?);
    }
    require(
        inventory(installed) == expected,
        "installed rolling inventory differs from review",
    )
}

fn review_changed(id: &str, approved: &Value, fresh: &Value) -> Value {
    eprintln!(
        "rolling update {id}: updates changed since review, nothing installed; {}",
        rolling_update::review_difference(approved, fresh)
    );
    unchanged(id, "review-changed")
}

fn stage_failed(lock: &files::Lock, id: &str, error: Error) -> Result<Value> {
    if error.0 == "job-plan-changed" {
        eprintln!(
            "rolling update {id}: updates changed while they were prepared, nothing installed"
        );
        let _ = rolling_update::check_locked(lock, false);
        return Ok(unchanged(id, "review-changed"));
    }
    failed_before_publication(id, &error)
}

fn failed_before_publication(id: &str, error: &Error) -> Result<Value> {
    let message = enzimos_platform::diagnostic::bounded(&error.0);
    eprintln!("rolling update {id} stopped before publication: {message}");
    let source = rolling_update::source()?;
    rolling_update::write_status(
        &value!({"schema":1,"source":source.name(),"status":"failed",
        "message":message}),
    )?;
    Ok(
        value!({"generation":id,"status":"failed-no-change","message":message,"reboot_requested":false}),
    )
}

/// Run a full upgrade of a separate root under the authorized operation lease.
///
/// # Errors
/// Fails when the source or prepared package set changed or any stage fails.
pub fn apply(
    lock: &files::Lock,
    expected: &Value,
    id: &str,
    progress: &mut dyn FnMut(&str) -> Result<()>,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    crate::identity::safe_id(id)?;
    authorize()?;
    lock.recheck()?;
    if crate::boot_management::depthcharge()? {
        crate::live_update::runtime_repair::authority(&files::directory(Path::new("/"), Some(0))?)?;
    }
    let mut expected = expected.clone();
    expected["rolling_review"] = plan_review_binding(&expected)?;
    let current = review_for_job(lock)?;
    if current != expected {
        return Ok(review_changed(id, &expected, &current));
    }
    let management = boot_management::observe()?;
    if management == Management::Depthcharge {
        require(
            expected["source"] == "rolling",
            "depthcharge requires the reviewed rolling source",
        )?;
        require(
            id.strip_prefix("api-").is_some_and(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            }),
            "depthcharge update requires a Settings job identifier",
        )?;
        boot_management::publisher(&["preflight"], &mut || {
            authorize()?;
            lock.recheck()
        })?;
    }
    progress("capturing")?;
    // An earlier attempt that stopped part way blocks every transition. The
    // same administrator approval that installs updates discards it first.
    match crate::update_interruption::review_locked(lock) {
        Ok(Some(interrupted)) => {
            let discarded =
                crate::update_interruption::discard_locked(lock, &interrupted, authorize)?;
            eprintln!(
                "rolling update {id}: discarded interrupted update remainder {}",
                discarded.join(" ")
            );
        }
        Ok(None) => (),
        Err(error) => {
            eprintln!("rolling update {id}: {}", error.0);
            return failed_before_publication(
                id,
                &Error(crate::update_interruption::REVIEW_REQUIRED.into()),
            );
        }
    }
    let approved = status()?;
    let check = match Check::prepared(lock, false, None, None) {
        Ok(check) => check,
        Err(error) if management == Management::Depthcharge => {
            return stage_failed(lock, id, error);
        }
        Err(error) => {
            rolling_update::write_status(
                &value!({"schema":1,"source":expected["source"],"status":"failed",
                "message":enzimos_platform::diagnostic::bounded(&error.0)}),
            )?;
            return Err(error);
        }
    };
    rolling_update::write_status(&check.review)?;
    if expected["rolling_review"] != review_binding(&check.review)? {
        if management != Management::Depthcharge
            || expected["rolling_review"] != review_binding(&approved)?
            || !same_consent(&approved, &check.review)
        {
            return Ok(review_changed(id, &approved, &check.review));
        }
        eprintln!("rolling update {id}: repositories changed since review; applying the re-check");
    }
    if check.review["status"] == "postponed" {
        return Ok(unchanged(id, "postponed"));
    }
    if check.review["status"] == "up-to-date" {
        return Ok(unchanged(id, "up-to-date-no-new-generation"));
    }
    if management == Management::Existing
        && let Some(request) = id.strip_prefix("api-")
    {
        let _own = crate::boot_backend_references::OwnUpdate::enter(request)?;
        crate::generation_retention::before_update_locked(lock, authorize);
    }
    // The other transition journals only concern EFI generations.
    let observed = if management == Management::Depthcharge {
        Guard::observe().map(|guard| (guard, None))
    } else {
        Snapshot::online().and_then(|snapshot| Ok((Guard::observe()?, Some(snapshot))))
    };
    let (guard, snapshot) = match &observed {
        Ok((guard, snapshot)) => (guard, snapshot),
        Err(error) => return failed_before_publication(id, error),
    };
    // Only a completed stage can reach publication. It adds entries without
    // rebinding the original root, so the original entry stays available.
    if management == Management::Depthcharge {
        eprintln!(
            "depthcharge update: skip EFI boot volume, loader entries and recovery publication"
        );
    } else {
        let volume = Volume::observe()?;
        volume.writable()?;
        if let Err(error) = crate::rolling_boot::predecessor(
            text(&guard.configuration, "root_subvol")?,
            &volume,
            &root_rebind_boot::texts(&volume)?,
        ) {
            return failed_before_publication(id, &error);
        }
        let catalog = catalog::Transaction::begin()?;
        if json::object(&catalog.data["generations"])?.len() + 2
            > crate::update_resources::BOOT_GENERATIONS
        {
            // Nothing has changed yet. Settings explains this code; the daily
            // retention retires older generations once nothing protects them.
            catalog.recheck()?;
            return failed_before_publication(id, &Error(BOOT_GENERATIONS_FULL.into()));
        }
        root_rebind_boot::generations(&volume, &catalog.data)?;
        catalog.recheck()?;
        drop(catalog);
    }
    let cache = open_cache()?;
    let kernels = match download(&check, cache.path(), management) {
        Ok(kernels) => kernels,
        Err(error)
            if management == Management::Existing
                && crate::newer_keys::take(&check, lock, &error) =>
        {
            return match crate::newer_keys::again(&error, rolling_update::check_locked(lock, false))
            {
                Ok(fresh) => Ok(review_changed(id, &check.review, &fresh)),
                Err(error) => failed_before_publication(id, &error),
            };
        }
        Err(error) => return stage_failed(lock, id, error),
    };
    authorize()?;
    lock.recheck()?;
    guard.recheck()?;
    if let Some(snapshot) = snapshot {
        snapshot.recheck()?;
    }
    require(
        json::sha256(rolling_update::inventory()?.as_bytes()) == check.review["inventory_sha256"],
        "installed inventory changed while downloading the rolling transaction",
    )?;
    let staged = match prepare_generation(
        id,
        guard,
        &check,
        cache.path(),
        &kernels,
        lock,
        authorize,
        progress,
    ) {
        Ok(stage) => stage,
        Err(error) => return stage_failed(lock, id, error),
    };
    progress("finishing")?;
    authorize()?;
    lock.recheck()?;
    require(
        json::sha256(rolling_update::inventory()?.as_bytes()) == check.review["inventory_sha256"],
        "installed package inventory changed before rolling publication",
    )?;
    require(
        boot_management::observe()? == management,
        "boot management capability changed",
    )?;
    let publication = if management == Management::Depthcharge {
        staged.publish_depthcharge(id, guard, lock, authorize)?
    } else {
        retain_predecessor(
            id,
            guard,
            &check.review["inventory_sha256"],
            Some(&staged.boot),
            lock,
            authorize,
        )?;
        staged.publish(id, guard, lock, authorize)?
    };
    if management == Management::Depthcharge && check.review["runtime_repair"].is_array() {
        rolling_update::write_status(
            &value!({"schema":1,"source":expected["source"],"status":"installed"}),
        )?;
    }
    let receipt = value!({"schema":1,"source":expected["source"],"runtime_repair":check.review["runtime_repair"].is_array(),"generation":id,"boot_id":expected["boot_id"],
        "status":publication["status"]});
    files::atomic_relative_retained(
        guard.control(),
        Path::new(RESULT),
        &json::canonical(&receipt)?,
        0o600,
        Some(0),
        true,
        8192,
    )?;
    if management == Management::Depthcharge {
        let published = format!("enzimos-old-{id}");
        match crate::update_interruption::drop_unused_copies(lock, &published, authorize) {
            Ok(dropped) if dropped.is_empty() => (),
            Ok(dropped) => eprintln!(
                "rolling update {id}: removed unused copies {}",
                dropped.join(" ")
            ),
            Err(error) => eprintln!("rolling update {id}: unused copies kept: {}", error.0),
        }
    }
    Ok(
        value!({"generation":id,"status":publication["status"],"reboot_requested":false,
        "installed_qualification":false}),
    )
}

/// Options for a new generation `name` from the running ones: reboot ten
/// seconds after a panic and bind the new root. Whole parameters change; every
/// other byte is kept.
fn generation_options(live: &str, name: &str) -> Result<String> {
    let with_panic_reboot = kernel_arguments::append(
        &kernel_arguments::edit(live, |argument| {
            if matches!(argument.key(), Some("panic" | "initrd")) {
                kernel_arguments::Edit::Drop
            } else {
                kernel_arguments::Edit::Keep
            }
        }),
        "panic=10",
    )?;
    boot_options::root_options(&with_panic_reboot, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bootable_kernels_enter_the_reviewed_boot_set() {
        for management in [Management::Existing, Management::Depthcharge] {
            let boot: Vec<_> = ["linux", "linux-lts", "linux-firmware"]
                .into_iter()
                .filter(|name| boot_kernel(management, name))
                .collect();
            if management == Management::Existing {
                assert_eq!(boot, ["linux", "linux-lts"]);
            } else {
                assert_eq!(boot, ["linux"]);
            }
        }
    }

    #[test]
    fn a_receipt_counts_only_while_its_trial_is_published() {
        let complete = value!({"phase":"complete","rolling_trial":true});
        assert!(still_prepared(Some(&complete)));
        assert!(!still_prepared(None));
        for (field, invalid) in [("phase", value!("intent")), ("rolling_trial", value!(null))] {
            let mut changed = complete.clone();
            changed[field] = invalid;
            assert!(!still_prepared(Some(&changed)));
        }
    }

    #[test]
    fn a_depthcharge_receipt_counts_only_while_its_slot_is_armed() {
        let armed = value!({"activation":{"action":"restart","reasons":["boot-files"]},
            "generation":"0123"});
        assert!(depthcharge_armed(&armed, "api-0123"));
        assert!(!depthcharge_armed(&armed, "api-4567"));
        assert!(!depthcharge_armed(&armed, "0123"));
        let disarmed = value!({"activation":null,"generation":null});
        assert!(!depthcharge_armed(&disarmed, "api-0123"));
    }

    #[test]
    fn newer_arch_packages_keep_the_approval() {
        let approved = value!({"status":"available","download_bytes":0,"keyring_sha256":"k",
            "databases":{"core":"a","enzimos-lapis":"b"},"signatures":{"enzimos-lapis":"c"},
            "packages":[{"name":"linux","version":"1-1"}],
            "removals":[{"name":"old","version":"1-1"}],"held":[]});
        let mut fresh = approved.clone();
        fresh["databases"]["core"] = value!("newer");
        fresh["packages"][0]["version"] = value!("1-2");
        fresh["removals"] = value!([]);
        assert!(same_consent(&approved, &fresh));
        for (path, changed) in [
            ("/databases/enzimos-lapis", value!("newer")),
            ("/signatures/enzimos-lapis", value!("newer")),
            ("/status", value!("metered")),
            ("/keyring_sha256", value!("newer")),
            ("/removals", value!([{"name":"other","version":"1-1"}])),
            ("/held", value!(["linux"])),
        ] {
            let mut next = fresh.clone();
            *next.pointer_mut(path).unwrap() = changed;
            assert!(!same_consent(&approved, &next), "{path}");
        }
    }

    #[test]
    fn settings_review_binds_removals_across_refreshes() {
        let mut review = value!({"packages":[],"removals":[{"name":"old","version":"1-1"}]});
        let digest = review_digest(&review).unwrap();
        review["checked_at"] = value!(123);
        assert_eq!(review_digest(&review).unwrap(), digest);
        review["removals"][0]["version"] = value!("1-2");
        assert_ne!(review_digest(&review).unwrap(), digest);
    }

    #[test]
    fn verifies_the_complete_inventory_after_replacements() {
        let before = "old 1-1\nunchanged 9-2\nupgrade 1-1";
        let review = value!({
            "packages": [
                {"name":"new","version":"2-1"},
                {"name":"upgrade","version":"3-1"},
            ],
            "removals": [{"name":"old","version":"1-1"}],
        });
        assert!(verify_installed(before, "new 2-1\nunchanged 9-2\nupgrade 3-1", &review).is_ok());
        assert!(verify_installed(before, "new 2-1\nold 1-1\nupgrade 3-1", &review).is_err());
        assert!(verify_installed(before, "new 2-1\nupgrade 3-1", &review).is_err());
        assert!(
            verify_installed(
                before,
                "new 2-1\nold 1-1\nunchanged 9-2\nupgrade 3-1",
                &review
            )
            .is_err()
        );
    }

    #[test]
    fn new_generation_options_keep_quoted_owner_values_and_spacing() {
        use crate::display_handoff::{OPTION, options};
        let owner = format!(r#"audit="keep  panic=20 initrd=literal {OPTION} text""#);
        let running = format!(
            "root=x rootflags=subvol=enzimos-root  {owner}\tquiet initrd=/a panic=30 enzimos.generation=g1\n"
        );
        let live = update_plan::options(
            kernel_arguments::running(running.as_bytes()).unwrap(),
            "enzimos-root",
        )
        .unwrap();
        assert_eq!(
            live,
            format!("root=x rootflags=subvol=enzimos-root  {owner}\tquiet initrd=/a panic=30")
        );
        let bound = generation_options(&live, "enzimos-new").unwrap();
        assert_eq!(
            bound,
            format!("root=x rootflags=subvol=enzimos-new  {owner}\tquiet panic=10")
        );
        assert_eq!(options(&bound, false), bound);
        assert_eq!(options(&bound, true), format!("{bound} {OPTION}"));
        assert_eq!(options(&options(&bound, true), false), bound);
        let open = "root=x rootflags=subvol=enzimos-root audit=\"open";
        assert!(generation_options(open, "enzimos-new").is_err());
    }

    #[test]
    fn generations_that_would_be_truncated_are_refused() {
        use crate::display_handoff::{OPTION, options};
        let base = "root=x rootflags=subvol=enzimos-root ";
        let fits = format!(
            "{base}{}",
            "a".repeat(kernel_arguments::ENTRY_LIMIT - base.len() - " panic=10".len() - 1)
        );
        let bound = generation_options(&fits, "enzimos-new").unwrap();
        assert!(bound.len() <= kernel_arguments::ENTRY_LIMIT);
        assert_eq!(options(&bound, true), bound, "no room for {OPTION}");
        assert!(generation_options(&fits, "enzimos-root-with-a-longer-name").is_err());
        assert!(generation_options(&format!("{fits}aa"), "enzimos-new").is_err());
    }
}
