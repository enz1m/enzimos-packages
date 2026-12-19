// SPDX-License-Identifier: MIT
//! Allowlisted local inference package changes through managed libalpm.
use crate::{live_update, operation, rolling_update, subvolume};
use enzimos_platform::{
    Error, Result,
    ai_components::{COMPONENTS, Component, detect},
    alpm_sections, files, json, process, require,
};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    fs,
    os::fd::AsFd,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const FIRST_BOOT: &str = "/etc/enzimos/ai-components-first-boot.json";
const FIRST_BOOT_STATE: &str = "/var/lib/enzimos-control/ai-components-first-boot.json";
const DEPTHCHARGE_COMMIT: &str = "/var/lib/enzimos-control/depthcharge-ai-commit.json";
const DEPTHCHARGE_SNAPSHOTS: &str = "/var/lib/enzimos-control/depthcharge-ai-snapshots";
const ORIGINS: &str = "/var/lib/enzimos/ai-components.json";
const OWNED: &str = "/var/lib/enzimos/ai-component-dependencies.json";
pub(crate) const ACTIVE: &str = "/run/enzimos/ai-component-active.json";
const LIMIT: usize = 2 * 1024 * 1024;

fn optional(path: &str) -> Result<Value> {
    let path = Path::new(path);
    let parent = path.parent().expect("fixed path has a parent");
    if fs::symlink_metadata(parent).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(Value::Null);
    }
    let Some(file) = files::optional_relative(
        &files::directory(parent, Some(0))?,
        Path::new(path.file_name().expect("fixed path has a name")),
    )?
    else {
        return Ok(Value::Null);
    };
    json::decode(&files::read_file(&file, LIMIT, Some(0), false)?, LIMIT)
}

pub(crate) fn active_review() -> Result<Value> {
    optional(ACTIVE)
}

fn first_boot_record(record: Value, request: &Value) -> Result<Value> {
    if !record.is_null() {
        json::fields(&record, "schema pending")?;
        require(record["schema"] == 1, "invalid AI setup record")?;
        let pending = record["pending"]
            .as_object()
            .ok_or_else(|| Error("invalid AI setup entries".into()))?;
        for (name, state) in pending {
            component(name)?;
            require(
                matches!(state.as_str(), Some("pending" | "failed")),
                "invalid AI setup state",
            )?;
        }
        return Ok(record);
    }
    let mut pending = BTreeMap::new();
    if !request.is_null() {
        for name in json::array(request)? {
            pending.insert(component(json::string(name)?)?.package, "pending");
        }
    }
    Ok(value!({"schema":1,"pending":pending}))
}

fn write_first_boot(record: &Value) -> Result<()> {
    files::atomic(
        Path::new(FIRST_BOOT_STATE),
        &json::canonical(record)?,
        0o600,
        Some(0),
        true,
    )
}

fn pending_setup() -> Result<Value> {
    first_boot_record(optional(FIRST_BOOT_STATE)?, &optional(FIRST_BOOT)?)
}

fn import_first_boot() -> Result<Value> {
    let saved = optional(FIRST_BOOT_STATE)?;
    let record = first_boot_record(saved.clone(), &optional(FIRST_BOOT)?)?;
    if saved.is_null() {
        write_first_boot(&record)?;
    }
    // A restore point can carry the old marker. The control record takes precedence.
    match fs::remove_file(FIRST_BOOT) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(record)
}

fn advance_setup(record: &mut Value, package: &str, satisfied: bool) {
    if let Some(pending) = record["pending"].as_object_mut()
        && let Some(state) = pending.get_mut(package)
    {
        if satisfied {
            pending.remove(package);
        } else {
            *state = value!("failed");
        }
    }
}

fn installed() -> Result<BTreeMap<String, String>> {
    let rows = operation::query(
        "/usr/bin/pacman",
        &["-Q"],
        Duration::from_secs(5),
        LIMIT,
        &[0],
    )?;
    std::str::from_utf8(&rows)
        .map_err(|error| Error(error.to_string()))?
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| {
            COMPONENTS
                .iter()
                .any(|component| component.package == *name)
        })
        .map(|(name, version)| Ok((name.into(), version.into())))
        .collect()
}

/// Whether `name` is an AI acceleration component package.
pub fn ai_package(name: &str) -> bool {
    COMPONENTS.iter().any(|component| component.package == name)
}

/// Whether `name` is an optional package that Settings installs by itself (AI, driver or
/// private network provider).
pub fn optional_package(name: &str) -> bool {
    ai_package(name)
        || enzimos_platform::hardware_drivers::known(name)
        || enzimos_platform::mesh_providers::known(name)
}

/// Whether an optional package may be installed on this boot: it serves hardware present now,
/// or it is a private network provider, which every computer may install.
pub fn optional_detected(name: &str) -> bool {
    detect().iter().any(|component| component.package == name)
        || enzimos_platform::hardware_drivers::detected(name)
        || enzimos_platform::mesh_providers::known(name)
}

/// The allowlisted optional package catalogs that share this transaction.
#[derive(Clone, Copy)]
pub(crate) enum Catalog {
    Ai,
    Driver,
    Mesh,
}

impl Catalog {
    fn origins(self) -> &'static str {
        match self {
            Self::Ai => ORIGINS,
            Self::Driver => crate::hardware_drivers::ORIGINS,
            Self::Mesh => crate::mesh_providers::ORIGINS,
        }
    }

    fn current(self, selection: &Value) -> Result<Value> {
        match self {
            Self::Ai => selection_state(selection),
            Self::Driver => crate::hardware_drivers::selection_state(selection),
            Self::Mesh => crate::mesh_providers::selection_state(selection),
        }
    }

    fn detected(self, package: &str) -> bool {
        match self {
            Self::Ai => detect().iter().any(|row| row.package == package),
            Self::Driver => enzimos_platform::hardware_drivers::detected(package),
            // A removed provider is simply absent; nothing offers it again on its own.
            Self::Mesh => false,
        }
    }

    /// The package the transaction names, and the further packages it adds or removes with
    /// it: further prebuilt modules and kernel headers for a driver.
    fn target(self, selection: &Value, current: &Value) -> Result<(String, Vec<String>)> {
        match self {
            Self::Ai | Self::Mesh => {
                Ok((json::string(&selection["package"])?.to_owned(), Vec::new()))
            }
            Self::Driver => crate::hardware_drivers::target(selection, current),
        }
    }
}

pub(crate) fn installed_version(package: &str) -> Result<Option<String>> {
    let rows = operation::query(
        "/usr/bin/pacman",
        &["-Q", "--", package],
        Duration::from_secs(5),
        LIMIT,
        &[0, 1],
    )?;
    Ok(std::str::from_utf8(&rows)
        .map_err(|error| Error(error.to_string()))?
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(name, _)| *name == package)
        .map(|(_, version)| version.to_owned()))
}

pub(crate) fn optional_record(path: &str) -> Result<Value> {
    optional(path)
}

pub(crate) fn enabled() -> Result<bool> {
    Ok(live_update::managed()?
        && !live_update::adoption_retry_needed()?
        && !crate::storage_runtime::live_preview())
}

fn depthcharge_ai_mode() -> Result<bool> {
    Ok(!live_update::managed()?
        && crate::boot_management::depthcharge()?
        && !crate::storage_runtime::live_preview())
}

/// Whether AI acceleration component transactions are available on this boot.
///
/// # Errors
///
/// Fails if the update or boot-management mode cannot be read.
pub fn ai_enabled() -> Result<bool> {
    Ok(enabled()? || depthcharge_ai_mode()?)
}

fn catalog_allowed(catalog: Catalog, managed_enabled: bool, depthcharge_ai: bool) -> Result<()> {
    if managed_enabled {
        return Ok(());
    }
    require(
        matches!(catalog, Catalog::Ai) && depthcharge_ai,
        "operation-unavailable",
    )
}

fn depthcharge_ledger_clear(ledger: &Value) -> Result<()> {
    if !ledger.is_null() && ledger["phase"] != "complete" {
        return Err(Error("ai-component-repair-required".into()));
    }
    Ok(())
}

fn depthcharge_board_idle(published: &Value) -> Result<()> {
    require(
        published["activation"]["action"] != "restart",
        operation::BUSY,
    )
}

fn depthcharge_inputs_match(
    plan: &Value,
    inventory_sha256: &str,
    config_sha256: &str,
    keyring_sha256: &str,
) -> Result<()> {
    let inputs = &plan["inputs"];
    require(
        inputs["inventory_sha256"] == inventory_sha256
            && inputs["config_sha256"] == config_sha256
            && inputs["keyring_sha256"] == keyring_sha256,
        "job-plan-changed",
    )
}

/// Record that a Depthcharge AI transaction is entering `alpm_trans_commit`.
///
/// # Errors
///
/// Fails if the durable commit ledger is missing or cannot be updated.
pub fn mark_depthcharge_commit_entered() -> Result<()> {
    let mut ledger = optional(DEPTHCHARGE_COMMIT)?;
    require(
        ledger["phase"] == "preparing",
        "depthcharge AI commit ledger missing before write",
    )?;
    ledger["phase"] = value!("commit-entered");
    files::atomic(
        Path::new(DEPTHCHARGE_COMMIT),
        &json::canonical(&ledger)?,
        0o600,
        Some(0),
        true,
    )
}

fn depthcharge_outcome(
    commit_entered: bool,
    commit_ok: bool,
    expected_present: bool,
    actual_present: bool,
) -> &'static str {
    if commit_ok && expected_present == actual_present {
        "complete"
    } else if !commit_ok && !commit_entered {
        "prewrite-failed"
    } else {
        "partial-failure"
    }
}

fn create_depthcharge_snapshot() -> Result<(String, Value)> {
    let dir = files::ensure_directory(Path::new(DEPTHCHARGE_SNAPSHOTS), 0o700, 0)?;
    let root = files::directory(Path::new("/"), Some(0))?;
    let root_identity = subvolume::containing_identity(root.as_fd())?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("system clock precedes Unix epoch".into()))?
        .as_secs();
    let nonce = files::read_kernel(Path::new("/proc/sys/kernel/random/uuid"), 64)?;
    let nonce = std::str::from_utf8(&nonce)
        .map_err(|_| Error("restore snapshot ID encoding".into()))?
        .trim();
    crate::identity::uuid(nonce)?;
    let point = format!("pre-ai-{timestamp}-{nonce}");
    subvolume::snapshot(dir.as_fd(), root.as_fd(), &point, true)?;
    subvolume::sync(dir.as_fd())?;
    let saved = files::directory_relative(&dir, Path::new(&point), Some(0))?;
    let (observed, readonly) = subvolume::observe(saved.as_fd(), &point)?;
    require(
        readonly
            && subvolume::containing_identity(saved.as_fd())?["parent_uuid"]
                == root_identity["uuid"],
        "AI restore snapshot differs from the verified live root",
    )?;
    Ok((point, observed))
}

fn remove_depthcharge_snapshot(name: &str, expected: &Value) {
    if let Ok(dir) = files::directory(Path::new(DEPTHCHARGE_SNAPSHOTS), Some(0))
        && let Ok(saved) = files::directory_relative(&dir, Path::new(name), Some(0))
    {
        let _ = subvolume::destroy_readonly_original(dir.as_fd(), saved.as_fd(), expected);
    }
}

fn prune_depthcharge_snapshots(keep: &str) {
    let Ok(dir) = files::directory(Path::new(DEPTHCHARGE_SNAPSHOTS), Some(0)) else {
        return;
    };
    let Ok(entries) = files::directory_names(&dir, 64) else {
        return;
    };
    for entry in entries {
        let Some(name) = entry.to_str() else {
            continue;
        };
        if name == keep || !name.starts_with("pre-ai-") {
            continue;
        }
        if let Ok(saved) = files::directory_relative(&dir, Path::new(name), Some(0))
            && let Ok((observed, true)) = subvolume::observe(saved.as_fd(), name)
        {
            let _ = subvolume::destroy_readonly_original(dir.as_fd(), saved.as_fd(), &observed);
        }
    }
}

/// Describe detected units, installed components and their recorded origins.
///
/// # Errors
///
/// Fails if the installed package state or update mode cannot be read.
pub fn status() -> Result<Value> {
    let detected = detect();
    let installed = installed()?;
    let origins = optional(ORIGINS)?;
    let pending = pending_setup()?;
    let rows = COMPONENTS
        .into_iter()
        .filter_map(|component| {
            let present = detected.contains(&component);
            let version = installed.get(component.package);
            (present || version.is_some()).then(|| {
                let shared = COMPONENTS[0];
                let installed_mib = if component != shared && installed.contains_key(shared.package) {
                    component.installed_mib - shared.installed_mib
                } else {
                    component.installed_mib
                };
                value!({"package":component.package,"unit":component.unit,
                    "installed_mib":installed_mib,"detected":present,"version":version,
                    "origin":version.and_then(|_| origins.get(component.package)),
                    "automatic":pending["pending"][component.package],
                    "driver_ready":(component.unit == "npu").then(enzimos_platform::ai_components::npu_driver_ready),
                    "dismissed":origins[component.package] == "user-removed",
                    "removable":version.is_some()
                        && (component.unit != "cpu" || installed.len() == 1)})
            })
        })
        .collect::<Vec<_>>();
    Ok(value!({"schema":1,"available":ai_enabled()?,"components":rows}))
}

fn component(package: &str) -> Result<Component> {
    COMPONENTS
        .into_iter()
        .find(|row| row.package == package)
        .ok_or_else(|| Error("job-plan-invalid".into()))
}

fn selection_state(selection: &Value) -> Result<Value> {
    let package = component(json::string(&selection["package"])?)?.package;
    let snapshot = status()?;
    require(snapshot["available"] == true, "operation-unavailable")?;
    let row = snapshot["components"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["package"] == package))
        .ok_or_else(|| Error("operation-unavailable".into()))?;
    require(
        match selection["change"].as_str() {
            Some("install") => row["detected"] == true && row["version"].is_null(),
            Some("remove") => row["removable"] == true,
            _ => false,
        },
        "job-plan-changed",
    )?;
    Ok(row.clone())
}

pub(crate) fn lock() -> Result<files::Lock> {
    let directory = Path::new("/run/enzimos");
    files::ensure_directory(directory, 0o700, 0)?;
    files::Lock::try_acquire(&directory.join("ai-components.lock"), 0)?
        .ok_or_else(|| Error(operation::BUSY.into()))
}

fn path_string(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error("AI package workspace path encoding".into()))
}

/// The identity of an installed package this transaction pulled in: a dependency, or an
/// `explicit` extra the request named (kernel headers for a driver).
fn dependency_identity(
    db: &Path,
    name: &str,
    version: &str,
    explicit: bool,
) -> Result<Option<String>> {
    require(
        !name.contains('/') && !version.contains('/'),
        "invalid dependency package identity",
    )?;
    let db = files::directory(db, Some(0))?;
    let member = format!("{name}-{version}");
    let Some(package) = files::optional_directory_relative(&db, Path::new(&member), Some(0))?
    else {
        return Ok(None);
    };
    let Some(desc) = files::optional_relative(&package, Path::new("desc"))? else {
        return Ok(None);
    };
    desc_identity(
        &files::read_file(&desc, LIMIT, Some(0), false)?,
        name,
        version,
        explicit,
    )
}

/// The identity of a local database `desc` record when it installs `name` as a dependency,
/// or as an `explicit` package. pacman writes no `%REASON%` for explicit packages.
fn desc_identity(
    bytes: &[u8],
    name: &str,
    version: &str,
    explicit: bool,
) -> Result<Option<String>> {
    let fields = alpm_sections::parse(bytes)?;
    require(
        fields.get("%NAME%").is_some_and(|row| row == &[name])
            && fields.get("%VERSION%").is_some_and(|row| row == &[version]),
        "installed dependency identity changed",
    )?;
    let dependency = fields.get("%REASON%").is_some_and(|row| row == &["1"]);
    Ok((explicit || dependency).then(|| json::sha256(bytes)))
}

fn owned_dependencies(db: &Path, recorded: &Value) -> Result<Value> {
    let mut owned = serde_json::Map::new();
    if let Some(recorded) = recorded.as_object() {
        for (name, row) in recorded {
            let version = json::string(&row["version"])?;
            // Recorded identities cover the whole record, so the reason is already part of them.
            if let Some(digest) = dependency_identity(db, name, version, true)?
                && row["identity"] == digest
            {
                owned.insert(name.clone(), value!(digest));
            }
        }
    }
    Ok(Value::Object(owned))
}

fn resolve(selection: &Value, catalog: Catalog) -> Result<(rolling_update::Check, Value)> {
    catalog_allowed(catalog, enabled()?, depthcharge_ai_mode()?)?;
    let current = catalog.current(selection)?;
    let action = json::string(&selection["change"])?;
    let (package, extras) = catalog.target(selection, &current)?;
    let adding = action != "remove";
    drop(operation::lock().map_err(|error| {
        if error.0 == operation::BUSY {
            error
        } else {
            Error("ai-component-repair-required".into())
        }
    })?);
    let check = rolling_update::Check::ai_component(adding).map_err(|error| {
        eprintln!(
            "optional component repository check: {}",
            crate::diagnostic::bounded(&error.0)
        );
        Error("ai-component-repository-unavailable".into())
    })?;
    let db = check.db.join("local");
    let owned = if action == "remove" {
        owned_dependencies(&db, &optional(OWNED)?)?
    } else {
        Value::Null
    };
    let request = check.db.join("component-request.json");
    fs::write(
        &request,
        json::canonical(
            &value!({"package":package,"change":action,"owned":owned,"extras":extras}),
        )?,
    )?;
    let output = process::run(
        rolling_update::TRANSACTION,
        &[
            "ai-resolve",
            path_string(&check.configuration)?,
            path_string(&check.db)?,
            path_string(&check.gpg)?,
            path_string(&request)?,
        ],
        &[],
        Duration::from_secs(30),
        LIMIT,
    )?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        for code in [
            "ai-update-required",
            "ai-component-unpublished",
            "job-plan-changed",
        ] {
            if detail.contains(code) {
                return Err(Error(code.into()));
            }
        }
        return Err(Error(process::refusal("AI package resolution", &output)));
    }
    let effects = json::decode(&output.stdout, LIMIT)?;
    let packages = json::array(&effects["packages"])?;
    let removals = json::array(&effects["removals"])?;
    require(
        packages.len() + removals.len() <= 24,
        "AI component package plan is too large",
    )?;
    let mut review = value!({
        "package":package,"change":action,"component":reviewed_state(&current),
        "inputs":check.review,"packages":packages,"removals":removals
    });
    if !extras.is_empty() {
        review["extras"] = value!(extras);
    }
    require(
        json::canonical(&review)?.len() <= 6000,
        "AI component review exceeds the job record bound",
    )?;
    if adding {
        live_update::component_trust(&review["inputs"]).map_err(|error| {
            eprintln!(
                "optional component trust: {}",
                crate::diagnostic::bounded(&error.0)
            );
            Error("ai-component-trust-refused".into())
        })?;
    }
    Ok((check, review))
}

fn reviewed_state(row: &Value) -> Value {
    let mut state = value!({"detected":row["detected"],"version":row["version"]});
    if !row["plan"].is_null() {
        state["plan"] = row["plan"].clone();
    }
    state
}

/// Resolve the exact changes using disposable package databases.
///
/// # Errors
/// Fails when the package is unavailable, the repository cannot be trusted, or the state has changed.
pub fn observation(selection: &Value) -> Result<Value> {
    Ok(resolve(selection, Catalog::Ai)?.1)
}

pub(crate) fn observation_in(selection: &Value, catalog: Catalog) -> Result<Value> {
    Ok(resolve(selection, catalog)?.1)
}

/// Recheck package state without downloading repositories during consent polling.
///
/// # Errors
/// Refuses a changed inventory, hardware, or selected package.
pub fn recheck(selection: &Value, review: &Value) -> Result<()> {
    recheck_in(selection, review, Catalog::Ai)
}

pub(crate) fn recheck_in(selection: &Value, review: &Value, catalog: Catalog) -> Result<()> {
    let current = catalog.current(selection)?;
    let (package, extras) = catalog.target(selection, &current)?;
    require(
        review["component"] == reviewed_state(&current)
            && review["package"] == package
            && review["extras"]
                .as_array()
                .map_or(extras.is_empty(), |rows| {
                    rows.iter()
                        .map(Value::as_str)
                        .eq(extras.iter().map(|e| Some(e.as_str())))
                })
            && review["change"] == selection["change"]
            && review["inputs"]["inventory_sha256"]
                == json::sha256(rolling_update::inventory()?.as_bytes()),
        "job-plan-changed",
    )
}

fn commit_refusal(detail: &str) -> &'static str {
    for code in ["ai-update-required", "job-plan-changed", operation::BUSY] {
        if detail.contains(code) {
            return code;
        }
    }
    if detail.contains("differs from the admitted TUF artifact")
        || detail.contains("repository bytes differ from the review")
        || detail.contains("transaction effects differ from the approved packages")
    {
        return "ai-component-trust-refused";
    }
    "failed"
}

fn install_or_remove(selection: &Value, expected: Option<&Value>, origin: &str) -> Result<()> {
    transact(selection, expected, origin, Catalog::Ai)
}

pub(crate) fn transact(
    selection: &Value,
    expected: Option<&Value>,
    origin: &str,
    catalog: Catalog,
) -> Result<()> {
    let (check, plan) = resolve(selection, catalog)?;
    require(
        expected.is_none_or(|review| review == &plan),
        "job-plan-changed",
    )?;
    let package = json::string(&plan["package"])?;
    let installing = plan["change"] == "install";
    let adding = plan["change"] != "remove";
    if adding {
        let review = check.db.join("component-review.json");
        fs::write(&review, json::canonical(&plan)?)?;
        let download = process::run(
            rolling_update::TRANSACTION,
            &[
                "ai-download",
                path_string(&check.configuration)?,
                path_string(&check.db)?,
                path_string(&check.gpg)?,
                path_string(&review)?,
            ],
            &[],
            Duration::from_secs(600),
            LIMIT,
        )?;
        if !download.status.success() {
            let detail = String::from_utf8_lossy(&download.stderr);
            eprintln!(
                "optional component download: {}",
                crate::diagnostic::bounded(&detail)
            );
            let code = if detail.contains("PGP")
                || detail.contains("signature")
                || detail.contains("corrupted package")
            {
                "ai-component-trust-refused"
            } else {
                "ai-component-repository-unavailable"
            };
            return Err(Error(code.into()));
        }
    }
    let active = json::canonical(&value!({"plan":plan,"sync":check.db.join("sync")}))?;
    let digest = json::sha256(&active);
    let depthcharge_ai = depthcharge_ai_mode()?;
    if depthcharge_ai {
        require(matches!(catalog, Catalog::Ai) && ai_package(package), "operation-unavailable")?;
        require(plan["extras"].is_null(), "job-plan-invalid")?;
        let _op_lock = operation::lock()?;
        depthcharge_ledger_clear(&optional(DEPTHCHARGE_COMMIT)?)?;
        let published = crate::boot_management::publisher(&["status"], &mut || Ok(()))?;
        depthcharge_board_idle(&published)?;
        let current_inventory_sha = json::sha256(rolling_update::inventory()?.as_bytes());
        let (current_config, _) = rolling_update::config()?;
        let current_keyring_sha = rolling_update::keyring(Path::new("/etc/pacman.d/gnupg"), None)?;
        depthcharge_inputs_match(
            &plan,
            &current_inventory_sha,
            &json::sha256(&current_config),
            &current_keyring_sha,
        )?;
        if adding {
            live_update::verify_component_sync(&check.db.join("sync"), &plan["inputs"])?;
        }
        let (snapshot, snapshot_identity) = create_depthcharge_snapshot()?;
        let mut ledger = value!({
            "schema": 1,
            "phase": "preparing",
            "boot_id": operation::boot_id()?,
            "package": package,
            "change": plan["change"],
            "review_sha256": digest,
            "inventory_sha256": current_inventory_sha,
            "snapshot": snapshot,
            "snapshot_identity": snapshot_identity,
        });
        files::atomic(
            Path::new(DEPTHCHARGE_COMMIT),
            &json::canonical(&ledger)?,
            0o600,
            Some(0),
            true,
        )?;
        files::atomic(Path::new(ACTIVE), &active, 0o600, Some(0), true)?;
        let output = process::run(
            rolling_update::TRANSACTION,
            &["ai-component", path_string(&check.configuration)?, ACTIVE],
            &[],
            Duration::from_secs(900),
            LIMIT,
        );
        let _ = fs::remove_file(ACTIVE);
        let error = match output {
            Ok(output) if output.status.success() => None,
            Ok(output) => Some(String::from_utf8_lossy(&output.stderr).into_owned()),
            Err(error) => Some(error.0),
        };
        let commit_entered = optional(DEPTHCHARGE_COMMIT)?
            .get("phase")
            .and_then(Value::as_str)
            != Some("preparing");
        let actual_present = installed_version(package)?.is_some();
        match depthcharge_outcome(commit_entered, error.is_none(), adding, actual_present) {
            "complete" => {
                let _ = fs::remove_file(DEPTHCHARGE_COMMIT);
                prune_depthcharge_snapshots(&snapshot);
            }
            "prewrite-failed" => {
                let _ = fs::remove_file(DEPTHCHARGE_COMMIT);
                remove_depthcharge_snapshot(&snapshot, &snapshot_identity);
                let detail = error.unwrap_or_default();
                eprintln!(
                    "optional component commit: {}",
                    crate::diagnostic::bounded(&detail)
                );
                return Err(Error(commit_refusal(&detail).into()));
            }
            _ => {
                ledger["phase"] = value!("partial-failure");
                let _ = files::atomic(
                    Path::new(DEPTHCHARGE_COMMIT),
                    &json::canonical(&ledger)?,
                    0o600,
                    Some(0),
                    true,
                );
                if let Some(detail) = error {
                    eprintln!(
                        "optional component partial commit: {}",
                        crate::diagnostic::bounded(&detail)
                    );
                }
                return Err(Error("repair-required".into()));
            }
        }
    } else {
        files::atomic(Path::new(ACTIVE), &active, 0o600, Some(0), true)?;
        let output = process::run(
            rolling_update::TRANSACTION,
            &["ai-component", path_string(&check.configuration)?, ACTIVE],
            &[],
            Duration::from_secs(900),
            LIMIT,
        );
        fs::remove_file(ACTIVE)?;
        let error = match output {
            Ok(output) if output.status.success() => None,
            Ok(output) => Some(String::from_utf8_lossy(&output.stderr).into_owned()),
            Err(error) => Some(error.0),
        };
        if let Some(detail) = error {
            eprintln!(
                "optional component commit: {}",
                crate::diagnostic::bounded(&detail)
            );
            let status = live_update::component_failure(&digest).unwrap_or("repair-required");
            return Err(Error(if status == "failed" {
                commit_refusal(&detail).into()
            } else {
                status.into()
            }));
        }
        require(
            installed_version(package)?.is_some() == adding,
            "AI package state differs from the requested change",
        )?;
    }
    let mut owned = optional(OWNED)?.as_object().cloned().unwrap_or_default();
    if adding {
        for row in json::array(&plan["packages"])? {
            let name = json::string(&row["name"])?;
            let version = json::string(&row["version"])?;
            if !optional_package(name)
                && let Some(identity) = dependency_identity(
                    Path::new("/var/lib/pacman/local"),
                    name,
                    version,
                    plan["extras"]
                        .as_array()
                        .is_some_and(|extras| extras.iter().any(|extra| extra == name)),
                )?
            {
                owned.insert(name.into(), value!({"version":version,"identity":identity}));
            }
        }
    } else {
        for row in json::array(&plan["removals"])? {
            owned.remove(json::string(&row["name"])?);
        }
    }
    files::atomic(
        Path::new(OWNED),
        &json::canonical(&value!(owned))?,
        0o600,
        Some(0),
        true,
    )?;
    let selected = json::string(&selection["package"])?;
    let mut origins = optional(catalog.origins())?
        .as_object()
        .cloned()
        .unwrap_or_default();
    if installing {
        origins.insert(selected.into(), value!(origin));
    } else if adding {
        // Kernel headers added for an installed driver leave its origin unchanged.
        return Ok(());
    } else if catalog.detected(selected) {
        origins.insert(selected.into(), value!("user-removed"));
    } else {
        origins.remove(selected);
    }
    files::atomic(
        Path::new(catalog.origins()),
        &json::canonical(&value!(origins))?,
        0o600,
        Some(0),
        true,
    )
}

/// Apply a System1 request after rechecking the reviewed hardware and package state.
///
/// # Errors
///
/// Refuses stale observations, concurrent package changes, and untrusted or incompatible packages.
pub fn change(selection: &Value, expected: &Value) -> Result<Value> {
    let _lock = lock()?;
    recheck(selection, expected)?;
    let package = json::string(&selection["package"])?;
    let action = json::string(&selection["change"])?;
    let result = match install_or_remove(selection, Some(expected), "user") {
        Ok(()) => {
            let mut record = import_first_boot()?;
            advance_setup(&mut record, package, true);
            write_first_boot(&record)?;
            if action == "install" {
                "installed"
            } else {
                "removed"
            }
        }
        Err(error) => {
            eprintln!(
                "AI component {action}: {}",
                crate::diagnostic::bounded(&error.0)
            );
            match error.0.as_str() {
                "ai-update-required" => "update-required",
                operation::BUSY | "busy" => "busy",
                "job-plan-changed" => "changed",
                "repair-required" | "ai-component-repair-required" => "repair-required",
                "ai-component-trust-refused" => "trust-refused",
                "ai-component-repository-unavailable" | "ai-component-unpublished" => "unavailable",
                _ => "failed",
            }
        }
    };
    Ok(value!({"status":result,"package":package}))
}

/// Install only the components requested by the installer and still present on this boot.
///
/// # Errors
///
/// Leaves the first-boot request pending if package delivery is unavailable.
pub fn first_boot() -> Result<Value> {
    operation::root_only()?;
    let _lock = lock()?;
    require(ai_enabled()?, "managed live updates are unavailable")?;
    let mut record = import_first_boot()?;
    let mut failure = None;
    for component in COMPONENTS {
        let package = component.package;
        if record["pending"][package].is_null() {
            continue;
        }
        if !detect().contains(&component) || installed()?.contains_key(package) {
            advance_setup(&mut record, package, true);
        } else {
            let result = install_or_remove(
                &value!({"package":package,"change":"install"}),
                None,
                "hardware",
            );
            advance_setup(&mut record, package, result.is_ok());
            if let Err(error) = result {
                failure = Some(error);
            }
        }
        write_first_boot(&record)?;
    }
    failure.map_or_else(|| Ok(value!({"status":"completed"})), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_admission_reports_contention_and_trust_refusals() {
        assert_eq!(
            commit_refusal(
                "managed live update: service-busy\nerror: failed to run transaction hooks"
            ),
            operation::BUSY
        );
        assert_eq!(
            commit_refusal("managed live update: AI repository bytes differ from the review"),
            "ai-component-trust-refused"
        );
        assert_eq!(commit_refusal("failed to run transaction hooks"), "failed");
    }

    #[test]
    fn dependency_identity_reads_local_database_sections() {
        let dependency = b"%NAME%\nlibfoo\n\n%VERSION%\n1.0-1\n\n%REASON%\n1\n\n";
        assert_eq!(
            desc_identity(dependency, "libfoo", "1.0-1", false).unwrap(),
            Some(json::sha256(dependency))
        );
        let explicit = b"%NAME%\nlibfoo\n\n%VERSION%\n1.0-1\n\n";
        assert_eq!(
            desc_identity(explicit, "libfoo", "1.0-1", false).unwrap(),
            None
        );
        // Kernel headers a driver request named are explicit and still recorded.
        assert_eq!(
            desc_identity(explicit, "libfoo", "1.0-1", true).unwrap(),
            Some(json::sha256(explicit))
        );
        assert!(desc_identity(dependency, "libfoo", "1.0-2", false).is_err());
        assert!(desc_identity(dependency, "libbar", "1.0-1", false).is_err());
    }

    #[test]
    fn interrupted_and_failed_setup_preserve_remaining_requests() {
        let manifest = value!(["enzimos-openvino", "enzimos-openvino-npu"]);
        let imported = first_boot_record(Value::Null, &manifest).unwrap();
        let mut resumed = first_boot_record(imported, &Value::Null).unwrap();
        assert_eq!(resumed["pending"]["enzimos-openvino"], "pending");
        advance_setup(&mut resumed, "enzimos-openvino", true);
        advance_setup(&mut resumed, "enzimos-openvino-npu", false);
        let mut retry = first_boot_record(resumed, &manifest).unwrap();
        assert!(retry["pending"]["enzimos-openvino"].is_null());
        assert_eq!(retry["pending"]["enzimos-openvino-npu"], "failed");
        advance_setup(&mut retry, "enzimos-openvino-npu", true);
        assert_eq!(
            first_boot_record(retry, &manifest).unwrap()["pending"],
            value!({})
        );
    }

    #[test]
    fn depthcharge_exception_is_scoped_strictly_to_ai_catalog() {
        assert!(catalog_allowed(Catalog::Ai, false, true).is_ok());
        assert!(catalog_allowed(Catalog::Driver, false, true).is_err());
        assert!(catalog_allowed(Catalog::Mesh, false, true).is_err());
        assert!(catalog_allowed(Catalog::Ai, false, false).is_err());
        assert!(catalog_allowed(Catalog::Driver, true, false).is_ok());
        assert!(catalog_allowed(Catalog::Mesh, true, false).is_ok());
        assert!(ai_package("enzimos-openvino"));
        assert!(ai_package("enzimos-openvino-gpu"));
        assert!(ai_package("enzimos-openvino-npu"));
        assert!(!ai_package("tailscale"));
        assert!(!ai_package("nvidia-open-dkms"));
    }

    #[test]
    fn depthcharge_safeguards_reject_pending_updates_changed_inputs_and_partial_commits() {
        assert!(depthcharge_board_idle(&value!({"activation":{"action":"none"}})).is_ok());
        assert_eq!(
            depthcharge_board_idle(&value!({"activation":{"action":"restart"}}))
                .unwrap_err()
                .0,
            operation::BUSY
        );

        let plan = value!({"inputs":{
            "inventory_sha256":"inv1",
            "config_sha256":"cfg1",
            "keyring_sha256":"key1",
        }});
        assert!(depthcharge_inputs_match(&plan, "inv1", "cfg1", "key1").is_ok());
        assert_eq!(
            depthcharge_inputs_match(&plan, "inv2", "cfg1", "key1")
                .unwrap_err()
                .0,
            "job-plan-changed"
        );
        assert_eq!(
            depthcharge_inputs_match(&plan, "inv1", "cfg2", "key1")
                .unwrap_err()
                .0,
            "job-plan-changed"
        );
        assert_eq!(
            depthcharge_inputs_match(&plan, "inv1", "cfg1", "key2")
                .unwrap_err()
                .0,
            "job-plan-changed"
        );

        assert_eq!(depthcharge_outcome(true, true, true, true), "complete");
        assert_eq!(depthcharge_outcome(true, true, false, false), "complete");
        // Only a positively identified pre-commit refusal (alpm_trans_commit never entered)
        // is safe to discard without repair.
        assert_eq!(depthcharge_outcome(false, false, true, false), "prewrite-failed");
        // Interruption after commit entered (e.g. during file extraction before the local
        // package DB updates, leaving inventory unchanged) MUST require repair and keep
        // the ledger and restore snapshot.
        assert_eq!(depthcharge_outcome(true, false, true, false), "partial-failure");
        assert_eq!(depthcharge_outcome(true, true, true, false), "partial-failure");

        assert!(depthcharge_ledger_clear(&Value::Null).is_ok());
        assert!(depthcharge_ledger_clear(&value!({"phase":"complete"})).is_ok());
        assert_eq!(
            depthcharge_ledger_clear(&value!({"phase":"preparing"}))
                .unwrap_err()
                .0,
            "ai-component-repair-required"
        );
        assert_eq!(
            depthcharge_ledger_clear(&value!({"phase":"commit-entered"}))
                .unwrap_err()
                .0,
            "ai-component-repair-required"
        );
        assert_eq!(
            depthcharge_ledger_clear(&value!({"phase":"partial-failure"}))
                .unwrap_err()
                .0,
            "ai-component-repair-required"
        );
    }
}
