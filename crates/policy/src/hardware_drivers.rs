// SPDX-License-Identifier: MIT
//! Hardware driver packages: status, Settings changes, background installs and package records.
//!
//! A driver reaches the system through the same reviewed optional-package transaction as AI
//! acceleration. Plain pacman installs and removals are recorded by a package hook, so a driver
//! the administrator removed is never installed again on its own.
//!
//! Each driver prefers an Arch package built for the installed kernels, then an Arch DKMS
//! package, then an enzimOS package. DKMS builds on this computer for every installed kernel,
//! so a driver follows whatever kernel the administrator installs; the transaction adds the
//! headers DKMS needs for each installed kernel and nothing else.
use crate::{
    ai_components::{self, Catalog},
    operation,
};
use enzimos_platform::{
    Error, Result, files,
    hardware_drivers::{
        self as hw, Build, DRIVERS, Detected, Driver, Kernel, KernelBuild, Policy, Source,
    },
    json, require,
};
use serde_json::{Map, Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Installation origin of each driver: `hardware`, `user` or `user-removed`, keyed by the
/// driver's identifying package.
pub(crate) const ORIGINS: &str = "/var/lib/enzimos/hardware-drivers.json";
/// Background install attempts that failed for a reason other than the network.
const ATTEMPTS: &str = "/var/lib/enzimos/hardware-drivers-attempts.json";
const USER_REMOVED: &str = "user-removed";
/// On a metered connection, only drivers whose download is at most this size install in the
/// background: a camera stack fits, a DKMS toolchain with kernel headers does not.
pub const METERED_LIMIT: u64 = 25 * 1024 * 1024;
/// Background attempts stop after this many failures; Settings still offers the driver.
const MAX_ATTEMPTS: u64 = 6;
const LIMIT: usize = 2 * 1024 * 1024;
const PACMAN: &str = "/usr/bin/pacman";

/// Run pacman and return its output. A lookup (`-Q`, `-Si`) prints what it found and exits with
/// the number of names it did not find, so only a resolution (`-Sp`) must succeed.
fn pacman(args: &[&str], lookup: bool) -> Option<String> {
    let output =
        enzimos_platform::process::run(PACMAN, args, &[], Duration::from_secs(20), LIMIT).ok()?;
    if !lookup && !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// What the configured sync databases say about packages, if any are present.
#[derive(Default)]
struct Sync {
    /// Whether sync databases exist; without them availability is unknown.
    known: bool,
    /// Repository, download size and installed size by package name.
    rows: BTreeMap<String, (String, u64, u64)>,
}

fn size(text: &str) -> Option<u64> {
    let (number, unit) = text.trim().split_once(' ')?;
    let number = number.replace(',', ".").parse::<f64>().ok()?;
    let scale = match unit.trim() {
        "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Sizes are display values rounded to whole bytes."
    )]
    Some((number * scale).round() as u64)
}

/// Parse `pacman -Si` output into repository and sizes per package.
fn parse_info(text: &str) -> BTreeMap<String, (String, u64, u64)> {
    let mut rows = BTreeMap::new();
    for block in text.split("\n\n") {
        let field = |key: &str| {
            block.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                (name.trim() == key).then(|| value.trim().to_owned())
            })
        };
        if let (Some(name), Some(repo)) = (field("Name"), field("Repository")) {
            let download = field("Download Size").and_then(|s| size(&s)).unwrap_or(0);
            let installed = field("Installed Size").and_then(|s| size(&s)).unwrap_or(0);
            rows.entry(name).or_insert((repo, download, installed));
        }
    }
    rows
}

impl Sync {
    fn read(names: &[String]) -> Self {
        let known = std::fs::read_dir("/var/lib/pacman/sync").is_ok_and(|entries| {
            entries.filter_map(std::result::Result::ok).any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".db"))
            })
        });
        if !known || names.is_empty() {
            return Self {
                known,
                ..Self::default()
            };
        }
        let mut args = vec!["-Si", "--"];
        args.extend(names.iter().map(String::as_str));
        let rows = pacman(&args, true)
            .map(|text| parse_info(&text))
            .unwrap_or_default();
        Self { known, rows }
    }

    /// Whether a repository publishes `name`; a catalog package must come from its repository.
    fn published(&self, name: &str) -> bool {
        if !self.known {
            // Without databases the reviewed transaction decides.
            return true;
        }
        self.rows.get(name).is_some_and(|(repo, ..)| {
            hw::repository(name).is_none_or(|expected| expected.serves(repo))
        })
    }
}

/// Packages a full install of `targets` would add, without installing anything.
fn closure(targets: &[String]) -> Option<BTreeSet<String>> {
    if targets.is_empty() {
        return Some(BTreeSet::new());
    }
    let mut args = vec!["-Sp", "--needed", "--print-format", "%n", "--"];
    args.extend(targets.iter().map(String::as_str));
    Some(pacman(&args, false)?.lines().map(str::to_owned).collect())
}

fn installed_versions() -> BTreeMap<String, String> {
    let names = hw::packages();
    let mut args = vec!["-Q", "--"];
    args.extend(names.iter().copied());
    pacman(&args, true)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(name, version)| (name.to_owned(), version.to_owned()))
        .collect()
}

fn boot_time() -> Option<u64> {
    std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

fn install_date(package: &str, version: &str) -> Option<u64> {
    let desc =
        std::fs::read_to_string(format!("/var/lib/pacman/local/{package}-{version}/desc")).ok()?;
    let mut lines = desc.lines();
    lines.find(|line| *line == "%INSTALLDATE%")?;
    lines.next()?.parse().ok()
}

fn running_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|text| text.trim().to_owned())
        .unwrap_or_default()
}

fn origins() -> Result<Map<String, Value>> {
    Ok(ai_components::optional_record(ORIGINS)?
        .as_object()
        .cloned()
        .unwrap_or_default())
}

fn write_record(path: &str, record: &Map<String, Value>) -> Result<()> {
    files::atomic(
        Path::new(path),
        &json::canonical(&Value::Object(record.clone()))?,
        0o600,
        Some(0),
        true,
    )
}

fn variant(source: Source) -> &'static str {
    match source {
        Source::Prebuilt { .. } => "prebuilt",
        Source::Dkms { .. } => "dkms",
        Source::Package { .. } => "package",
    }
}

/// The facts one row is computed from, gathered once per status.
struct Facts<'a> {
    detected: &'a [Detected],
    versions: &'a BTreeMap<String, String>,
    origins: &'a Map<String, Value>,
    attempts: &'a Map<String, Value>,
    kernels: &'a [Kernel],
    sync: &'a Sync,
    running: &'a str,
    building: bool,
    boot: Option<u64>,
    /// Per-kernel DKMS state of a source, as the next boot sees it.
    builds: &'a dyn Fn(Source) -> Vec<KernelBuild>,
    loaded: &'a dyn Fn(&str) -> bool,
}

/// Summarise per-kernel builds into one state, the most actionable first.
fn dkms_state(builds: &[hw::KernelBuild], running: &str, loaded: bool) -> &'static str {
    let any = |state| builds.iter().any(|row| row.state == state);
    let current = builds.iter().find(|row| row.release == running);
    if any(Build::Building) {
        "building"
    } else if any(Build::Failed) {
        "build-failed"
    } else if any(Build::HeadersMissing) {
        "headers-missing"
    } else if current.is_some_and(|row| row.state == Build::Built) {
        if loaded { "in-use" } else { "restart-needed" }
    } else if current.is_none() && !builds.is_empty() {
        // The running kernel was replaced; the new one starts with the module.
        "restart-needed"
    } else {
        "not-built"
    }
}

/// One driver row from the catalog, the detected devices and the package state.
fn row(driver: &Driver, facts: &Facts) -> Option<Value> {
    let matched = facts
        .detected
        .iter()
        .filter(|row| row.driver.id == driver.id)
        .collect::<Vec<_>>();
    let installed = driver
        .sources
        .iter()
        .find(|source| facts.versions.contains_key(source.package()))
        .copied();
    let version = installed.and_then(|source| facts.versions.get(source.package()));
    let package = driver.package();
    let published = |name: &str| facts.sync.published(name);
    let plan = if installed.is_none() {
        hw::plan(driver, facts.kernels, &published)
    } else {
        None
    };
    if matched.is_empty() && installed.is_none() {
        return None;
    }
    // A driver nobody publishes yet stays hidden until its package appears.
    if installed.is_none() && plan.is_none() {
        return None;
    }
    let detected = !matched.is_empty();
    let automatic = driver.policy == Policy::Automatic;
    let origin = installed.and_then(|_| facts.origins.get(package));
    let dismissed = facts
        .origins
        .get(package)
        .is_some_and(|o| o == USER_REMOVED);
    let dkms = driver.dkms();
    let module = match dkms {
        Some(Source::Dkms { module, .. }) => Some(module),
        _ => None,
    };
    let builds = match (installed, dkms) {
        (Some(Source::Dkms { .. }), Some(source)) => (facts.builds)(source)
            .into_iter()
            .map(|mut row| {
                if facts.building && matches!(row.state, Build::Pending | Build::Failed) {
                    row.state = Build::Building;
                    row.log = None;
                }
                row
            })
            .collect(),
        _ => Vec::new(),
    };
    let headers_needed = builds
        .iter()
        .filter(|row| row.state == Build::HeadersMissing)
        .map(|row| format!("{}-headers", row.pkgbase))
        .filter(|name| published(name))
        .collect::<Vec<_>>();
    let state = match (installed, version) {
        (Some(_), _) if !detected => "not-needed",
        (Some(Source::Dkms { .. }), _) => dkms_state(
            &builds,
            facts.running,
            module.is_some_and(|name| (facts.loaded)(name)),
        ),
        (Some(Source::Prebuilt { .. }), _) => {
            if module.is_some_and(|name| (facts.loaded)(name)) {
                "in-use"
            } else {
                "restart-needed"
            }
        }
        (Some(source), Some(version)) => {
            let fresh = install_date(source.package(), version)
                .zip(facts.boot)
                .is_some_and(|(installed, boot)| installed > boot);
            if fresh { "restart-needed" } else { "in-use" }
        }
        _ => "available",
    };
    let attempt = facts.attempts.get(package).unwrap_or(&Value::Null);
    let background = if installed.is_some() || dismissed || !automatic {
        Value::Null
    } else if attempt["failures"].as_u64().unwrap_or(0) >= MAX_ATTEMPTS {
        value!("failed")
    } else if attempt["metered"] == true {
        value!("deferred-metered")
    } else {
        value!("pending")
    };
    Some(value!({
        "id": driver.id,
        "package": package,
        "devices": matched.iter().map(|row| row.device.as_str()).collect::<Vec<_>>(),
        "policy": if automatic { "automatic" } else { "offered" },
        "licence": driver.licence,
        "detected": detected,
        "version": version,
        "installed_package": installed.map(Source::package),
        "variant": installed.map(variant).or_else(|| plan.as_ref().map(|plan| plan.variant)),
        "plan": plan.as_ref().map(|plan| value!({
            "variant": plan.variant,
            "packages": plan.packages,
            "headers": plan.headers,
        })),
        "kernels": builds,
        "headers_needed": headers_needed,
        "state": state,
        "origin": origin,
        "dismissed": dismissed,
        "background": background,
        "recommended": automatic && installed.is_none() && !dismissed,
        "removable": installed.is_some(),
    }))
}

/// Add download and installed sizes, counting the DKMS toolchain and headers once.
fn sizes(rows: &mut [Value], kernels: &[Kernel], sync: &Sync) -> Value {
    if !sync.known {
        return Value::Null;
    }
    let toolchain = {
        let mut targets = vec!["dkms".to_owned()];
        targets.extend(
            kernels
                .iter()
                .filter(|kernel| !kernel.headers)
                .map(Kernel::headers_package)
                .filter(|name| sync.published(name)),
        );
        closure(&targets).unwrap_or_default()
    };
    let mut wanted = Vec::new();
    let mut sets = Vec::new();
    for row in rows.iter() {
        let set = match row["plan"].as_object() {
            Some(plan) => {
                let mut targets = Vec::new();
                for key in ["packages", "headers"] {
                    for name in plan[key].as_array().into_iter().flatten() {
                        targets.extend(name.as_str().map(str::to_owned));
                    }
                }
                closure(&targets)
            }
            None => None,
        };
        if let Some(set) = &set {
            wanted.extend(set.iter().cloned());
        }
        sets.push(set);
    }
    wanted.extend(toolchain.iter().cloned());
    wanted.sort();
    wanted.dedup();
    let info = Sync::read(&wanted);
    let total = |names: &mut dyn Iterator<Item = &String>| {
        names.fold((0_u64, 0_u64), |(download, installed), name| {
            let (_, d, i) = info.rows.get(name).cloned().unwrap_or_default();
            (download + d, installed + i)
        })
    };
    let mut shared_used = false;
    for (row, set) in rows.iter_mut().zip(sets) {
        let Some(set) = set else { continue };
        let own = set.difference(&toolchain).collect::<Vec<_>>();
        let (download, installed) = total(&mut own.into_iter());
        let uses_shared = row["plan"]["variant"] == "dkms";
        shared_used |= uses_shared;
        row["download_bytes"] = value!(download);
        row["installed_bytes"] = value!(installed);
        row["uses_build_tools"] = value!(uses_shared);
    }
    if !shared_used {
        return Value::Null;
    }
    let (download, installed) = total(&mut toolchain.iter());
    value!({
        "packages": toolchain,
        "download_bytes": download,
        "installed_bytes": installed,
    })
}

fn attempts() -> Result<Map<String, Value>> {
    Ok(ai_components::optional_record(ATTEMPTS)?
        .as_object()
        .cloned()
        .unwrap_or_default())
}

/// Whether cameras may be queried: only once a capture-format driver is installed, or its
/// package is published so that it could be offered.
fn capture_probe(versions: &BTreeMap<String, String>, published: &dyn Fn(&str) -> bool) -> bool {
    hw::packages()
        .into_iter()
        .filter(|package| hw::needs_capture_probe(package))
        .any(|package| versions.contains_key(package) || published(package))
}

fn snapshot(with_sizes: bool) -> Result<Value> {
    let versions = installed_versions();
    let origins = origins()?;
    let attempts = attempts()?;
    let tree = Tree::read();
    let kernels = tree.kernels.clone();
    let mut names = hw::packages()
        .into_iter()
        .chain(hw::required())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    names.extend(kernels.iter().map(Kernel::headers_package));
    let sync = Sync::read(&names);
    let detected = hw::detect(capture_probe(&versions, &|name| {
        sync.known && sync.published(name)
    }));
    let running = running_release();
    let facts = Facts {
        detected: &detected,
        versions: &versions,
        origins: &origins,
        attempts: &attempts,
        kernels: &kernels,
        sync: &sync,
        running: &running,
        building: hw::dkms_running(),
        boot: boot_time(),
        builds: &|source| tree.builds(source),
        loaded: &hw::loaded,
    };
    let mut rows = Vec::<Value>::new();
    for driver in DRIVERS {
        // Two entries can share a package (IPU6 and IPU7 cameras); show it once.
        if rows.iter().any(|row| row["package"] == driver.package()) {
            continue;
        }
        if let Some(row) = row(driver, &facts) {
            rows.push(row);
        }
    }
    let shared = if with_sizes {
        sizes(&mut rows, &kernels, &sync)
    } else {
        Value::Null
    };
    Ok(value!({
        "schema": 1,
        "available": ai_components::enabled()?,
        // A live update is waiting for a restart; no package change is admitted until then.
        "restart_first": crate::live_update::restart_first().unwrap_or(false),
        "running_kernel": running,
        "kernels": kernels,
        "drivers": rows,
        "build_tools": shared,
        "metered_limit_bytes": METERED_LIMIT,
    }))
}

/// Describe drivers for present hardware and installed driver packages, with sizes.
///
/// # Errors
///
/// Fails if the records or update mode cannot be read.
pub fn status() -> Result<Value> {
    snapshot(true)
}

fn find<'a>(snapshot: &'a Value, package: &str) -> Result<&'a Value> {
    snapshot["drivers"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["package"] == package))
        .ok_or_else(|| Error("operation-unavailable".into()))
}

pub(crate) fn selection_state(selection: &Value) -> Result<Value> {
    let package = json::string(&selection["package"])?;
    require(
        DRIVERS.iter().any(|driver| driver.package() == package),
        "job-plan-invalid",
    )?;
    let snapshot = snapshot(false)?;
    require(
        snapshot["available"] == true && snapshot["restart_first"] != true,
        "operation-unavailable",
    )?;
    let row = find(&snapshot, package)?;
    let headers = row["headers_needed"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty());
    require(
        match selection["change"].as_str() {
            Some("install") => {
                row["detected"] == true && row["version"].is_null() && !row["plan"].is_null()
            }
            Some("remove") => row["removable"] == true,
            Some("headers") => !row["version"].is_null() && headers,
            _ => false,
        },
        "job-plan-changed",
    )?;
    let mut row = row.clone();
    if selection["change"] == "remove" {
        row["removal_headers"] = value!(removal_headers(&row));
    }
    Ok(row)
}

/// Header packages a DKMS driver's removal may take with it: only when no other DKMS
/// source remains to build. The transaction removes only headers it installed itself.
fn removal_headers(row: &Value) -> Vec<String> {
    let Some(Source::Dkms { name, .. }) = DRIVERS
        .iter()
        .find(|driver| driver.package() == row["package"])
        .and_then(Driver::dkms)
    else {
        return Vec::new();
    };
    if row["variant"] != "dkms" {
        return Vec::new();
    }
    let prefix = format!("{name}-");
    let others = std::fs::read_dir("/usr/src").map_or(true, |entries| {
        entries
            .filter_map(std::result::Result::ok)
            .take(4096)
            .any(|entry| {
                let dir = entry.file_name().to_string_lossy().into_owned();
                !dir.starts_with(&prefix) && entry.path().join("dkms.conf").is_file()
            })
    });
    if others {
        return Vec::new();
    }
    Tree::read()
        .kernels
        .iter()
        .filter(|kernel| kernel.headers)
        .map(Kernel::headers_package)
        .collect()
}

/// The package a reviewed change names and the further packages it adds or removes.
pub(crate) fn target(selection: &Value, current: &Value) -> Result<(String, Vec<String>)> {
    let strings = |value: &Value| {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    match selection["change"].as_str() {
        Some("install") => {
            let mut packages = strings(&current["plan"]["packages"]);
            require(!packages.is_empty(), "job-plan-changed")?;
            let named = packages.remove(0);
            packages.extend(strings(&current["plan"]["headers"]));
            Ok((named, packages))
        }
        Some("headers") => Ok((
            json::string(&current["installed_package"])?.to_owned(),
            strings(&current["headers_needed"]),
        )),
        Some("remove") => Ok((
            json::string(&current["installed_package"])?.to_owned(),
            strings(&current["removal_headers"]),
        )),
        _ => Err(Error("job-plan-invalid".into())),
    }
}

/// Resolve the exact package changes for a Settings request.
///
/// # Errors
///
/// Fails when the package is unavailable, the repository cannot be trusted, or the state changed.
pub fn observation(selection: &Value) -> Result<Value> {
    ai_components::observation_in(selection, Catalog::Driver)
}

/// Recheck package state without downloading repositories during consent polling.
///
/// # Errors
///
/// Refuses a changed inventory, hardware, or selected package.
pub fn recheck(selection: &Value, review: &Value) -> Result<()> {
    ai_components::recheck_in(selection, review, Catalog::Driver)
}

fn outcome(error: &Error) -> &'static str {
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

/// Apply a reviewed Settings request.
///
/// # Errors
///
/// Refuses stale observations and concurrent package changes.
pub fn change(selection: &Value, expected: &Value) -> Result<Value> {
    let _lock = ai_components::lock()?;
    recheck(selection, expected)?;
    let package = json::string(&selection["package"])?;
    let action = json::string(&selection["change"])?;
    let result = match ai_components::transact(selection, Some(expected), "user", Catalog::Driver) {
        Ok(()) if action == "remove" => "removed",
        Ok(()) => "installed",
        Err(error) => {
            eprintln!(
                "hardware driver {action}: {}",
                crate::diagnostic::bounded(&error.0)
            );
            outcome(&error)
        }
    };
    if result == "installed" {
        let mut attempts = attempts()?;
        if attempts.remove(package).is_some() {
            write_record(ATTEMPTS, &attempts)?;
        }
    }
    Ok(value!({"status":result,"package":package}))
}

/// Build a DKMS driver again for one installed kernel, then sign it for Secure Boot.
///
/// # Errors
///
/// Fails when the driver is not an installed DKMS driver, the kernel is unknown, or
/// other package work holds the lock.
pub fn rebuild(selection: &Value) -> Result<Value> {
    operation::root_only()?;
    let package = json::string(&selection["package"])?;
    let release = json::string(&selection["kernel"])?;
    let driver = DRIVERS
        .iter()
        .find(|driver| driver.package() == package)
        .ok_or_else(|| Error("job-plan-invalid".into()))?;
    let Some(Source::Dkms { name, .. }) = driver.dkms() else {
        return Err(Error("job-plan-invalid".into()));
    };
    let kernels = Tree::read().kernels;
    let kernel = kernels
        .iter()
        .find(|kernel| kernel.release == release)
        .ok_or_else(|| Error("job-plan-changed".into()))?;
    require(kernel.headers, "job-plan-changed")?;
    let _ai = ai_components::lock()?;
    let _operation = operation::lock()?;
    require(
        installed_versions().contains_key(package),
        "job-plan-changed",
    )?;
    let version = std::fs::read_dir("/usr/src")?
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|dir| dir.strip_prefix(&format!("{name}-")).map(str::to_owned))
        .max()
        .ok_or_else(|| Error("job-plan-changed".into()))?;
    let module = format!("{name}/{version}");
    // DKMS and the owner signature must see the tree the next boot uses.
    let result = enzimos_platform::process::run(
        GATE,
        &["hardware-drivers-build", &module, release],
        &[],
        Duration::from_secs(25 * 60),
        LIMIT,
    )?;
    if !result.status.success() {
        eprintln!(
            "DKMS build of {module} for {release}: {}",
            crate::diagnostic::bounded(&String::from_utf8_lossy(&result.stderr))
        );
        return Ok(value!({"status":"build-failed","package":package}));
    }
    Ok(value!({"status":"built","package":package}))
}

const GATE: &str = "/usr/lib/enzimos-native/enzimos-live-gate";
const MODULES: &str = "/usr/lib/modules";

/// Enter a private mount namespace without the retained module view.
///
/// After a live update the running kernel keeps the module tree it booted with, mounted over
/// `/usr/lib/modules`; kernels, headers and DKMS modules the update installed sit beneath it
/// until the next boot. Callers run in a child process so the daemon keeps its own view.
#[allow(unsafe_code, reason = "Linux syscall ABI (unshare, mount, umount2).")]
fn enter_installed_tree() -> Result<()> {
    operation::root_only()?;
    // SAFETY: Plain flag arguments; the string pointers are static NUL-terminated literals.
    let private = unsafe {
        libc::unshare(libc::CLONE_NEWNS) == 0
            && libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) == 0
    };
    require(private, "private mount namespace for the installed module tree")?;
    for _ in 0..8 {
        if !crate::storage_runtime::rows()?
            .iter()
            .any(|row| row.target == MODULES)
        {
            return Ok(());
        }
        // SAFETY: A static NUL-terminated path; detaching affects only this namespace.
        let detached = unsafe { libc::umount2(c"/usr/lib/modules".as_ptr(), libc::MNT_DETACH) };
        require(detached == 0, "retained module view")?;
    }
    Err(Error("retained module view".into()))
}

/// Kernels and DKMS builds of the installed tree, for `Tree::read` in the parent.
///
/// # Errors
///
/// Fails without root or when the private namespace cannot be set up.
pub fn module_tree() -> Result<Value> {
    enter_installed_tree()?;
    let root = Path::new("/");
    let kernels = hw::kernels(root);
    let mut builds = Map::new();
    for source in DRIVERS.iter().filter_map(Driver::dkms) {
        if let Source::Dkms { name, .. } = source {
            builds.insert(name.into(), value!(hw::builds(root, source, &kernels, false)));
        }
    }
    Ok(value!({"kernels": kernels, "builds": builds}))
}

/// Build one DKMS module for one kernel in the installed tree, then sign it with the owner
/// key when Secure Boot uses one.
///
/// # Errors
///
/// Fails for invalid names, a failed build or a failed signature.
pub fn build_in_tree(module: &str, release: &str) -> Result<()> {
    let safe = |text: &str| {
        !text.is_empty()
            && text.len() <= 160
            && !text.starts_with(['.', '-'])
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-/".contains(&b))
    };
    require(
        safe(module) && safe(release) && !release.contains('/'),
        "job-plan-invalid",
    )?;
    enter_installed_tree()?;
    let result = enzimos_platform::process::run(
        "/usr/bin/dkms",
        &["install", "--force", module, "-k", release],
        &[],
        Duration::from_secs(20 * 60),
        LIMIT,
    )?;
    require(
        result.status.success(),
        &String::from_utf8_lossy(&result.stderr),
    )?;
    crate::secure_modules::sign_current_root()
}

/// Kernels and per-kernel DKMS state as the next boot sees them.
struct Tree {
    kernels: Vec<Kernel>,
    builds: BTreeMap<String, Vec<KernelBuild>>,
}

impl Tree {
    fn read() -> Self {
        let child = enzimos_platform::process::run(
            GATE,
            &["hardware-drivers-tree"],
            &[],
            Duration::from_secs(20),
            LIMIT,
        )
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| serde_json::from_slice::<Value>(&output.stdout).ok())
        .and_then(|tree| {
            Some(Self {
                kernels: serde_json::from_value(tree["kernels"].clone()).ok()?,
                builds: serde_json::from_value(tree["builds"].clone()).ok()?,
            })
        });
        // Without the helper (tests, the add-on), read this namespace's tree.
        child.unwrap_or_else(|| {
            let root = Path::new("/");
            let kernels = hw::kernels(root);
            let builds = DRIVERS
                .iter()
                .filter_map(Driver::dkms)
                .filter_map(|source| match source {
                    Source::Dkms { name, .. } => {
                        Some((name.to_owned(), hw::builds(root, source, &kernels, false)))
                    }
                    _ => None,
                })
                .collect();
            Self { kernels, builds }
        })
    }

    fn builds(&self, source: Source) -> Vec<KernelBuild> {
        match source {
            Source::Dkms { name, .. } => self.builds.get(name).cloned().unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

/// Network state from NetworkManager: (connected to the internet, metered).
fn network() -> (bool, bool) {
    let property = |name: &str| {
        operation::query(
            "/usr/bin/busctl",
            &[
                "get-property",
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager",
                "org.freedesktop.NetworkManager",
                name,
            ],
            Duration::from_secs(5),
            4096,
            &[0],
        )
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.trim().strip_prefix("u ")?.parse::<u32>().ok())
    };
    // NM_CONNECTIVITY_FULL is 4; NM_METERED_YES and NM_METERED_GUESS_YES are 1 and 3.
    let online = property("Connectivity").is_none_or(|value| value == 4);
    let metered = property("Metered").is_some_and(|value| matches!(value, 1 | 3));
    (online, metered)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Work the background service may do on its own for these rows.
fn background_work(rows: &[Value]) -> Vec<(String, &'static str)> {
    let mut work = Vec::new();
    for row in rows {
        let Some(package) = row["package"].as_str() else {
            continue;
        };
        if row["recommended"] == true && row["origin"].is_null() && !row["plan"].is_null() {
            work.push((package.to_owned(), "install"));
        } else if !row["version"].is_null()
            && row["detected"] == true
            && row["headers_needed"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        {
            // A kernel installed after the driver needs its headers before DKMS can build.
            work.push((package.to_owned(), "headers"));
        }
    }
    work
}

fn backoff(failures: u64) -> u64 {
    (3600_u64 << failures.min(5)).min(24 * 3600)
}

/// Install free drivers for present hardware, and headers for kernels added later.
///
/// Runs in the background after boot, when the network comes up and after kernel changes.
/// It never asks anything: offered drivers and anything refused wait for Settings.
///
/// # Errors
///
/// Fails while other system work holds the package lock, so the service retries.
pub fn background() -> Result<Value> {
    operation::root_only()?;
    let _lock = ai_components::lock()?;
    if !ai_components::enabled()? {
        return Ok(value!({"status":"unavailable"}));
    }
    let snapshot = snapshot(false)?;
    let work = background_work(json::array(&snapshot["drivers"])?);
    if work.is_empty() {
        return Ok(value!({"status":"idle"}));
    }
    // The timer runs again after the next boot.
    if snapshot["restart_first"] == true {
        return Ok(value!({"status":"restart-first"}));
    }
    let (online, metered) = network();
    if !online {
        return Ok(value!({"status":"offline"}));
    }
    let mut attempts = attempts()?;
    let mut done = Vec::new();
    let mut deferred = Vec::new();
    let mut failed = Vec::new();
    let mut pending = false;
    let sized = metered.then(status).transpose()?;
    for (package, change) in work {
        let attempt = attempts.get(&package).cloned().unwrap_or_default();
        let failures = attempt["failures"].as_u64().unwrap_or(0);
        let last = attempt["last"].as_u64().unwrap_or(0);
        if failures >= MAX_ATTEMPTS || (failures > 0 && now() < last + backoff(failures)) {
            continue;
        }
        if let Some(sized) = &sized {
            let download = find(sized, &package).ok().and_then(|row| {
                let own = row["download_bytes"].as_u64()?;
                let tools = if row["uses_build_tools"] == true {
                    sized["build_tools"]["download_bytes"].as_u64()?
                } else {
                    0
                };
                Some(own + tools)
            });
            if download.is_none_or(|bytes| bytes > METERED_LIMIT) {
                let mut row = attempt.as_object().cloned().unwrap_or_default();
                row.insert("metered".into(), value!(true));
                attempts.insert(package.clone(), Value::Object(row));
                deferred.push(package);
                continue;
            }
        }
        let selection = value!({"package":package,"change":change});
        match ai_components::transact(&selection, None, "hardware", Catalog::Driver) {
            Ok(()) => {
                attempts.remove(&package);
                done.push(package);
            }
            // Without a network, or before a pending update, the next run retries.
            Err(error)
                if matches!(
                    error.0.as_str(),
                    "ai-component-repository-unavailable" | "ai-update-required"
                ) =>
            {
                pending = true;
            }
            Err(error) if error.0 == operation::BUSY => {
                write_record(ATTEMPTS, &attempts)?;
                return Err(error);
            }
            Err(error) => {
                eprintln!(
                    "hardware driver background {change} {package}: {}",
                    crate::diagnostic::bounded(&error.0)
                );
                attempts.insert(
                    package.clone(),
                    value!({"failures": failures + 1, "last": now()}),
                );
                failed.push(package);
            }
        }
    }
    write_record(ATTEMPTS, &attempts)?;
    Ok(value!({
        "status": if pending { "pending" } else { "completed" },
        "installed": done,
        "deferred": deferred,
        "failed": failed,
    }))
}

/// The identifying package of the driver that `package` provides.
fn identity(package: &str) -> Option<&'static str> {
    DRIVERS
        .iter()
        .find(|driver| driver.sources.iter().any(|s| s.package() == package))
        .map(Driver::package)
}

/// Apply a package-manager change to the origin records.
fn apply_record(
    origins: &mut Map<String, Value>,
    operation: &str,
    targets: &[&str],
    present: &dyn Fn(&str) -> bool,
) -> Result<bool> {
    require(
        matches!(operation, "install" | "remove"),
        "unknown package operation",
    )?;
    let mut changed = false;
    let mut seen = BTreeSet::new();
    for package in targets.iter().filter_map(|name| identity(name)) {
        if !seen.insert(package) {
            continue;
        }
        let next = match operation {
            "install" if origins.get(package).is_none_or(|o| o == USER_REMOVED) => {
                Some(value!("user"))
            }
            "install" => continue,
            _ if present(package) => Some(value!(USER_REMOVED)),
            _ => None,
        };
        changed |= origins.get(package) != next.as_ref();
        match next {
            Some(origin) => origins.insert(package.to_owned(), origin),
            None => origins.remove(package),
        };
    }
    Ok(changed)
}

/// Record driver packages that pacman installed or removed outside Settings.
///
/// Settings and the background service record their own origin after their transaction
/// commits. A package replaced by another source of the same driver in one transaction
/// (prebuilt for DKMS) is recorded as installed.
///
/// # Errors
///
/// Fails if the record cannot be read or written.
pub fn record(operation: &str, targets: &str) -> Result<()> {
    operation::root_only()?;
    let targets = targets
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4096)
        .collect::<Vec<_>>();
    let mut origins = origins()?;
    let versions = installed_versions();
    let detected = hw::detect(capture_probe(&versions, &|name| targets.contains(&name)));
    let present = |package: &str| {
        detected.iter().any(|row| row.driver.package() == package)
            // Another source of the same driver is still installed.
            && !DRIVERS.iter().any(|driver| {
                driver.package() == package
                    && driver.sources.iter().any(|s| versions.contains_key(s.package()))
            })
    };
    if apply_record(&mut origins, operation, &targets, &present)? {
        write_record(ORIGINS, &origins)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOOKS: [&str; 2] = [
        include_str!(
            "../../../native-policy/root/usr/share/libalpm/hooks/87-enzimos-hardware-driver-install.hook"
        ),
        include_str!(
            "../../../native-policy/root/usr/share/libalpm/hooks/87-enzimos-hardware-driver-remove.hook"
        ),
    ];

    fn detected(id: &str, device: &str) -> Detected {
        Detected {
            driver: *hw::driver(id).unwrap(),
            device: device.into(),
        }
    }

    struct Fixture {
        detected: Vec<Detected>,
        versions: BTreeMap<String, String>,
        origins: Map<String, Value>,
        attempts: Map<String, Value>,
        kernels: Vec<Kernel>,
        sync: Sync,
        loaded: bool,
    }

    impl Fixture {
        fn new(detected: Vec<Detected>) -> Self {
            Self {
                detected,
                versions: BTreeMap::new(),
                origins: Map::new(),
                attempts: Map::new(),
                kernels: vec![Kernel {
                    release: "7.3.8-arch1-1".into(),
                    pkgbase: "linux".into(),
                    headers: false,
                }],
                sync: Sync::default(),
                loaded: false,
            }
        }

        fn row(&self, id: &str, root: &Path) -> Option<Value> {
            let loaded = self.loaded;
            let facts = Facts {
                detected: &self.detected,
                versions: &self.versions,
                origins: &self.origins,
                attempts: &self.attempts,
                kernels: &self.kernels,
                sync: &self.sync,
                running: "7.3.8-arch1-1",
                building: false,
                boot: None,
                builds: &|source| hw::builds(root, source, &self.kernels, false),
                loaded: &move |_| loaded,
            };
            row(hw::driver(id)?, &facts)
        }
    }

    #[test]
    fn package_hooks_watch_every_driver_package() {
        let mut expected = hw::packages();
        expected.sort_unstable();
        for (hook, operation) in HOOKS.iter().zip(["install", "remove"]) {
            let mut targets = hook
                .lines()
                .filter_map(|line| line.strip_prefix("Target = "))
                .collect::<Vec<_>>();
            targets.sort_unstable();
            assert_eq!(targets, expected);
            assert!(hook.contains(&format!("hardware-drivers-record {operation}")));
            assert!(hook.contains("exit 0'"));
        }
    }

    #[test]
    fn rows_separate_automatic_from_offered_drivers() {
        let root = Path::new("/nonexistent");
        let ipu6 = Fixture::new(vec![detected(
            "intel-ipu6-camera",
            "pci:v00008086d0000A75D",
        )]);
        let row6 = ipu6.row("intel-ipu6-camera", root).unwrap();
        assert_eq!(row6["policy"], "automatic");
        assert_eq!(row6["recommended"], true);
        assert_eq!(row6["state"], "available");
        assert_eq!(row6["variant"], "package");
        assert_eq!(
            background_work(&[row6]),
            [("enzimos-driver-intel-camera".to_owned(), "install")]
        );

        let ipu7 = Fixture::new(vec![detected(
            "intel-ipu7-camera",
            "pci:v00008086d0000645D",
        )]);
        let row7 = ipu7.row("intel-ipu7-camera", root).unwrap();
        assert_eq!(row7["policy"], "offered");
        assert!(background_work(&[row7]).is_empty());

        let mut wl = Fixture::new(vec![detected(
            "broadcom-sta-wifi",
            "pci:v000014E4d000043A0",
        )]);
        // Arch publishes the DKMS package but no prebuilt module.
        wl.sync.known = true;
        for (name, repo) in [("broadcom-wl-dkms", "extra"), ("linux-headers", "core")] {
            wl.sync.rows.insert(name.into(), (repo.into(), 1, 1));
        }
        let row_wl = wl.row("broadcom-sta-wifi", root).unwrap();
        assert_eq!(row_wl["licence"], "proprietary");
        assert_eq!(row_wl["variant"], "dkms");
        assert_eq!(row_wl["plan"]["headers"], value!(["linux-headers"]));
        wl.sync
            .rows
            .insert("broadcom-wl".into(), ("extra".into(), 1, 1));
        let row_prebuilt = wl.row("broadcom-sta-wifi", root).unwrap();
        assert_eq!(row_prebuilt["plan"]["packages"], value!(["broadcom-wl"]));
        assert_eq!(row_prebuilt["plan"]["headers"], value!([]));
        assert!(background_work(&[row_wl]).is_empty());
        assert!(ipu6.row("broadcom-sta-wifi", root).is_none());
    }

    #[test]
    fn cameras_are_queried_only_once_face_unlock_is_installed_or_published() {
        let none = BTreeMap::new();
        assert!(!capture_probe(&none, &|_| false));
        assert!(!capture_probe(&none, &|name| name != "enzimos-face-unlock"));
        assert!(capture_probe(&none, &|name| name == "enzimos-face-unlock"));
        let installed = BTreeMap::from([("enzimos-face-unlock".to_owned(), "3.5.0-1".to_owned())]);
        assert!(capture_probe(&installed, &|_| false));
    }

    #[test]
    fn unpublished_drivers_stay_hidden_until_their_package_appears() {
        let root = Path::new("/nonexistent");
        let mut fixture =
            Fixture::new(vec![detected("broadcom-cv3-fingerprint", "usb:v0A5Cp5843")]);
        fixture.sync.known = true;
        assert!(fixture.row("broadcom-cv3-fingerprint", root).is_none());
        fixture.sync.rows.insert(
            "enzimos-driver-cv3-tod".into(),
            ("enzimos-os".into(), 1, 1),
        );
        // The plugin alone is not enough: its TOD libfprint must be published too, and only
        // from the enzimOS repository.
        assert!(fixture.row("broadcom-cv3-fingerprint", root).is_none());
        fixture.sync.rows.insert(
            "libfprint-tod-enzimos".into(),
            ("extra".into(), 1, 1),
        );
        assert!(fixture.row("broadcom-cv3-fingerprint", root).is_none());
        fixture.sync.rows.insert(
            "libfprint-tod-enzimos".into(),
            ("enzimos-os".into(), 1, 1),
        );
        let row = fixture.row("broadcom-cv3-fingerprint", root).unwrap();
        assert_eq!(row["plan"]["packages"], value!(["enzimos-driver-cv3-tod"]));
        assert_eq!(row["licence"], "community");
        assert_eq!(row["policy"], "offered");
        // The same name in the wrong repository does not count.
        fixture.sync.rows.insert(
            "enzimos-driver-cv3-tod".into(),
            ("extra".into(), 1, 1),
        );
        assert!(fixture.row("broadcom-cv3-fingerprint", root).is_none());
    }

    #[test]
    fn dkms_drivers_report_kernel_state_and_missing_headers() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::create_dir_all(r.join("usr/src/ipts-0.1.0")).unwrap();
        std::fs::write(r.join("usr/src/ipts-0.1.0/dkms.conf"), b"").unwrap();
        let updates = r.join("usr/lib/modules/7.3.8-arch1-1/updates/dkms");
        std::fs::create_dir_all(&updates).unwrap();
        std::fs::write(updates.join("ipts.ko.zst"), b"").unwrap();
        let mut fixture = Fixture::new(vec![detected("surface-touch", "mei::3e8d0870")]);
        fixture.kernels = vec![
            Kernel {
                release: "7.3.8-arch1-1".into(),
                pkgbase: "linux".into(),
                headers: true,
            },
            Kernel {
                release: "7.3.8-zen1-1-zen".into(),
                pkgbase: "linux-zen".into(),
                headers: false,
            },
        ];
        fixture
            .versions
            .insert("enzimos-ipts-dkms".into(), "0.1.0-3".into());
        fixture
            .origins
            .insert("enzimos-ipts-dkms".into(), value!("hardware"));
        let row = fixture.row("surface-touch", r).unwrap();
        assert_eq!(row["variant"], "dkms");
        assert_eq!(row["state"], "headers-missing");
        assert_eq!(row["headers_needed"], value!(["linux-zen-headers"]));
        assert_eq!(
            background_work(std::slice::from_ref(&row)),
            [("enzimos-ipts-dkms".to_owned(), "headers")]
        );
        assert_eq!(row["kernels"][0]["state"], "built");

        // Headers for the second kernel arrive and DKMS builds there too.
        fixture.kernels[1].headers = true;
        std::fs::create_dir_all(r.join("usr/lib/modules/7.3.8-zen1-1-zen/updates")).unwrap();
        std::fs::write(
            r.join("usr/lib/modules/7.3.8-zen1-1-zen/updates/ipts.ko"),
            b"",
        )
        .unwrap();
        assert_eq!(
            fixture.row("surface-touch", r).unwrap()["state"],
            "restart-needed"
        );
        fixture.loaded = true;
        let row = fixture.row("surface-touch", r).unwrap();
        assert_eq!(row["state"], "in-use");
        assert!(background_work(&[row]).is_empty());
    }

    #[test]
    fn kernel_states_summarise_the_most_actionable_first() {
        let build = |state| hw::KernelBuild {
            release: "a".into(),
            pkgbase: "linux".into(),
            state,
            log: None,
        };
        assert_eq!(dkms_state(&[build(Build::Built)], "a", true), "in-use");
        assert_eq!(
            dkms_state(&[build(Build::Built)], "a", false),
            "restart-needed"
        );
        assert_eq!(
            dkms_state(&[build(Build::Built)], "b", false),
            "restart-needed"
        );
        assert_eq!(
            dkms_state(&[build(Build::Built), build(Build::Failed)], "a", true),
            "build-failed"
        );
        assert_eq!(
            dkms_state(&[build(Build::HeadersMissing)], "a", false),
            "headers-missing"
        );
        assert_eq!(
            dkms_state(&[build(Build::Pending)], "a", false),
            "not-built"
        );
    }

    #[test]
    fn background_attempts_back_off_and_stop() {
        assert_eq!(backoff(1), 7200);
        assert_eq!(backoff(9), 24 * 3600);
        let mut fixture = Fixture::new(vec![detected(
            "intel-ipu6-camera",
            "pci:v00008086d0000A75D",
        )]);
        fixture.attempts.insert(
            "enzimos-driver-intel-camera".into(),
            value!({"failures": MAX_ATTEMPTS, "last": 0}),
        );
        let row = fixture.row("intel-ipu6-camera", Path::new("/x")).unwrap();
        assert_eq!(row["background"], "failed");
        fixture.attempts.insert(
            "enzimos-driver-intel-camera".into(),
            value!({"metered": true}),
        );
        let row = fixture.row("intel-ipu6-camera", Path::new("/x")).unwrap();
        assert_eq!(row["background"], "deferred-metered");
    }

    #[test]
    fn parses_package_information() {
        let text = "Repository      : extra\nName            : broadcom-wl-dkms\nVersion         : 6.30\nDownload Size   : 1683.75 KiB\nInstalled Size  : 7.59 MiB\n\nRepository      : core\nName            : linux-headers\nDownload Size   : 69.59 MiB\nInstalled Size  : 328.87 MiB\n";
        let rows = parse_info(text);
        assert_eq!(
            rows["broadcom-wl-dkms"],
            ("extra".into(), 1_724_160, 7_958_692)
        );
        assert_eq!(rows["linux-headers"].0, "core");
        assert_eq!(size("12 B"), Some(12));
        assert_eq!(size("1,5 KiB"), Some(1536));
        assert_eq!(size("lots"), None);
    }

    #[test]
    fn targets_name_the_first_package_and_carry_headers() {
        let current = value!({
            "plan": {"packages": ["broadcom-wl-dkms"], "headers": ["linux-headers"]},
            "installed_package": null,
        });
        let install = value!({"package":"broadcom-wl-dkms","change":"install"});
        assert_eq!(
            target(&install, &current).unwrap(),
            ("broadcom-wl-dkms".into(), vec!["linux-headers".into()])
        );
        let installed = value!({
            "installed_package": "enzimos-ipts-dkms",
            "headers_needed": ["linux-zen-headers"],
            "removal_headers": ["linux-headers"],
        });
        let headers = value!({"package":"enzimos-ipts-dkms","change":"headers"});
        assert_eq!(
            target(&headers, &installed).unwrap().1,
            ["linux-zen-headers"]
        );
        let remove = value!({"package":"enzimos-ipts-dkms","change":"remove"});
        assert_eq!(target(&remove, &installed).unwrap().1, ["linux-headers"]);
        assert!(target(&value!({"change":"upgrade"}), &installed).is_err());
    }

    #[test]
    fn removed_drivers_are_never_selected_again() {
        let mut fixture = Fixture::new(vec![detected(
            "intel-ipu6-camera",
            "pci:v00008086d0000A75D",
        )]);
        let present = |_: &str| true;
        let removed = ["enzimos-driver-intel-camera"];
        assert!(apply_record(&mut fixture.origins, "remove", &removed, &present).unwrap());
        assert_eq!(fixture.origins["enzimos-driver-intel-camera"], USER_REMOVED);
        let after = fixture.row("intel-ipu6-camera", Path::new("/x")).unwrap();
        assert_eq!(after["dismissed"], true);
        assert_eq!(after["recommended"], false);
        assert!(background_work(&[after]).is_empty());

        // Installing it again by hand clears the dismissal.
        assert!(apply_record(&mut fixture.origins, "install", &removed, &present).unwrap());
        assert_eq!(fixture.origins["enzimos-driver-intel-camera"], "user");
        // A later upgrade-style install keeps the recorded origin.
        fixture
            .origins
            .insert("enzimos-driver-intel-camera".into(), value!("hardware"));
        assert!(!apply_record(&mut fixture.origins, "install", &removed, &present).unwrap());
        assert_eq!(fixture.origins["enzimos-driver-intel-camera"], "hardware");
    }

    #[test]
    fn records_key_every_source_by_its_driver() {
        let mut origins = Map::new();
        let absent = |_: &str| false;
        let present = |_: &str| true;
        assert!(!apply_record(&mut origins, "remove", &["linux", "mesa"], &absent).unwrap());
        // A prebuilt module records against the driver's identifying package.
        assert!(apply_record(&mut origins, "install", &["broadcom-wl"], &present).unwrap());
        assert_eq!(origins["broadcom-wl-dkms"], "user");
        assert!(apply_record(&mut origins, "remove", &["broadcom-wl-dkms"], &absent).unwrap());
        assert!(origins.is_empty());
        assert!(apply_record(&mut origins, "upgrade", &[], &absent).is_err());
    }
}
