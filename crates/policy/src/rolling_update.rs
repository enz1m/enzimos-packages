// SPDX-License-Identifier: MIT
//! Refresh and resolve the full rolling transaction against a disposable package database.
use crate::{generation_stage, migration, newer_keys, operation, package_keys};
use enzimos_platform::{Error, Result, alpm_sections, files, json, process, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CONFIG: &str = "/etc/enzimos/updates.json";
pub(crate) const DESKTOP: &str = "enzimos-desktop-runtime";
const PACMAN: &str = "/usr/bin/pacman";
pub(crate) const TRANSACTION: &str = "/usr/lib/enzimos-native/enzimos-rolling-transaction";
pub(crate) const MIGRATION_TRANSACTION: &str =
    "/usr/lib/enzimos-migration/enzimos-rolling-transaction";
/// The alternate coordinator installed without replacing the running TUF coordinator.
pub const MIGRATION_BACKEND: &str = "/usr/lib/enzimos-migration/enzimos-system-backend";
pub(crate) const CACHE: &str = "/var/cache/pacman/pkg";
const DB: &str = "/var/lib/pacman";
const STATUS: &str = "rolling-status.json";
const MAX: usize = 2 * 1024 * 1024;
const ARCHIVE_REPOS: [&str; 2] = ["enzimos-os", "enzimos"];

/// The configured system update authority. Legacy schema-1 files select TUF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Independently admitted offline cohort.
    Tuf,
    /// Authorized desktop adoption from an original installation.
    Migration,
    /// Full upgrade using the installed Pacman configuration.
    Rolling,
}

impl Source {
    /// The discriminator used in review and status documents.
    pub fn name(self) -> &'static str {
        match self {
            Self::Tuf => "tuf-cohort",
            Self::Migration => "migration",
            Self::Rolling => "rolling",
        }
    }
}

fn decode_source(document: &Value) -> Result<Source> {
    require(
        document["schema"] == 1,
        "unknown update configuration schema",
    )?;
    match document.get("source").and_then(Value::as_str) {
        Some("rolling") => {
            json::fields(document, "schema source")?;
            Ok(Source::Rolling)
        }
        Some("tuf-cohort") => {
            json::fields(
                document,
                "schema source root state metadata_url targets_url channel lab_http",
            )?;
            Ok(Source::Tuf)
        }
        None if document.get("source").is_none() => Ok(Source::Tuf),
        _ => Err(Error("unknown system update source".into())),
    }
}

/// Read the root-owned selection.
///
/// # Errors
/// Fails on an invalid selection or an unsafe configuration path.
pub fn source() -> Result<Source> {
    let bytes = files::read_optional(Path::new(CONFIG), 128 * 1024, Some(0), false)?;
    let configured = bytes.map_or(Ok(Source::Tuf), |bytes| {
        decode_source(&json::decode(&bytes, 128 * 1024)?)
    })?;
    if crate::boot_management::observe()? == crate::boot_management::Management::Depthcharge {
        require(
            configured == Source::Rolling,
            "depthcharge requires the reviewed rolling source",
        )?;
    }
    if configured == Source::Tuf && migration::enabled()? {
        Ok(Source::Migration)
    } else {
        Ok(configured)
    }
}

fn text(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| Error("Pacman returned invalid text".into()))
}

pub(crate) const PACMAN_CHILD: &str = "umask 022; LC_ALL=C exec \"$@\"";

fn update_proxy(config: &[u8]) -> Result<String> {
    let invalid = || Error("invalid system update proxy".into());
    let text = std::str::from_utf8(config).map_err(|_| invalid())?.trim();
    let url = url::Url::parse(text).map_err(|_| invalid())?;
    require(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !text.chars().any(char::is_whitespace),
        "invalid system update proxy",
    )?;
    Ok(format!("https_proxy={url}"))
}

pub(crate) fn network_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    inactivity: Duration,
    limit: usize,
) -> Result<process::Output> {
    let Some(config) = files::read_optional(
        Path::new("/etc/enzimos-update-proxy.conf"),
        1024,
        Some(0),
        true,
    )?
    else {
        return process::run_with_inactivity(program, args, timeout, inactivity, limit);
    };
    let proxy = update_proxy(&config)?;
    // The process runner clears the environment before launching each child.
    let mut command = vec![proxy.as_str(), program];
    command.extend_from_slice(args);
    process::run_with_inactivity("/usr/bin/env", &command, timeout, inactivity, limit)
}

#[test]
fn proxy_passes_only_a_canonical_https_proxy_assignment() {
    assert_eq!(
        update_proxy(b"http://[::1]:3128\n").unwrap(),
        "https_proxy=http://[::1]:3128/"
    );
    for endpoint in [
        "file:///etc",
        "http://a:b@host",
        "http://host/pac",
        "http://host\nfoo",
        "",
    ] {
        assert!(update_proxy(endpoint.as_bytes()).is_err());
    }
}

fn command(args: &[&str]) -> Result<process::Output> {
    // Pacman hands downloads to alpm. The backend's private umask would make
    // directories created by Pacman inaccessible to that unprivileged user.
    let mut child = vec!["-c", PACMAN_CHILD, "pacman", PACMAN];
    child.extend(args);
    network_command(
        "/usr/bin/bash",
        &child,
        Duration::from_secs(2 * 3600),
        Duration::from_secs(15 * 60),
        MAX,
    )
}

fn success(output: process::Output) -> Result<Vec<u8>> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(Error(process::refusal(PACMAN, &output)))
    }
}

pub(crate) fn sync_result(output: Result<process::Output>) -> Result<()> {
    let output = output.map_err(|error| Error(format!("Pacman sync refresh: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if let Some(reason) = stderr.lines().find(|line| {
        let line = line.to_ascii_lowercase();
        line.contains("no space left on device")
            || line.contains("not enough free disk space")
            || line.contains("unable to lock database")
            || line.contains("could not lock database")
            || line.contains("invalid or corrupted database")
            || line.contains("signature")
    }) {
        return Err(Error(enzimos_platform::diagnostic::bounded(reason)));
    }
    Err(Error(process::refusal("Pacman sync refresh", &output)))
}

fn repositories(configuration: &str) -> Result<Vec<String>> {
    let mut repo = "";
    let mut levels = BTreeMap::<&str, BTreeSet<&str>>::new();
    let mut names = Vec::new();
    for line in configuration.lines() {
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            crate::identity::safe_id(name)?;
            require(
                levels.insert(name, BTreeSet::new()).is_none(),
                "duplicate Pacman repository",
            )?;
            repo = name;
            if repo != "options" {
                names.push(repo.to_owned());
            }
        } else if let Some((option, argument)) = line.split_once(" = ") {
            match (repo, option) {
                ("options", "XferCommand") => {
                    return Err(Error(format!("Pacman option not supported: {option}")));
                }
                ("options", "RootDir") => {
                    require(argument == "/", "rolling Pacman RootDir differs")?
                }
                ("options", "DBPath") => require(
                    argument.trim_end_matches('/') == DB,
                    "rolling Pacman DBPath differs",
                )?,
                ("options", "GPGDir") => require(
                    argument.trim_end_matches('/') == "/etc/pacman.d/gnupg",
                    "rolling Pacman GPGDir differs",
                )?,
                (_, "SigLevel") => {
                    let policy = levels
                        .get_mut(repo)
                        .ok_or_else(|| Error("Pacman options missing".into()))?;
                    policy.extend(argument.split_ascii_whitespace());
                }
                (_, "Usage") => require(argument == "All", "Pacman option not supported: Usage")?,
                _ => {}
            }
        }
    }
    require(
        levels.contains_key("options") && names.len() <= 32 && !names.is_empty(),
        "rolling repository count bound",
    )?;
    for name in ["options"]
        .into_iter()
        .chain(names.iter().map(String::as_str))
    {
        let own = &levels[name];
        let global = &levels["options"];
        require(
            own.iter().all(|level| {
                matches!(
                    *level,
                    "PackageRequired"
                        | "PackageTrustedOnly"
                        | "DatabaseRequired"
                        | "DatabaseOptional"
                        | "DatabaseTrustedOnly"
                )
            }),
            "rolling repository has unsupported signature policy",
        )?;
        require(
            own.contains("PackageRequired") || global.contains("PackageRequired"),
            "rolling packages must require trusted signatures",
        )?;
        if ARCHIVE_REPOS.contains(&name) || name == "enzimos-lapis" {
            require(
                own.contains("DatabaseRequired") && !own.contains("DatabaseOptional"),
                "enzimOS rolling repositories must require database signatures",
            )?;
        }
    }
    require(
        ["core", "extra", "enzimos", "enzimos-os"]
            .iter()
            .all(|name| levels.contains_key(name)),
        "required rolling repositories are missing",
    )?;
    Ok(names)
}

pub(crate) fn config() -> Result<(Vec<u8>, Vec<String>)> {
    let bytes = operation::update_query("/usr/bin/pacman-conf", &[], MAX)?;
    let names = repositories(text(&bytes)?)?;
    Ok((bytes, names))
}

pub(crate) fn inventory() -> Result<String> {
    let local = database()?;
    let epoch = files::identity(&local.metadata()?);
    let body = generation_stage::inventory(&files::directory(Path::new("/"), Some(0))?)?;
    require(
        files::identity(&database()?.metadata()?) == epoch,
        "installed package database changed while reading inventory",
    )?;
    Ok(body)
}

fn database() -> Result<File> {
    let path = Path::new(DB);
    let db = files::directory(path, Some(0))?;
    require(
        files::optional_relative(&db, Path::new("db.lck"))?.is_none(),
        "a Pacman transaction is already active",
    )?;
    files::directory_relative(&db, Path::new("local"), Some(0))
}

pub(crate) fn keyring(source: &Path, destination: Option<&Path>) -> Result<String> {
    let source = files::directory(source, Some(0))?;
    let mut digests = BTreeMap::new();
    for name in ["gpg.conf", "pubring.gpg", "pubring.kbx", "trustdb.gpg"] {
        if let Some(file) = files::optional_relative(&source, Path::new(name))? {
            // GnuPG's public keybox and trust DB are data. Its private keys and sockets stay in place.
            let bytes = files::read_file(&file, 32 * 1024 * 1024, Some(0), false)?;
            if let Some(destination) = destination {
                fs::write(destination.join(name), &bytes)?;
            }
            digests.insert(name, json::sha256(&bytes));
        }
    }
    require(
        digests.contains_key("trustdb.gpg"),
        "Pacman trust database is missing",
    )?;
    json::fingerprint(&value!(digests))
}

fn snapshot_database(local: &File, inventory: &str, dest: &Path) -> Result<()> {
    fs::create_dir(dest)?;
    let mut expected = BTreeMap::new();
    for line in inventory.lines() {
        let (name, version) = line
            .split_once(' ')
            .ok_or_else(|| Error("invalid package inventory".into()))?;
        let file_name = format!("{name}-{version}");
        require(
            !file_name.contains(['/', '\\']),
            "invalid local package identity",
        )?;
        require(
            expected.insert(file_name, (name, version)).is_none(),
            "duplicate local package",
        )?;
    }
    for item in files::directory_names(local, expected.len() + 2)? {
        let name = item
            .to_str()
            .ok_or_else(|| Error("invalid local database entry".into()))?;
        if name == "ALPM_DB_VERSION" {
            let file = files::open_relative(local, Path::new(name))?;
            fs::write(
                dest.join(name),
                files::read_file(&file, 32, Some(0), false)?,
            )?;
            continue;
        }
        let (pkgname, version) = expected
            .remove(name)
            .ok_or_else(|| Error("local database changed during capture".into()))?;
        let directory = files::directory_relative(local, Path::new(name), Some(0))?;
        let desc = files::open_relative(&directory, Path::new("desc"))?;
        let bytes = files::read_file(&desc, 512 * 1024, Some(0), false)?;
        let fields = alpm_sections::parse(&bytes)?;
        require(
            fields.get("%NAME%").is_some_and(|v| v == &vec![pkgname])
                && fields.get("%VERSION%").is_some_and(|v| v == &vec![version]),
            "local database package changed during capture",
        )?;
        let target = dest.join(name);
        fs::create_dir(&target)?;
        fs::write(target.join("desc"), bytes)?;
        let files = files::open_relative(&directory, Path::new("files"))?;
        fs::write(
            target.join("files"),
            files::read_file(&files, 16 * 1024 * 1024, Some(0), false)?,
        )?;
    }
    require(expected.is_empty(), "local database changed during capture")
}

fn defer_transfer(
    review: &Value,
    previous: Option<&Value>,
    metered: bool,
    allow_metered: bool,
) -> Result<bool> {
    if !metered {
        return Ok(false);
    }
    if !allow_metered {
        return Ok(true);
    }
    // A one-time choice made on a previous quote cannot approve a different set or size.
    if let Some(quote) = previous.filter(|quote| quote["status"] == "metered") {
        let mut current = review.clone();
        current["status"] = value!("metered");
        return Ok(crate::rolling_apply::review_digest(&current)?
            != crate::rolling_apply::review_digest(quote)?);
    }
    Ok(false)
}

pub(crate) struct Check {
    _workspace: tempfile::TempDir,
    pub(crate) db: PathBuf,
    pub(crate) configuration: PathBuf,
    pub(crate) gpg: PathBuf,
    pub(crate) migration: Option<migration::Config>,
    pub(crate) review: Value,
    /// Whether the last transaction refused a package whose signer is unknown.
    pub(crate) unknown_signer: std::cell::Cell<bool>,
    /// Unpacked size of the resolved packages.
    pub(crate) installed_bytes: u64,
}

impl Check {
    fn args(&self) -> Result<Vec<&str>> {
        let path = |value: &Path| -> Result<()> {
            require(value.to_str().is_some(), "rolling check path encoding")
        };
        for p in [&self.configuration, &self.db, &self.gpg] {
            path(p)?;
        }
        Ok(vec![
            "--config",
            self.configuration.to_str().unwrap_or_default(),
            "--dbpath",
            self.db.to_str().unwrap_or_default(),
            "--gpgdir",
            self.gpg.to_str().unwrap_or_default(),
            "--logfile",
            "/dev/null",
            "--noconfirm",
            "--ask",
            newer_keys::NO_KEY_SERVER,
            "--noprogressbar",
            "--color",
            "never",
        ])
    }

    pub(crate) fn run(&self, args: &[&str]) -> Result<process::Output> {
        let mut command_args = self.args()?;
        command_args.extend(args);
        command(&command_args)
    }

    pub(crate) fn transaction_path(&self) -> &'static str {
        if self.migration.is_some() {
            MIGRATION_TRANSACTION
        } else {
            TRANSACTION
        }
    }

    pub(crate) fn transaction(
        &self,
        mode: &str,
        cache: &Path,
        expected: &Path,
    ) -> Result<process::Output> {
        let mut args = vec![mode];
        for path in [&self.configuration, &self.db, &self.gpg, cache, expected] {
            args.push(
                path.to_str()
                    .ok_or_else(|| Error("rolling path encoding".into()))?,
            );
        }
        if self.migration.is_some() {
            args.push("migration");
        }
        let output = network_command(
            self.transaction_path(),
            &args,
            Duration::from_secs(6 * 3600),
            Duration::from_secs(30 * 60),
            MAX,
        )?;
        self.unknown_signer
            .set(!output.status.success() && newer_keys::unknown_signer(&output.stderr));
        Ok(output)
    }

    pub(crate) fn observe() -> Result<Self> {
        if crate::boot_management::depthcharge()? {
            let repairs = crate::live_update::runtime_repair::observe()?;
            return Self::live(repairs, None);
        }
        Self::prepare(true, true, Value::Null, None)
    }

    /// Resolve the update and, on boards that apply offline, fetch its archives.
    pub(crate) fn prepared(
        lock: &files::Lock,
        allow_metered: bool,
        limit: Option<u64>,
        request: Option<&str>,
    ) -> Result<Self> {
        if !crate::boot_management::depthcharge()? {
            return Self::observe();
        }
        package_keys::refresh(Some(lock))?;
        let mut check = Self::observe()?;
        let prepare = |check: &mut Self| -> Result<()> {
            if check.review["status"] != "available" {
                return Ok(());
            }
            let allow_metered = allow_metered && within_limit(&check.review, limit);
            let previous = if allow_metered { Some(status()?) } else { None };
            check.prepare_archives(
                request,
                allow_metered,
                previous.as_ref(),
                crate::hardware_drivers::network().1,
            )
        };
        if let Err(error) = prepare(&mut check) {
            if !newer_keys::take(&check, lock, &error) {
                return Err(error);
            }
            check = newer_keys::again(&error, Self::observe())?;
            newer_keys::again(&error, prepare(&mut check))?;
        }
        Ok(check)
    }

    pub(crate) fn ai_component(installing: bool) -> Result<Self> {
        Self::prepare(installing, false, Value::Null, None)
    }

    /// Resolve a full update that also repeats every package of the interrupted `retry`.
    pub(crate) fn live(repairs: Value, retry: Option<&Value>) -> Result<Self> {
        Self::prepare(true, true, repairs, retry)
    }

    fn prepare(
        refresh_sync: bool,
        rolling: bool,
        repairs: Value,
        retry: Option<&Value>,
    ) -> Result<Self> {
        let source = source()?;
        require(
            source != Source::Tuf,
            "Pacman update source is not configured",
        )?;
        crate::authority_publish::consistent()?;
        let local = database()?;
        let epoch = files::identity(&local.metadata()?);
        let installed = inventory()?;
        // The policy launcher clears the environment. Only the timer's service
        // gets a workspace that systemd removes even after a forced stop.
        let parent = if fs::read_to_string("/proc/self/cgroup").is_ok_and(|groups| {
            groups
                .lines()
                .any(|line| line.ends_with("/enzimos-update-refresh.service"))
        }) {
            "/run/enzimos-update-refresh"
        } else {
            "/run"
        };
        // Pacman's configured DownloadUser needs traverse access to sync download directories.
        // The workspace remains writable only by root and GnuPG's directory is private.
        let workspace = tempfile::Builder::new()
            .prefix("enzimos-rolling-")
            .tempdir_in(parent)?;
        let path = workspace.path();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        let migration = if source == Source::Migration {
            Some(migration::Config::observe(Path::new("/"))?)
        } else {
            None
        };
        let (configuration, repos) = if let Some(migration) = &migration {
            let configuration = migration.resolve(path)?;
            let repos = repositories(text(&configuration)?)?;
            migration.validate_repositories(&repos)?;
            (configuration, repos)
        } else {
            config()?
        };
        let db = path.join("db");
        let gpg = path.join("gnupg");
        let config_path = path.join("pacman.conf");
        fs::create_dir(&db)?;
        fs::set_permissions(&db, fs::Permissions::from_mode(0o755))?;
        fs::create_dir(db.join("sync"))?;
        fs::set_permissions(db.join("sync"), fs::Permissions::from_mode(0o755))?;
        files::create_directory(&gpg, 0o700, 0)?;
        let keyring_sha256 = keyring(Path::new("/etc/pacman.d/gnupg"), Some(&gpg))?;
        fs::write(&config_path, &configuration)?;
        snapshot_database(&local, &installed, &db.join("local"))?;
        let mut this = Self {
            _workspace: workspace,
            db,
            configuration: config_path,
            gpg,
            migration,
            installed_bytes: 0,
            unknown_signer: std::cell::Cell::new(false),
            review: value!({"schema":1,"source":source.name(),"inventory_sha256":json::sha256(installed.as_bytes()),
                "config_sha256":json::sha256(&configuration),"keyring_sha256":keyring_sha256}),
        };
        if repairs.as_array().is_some_and(|rows| !rows.is_empty()) {
            this.review["runtime_repair"] = repairs;
            this.review["runtime_binding"] = crate::live_update::runtime_repair::binding()?;
            let board = crate::boot_management::depthcharge()?;
            require(
                board == repos.iter().any(|r| r == "enzimos-lapis"),
                "runtime repository and boot management disagree",
            )?;
            this.review["runtime_board"] = value!(board);
        }
        if let Some(retry) = retry {
            this.review["retry"] = retry["id"].clone();
            this.review["retry_packages"] = json::array(&retry["packages"])?
                .iter()
                .map(|row| row["name"].clone())
                .collect();
        }
        if refresh_sync {
            sync_result(this.run(&["-Sy"]))?;
        }
        let mut databases = BTreeMap::new();
        let mut signatures = BTreeMap::new();
        let sync = files::directory(&this.db.join("sync"), Some(0))?;
        for repo in repos.into_iter().filter(|_| refresh_sync) {
            let archive = files::open_relative(&sync, Path::new(&format!("{repo}.db")))?;
            databases.insert(
                repo.clone(),
                enzimos_platform::stream_copy::hash_borrowed(&archive, 128 * 1024 * 1024, Some(0))?
                    .1,
            );
            let signature = files::optional_relative(&sync, Path::new(&format!("{repo}.db.sig")))?;
            if let Some(signature) = signature {
                signatures.insert(
                    repo,
                    json::sha256(&files::read_file(&signature, 1024 * 1024, Some(0), true)?),
                );
            } else {
                require(
                    !ARCHIVE_REPOS.contains(&repo.as_str()) && repo != "enzimos-lapis",
                    "enzimOS sync database signature missing",
                )?;
            }
        }
        this.review["databases"] = value!(databases);
        this.review["signatures"] = value!(signatures);
        if rolling {
            this.resolve_rolling(&installed)?;
        }
        let config_current = if let Some(migration) = &this.migration {
            migration::Config::observe(Path::new("/"))?.binding() == migration.binding()
        } else {
            config()?.0 == configuration
        };
        require(
            files::identity(&database()?.metadata()?) == epoch
                && inventory()? == installed
                && config_current
                && this.review["keyring_sha256"]
                    == keyring(Path::new("/etc/pacman.d/gnupg"), None)?
                && self::source()? == source,
            "installed package inventory or configuration changed during rolling check",
        )?;
        Ok(this)
    }

    // A check, or the re-check that starts an apply, may fetch packages. The
    // transaction itself must be offline.
    fn prepare_archives(
        &mut self,
        request: Option<&str>,
        allow_metered: bool,
        previous: Option<&Value>,
        metered: bool,
    ) -> Result<()> {
        let bytes = self.review["download_bytes"]
            .as_u64()
            .ok_or_else(|| Error("missing download size".into()))?;
        let mut shown = None;
        if bytes != 0 {
            if defer_transfer(&self.review, previous, metered, allow_metered)? {
                self.review["status"] = value!("metered");
                return Ok(());
            }
            let cache = files::directory(Path::new(CACHE), Some(0))?;
            // A staged update can still need its archives, so keep them if both fit.
            if crate::update_resources::available(&cache)? < bytes {
                crate::live_update::reclaim_outdated(json::array(&self.review["packages"])?)?;
            }
            shown = request
                .and_then(|id| crate::update_progress::follow(Path::new(CACHE), &self.review, id));
        }
        // This also checks the signatures of archives from an earlier attempt.
        if !json::array(&self.review["packages"])?.is_empty() {
            crate::rolling_apply::fetch(self, Path::new(CACHE))?;
        }
        drop(shown);
        crate::rolling_apply::cached_archives(&self.review, Path::new(CACHE), None)?;
        self.review["download_bytes"] = value!(0);
        Ok(())
    }

    fn resolve_rolling(&mut self, installed: &str) -> Result<()> {
        let binding = self.db.join("resolve.json");
        let expected =
            if self.review["runtime_repair"].is_array() || self.review["retry"].is_string() {
                fs::write(&binding, json::canonical(&self.review)?)?;
                binding.as_path()
            } else {
                Path::new("/dev/null")
            };
        let output = self.transaction("resolve", Path::new(CACHE), expected)?;
        match output.status.code() {
            Some(0) => {
                let plan = json::decode(&output.stdout, MAX)?;
                let packages = json::array(&plan["packages"])?;
                let removals = json::array(&plan["removals"])?;
                self.installed_bytes = plan["installed_bytes"].as_u64().unwrap_or(0);
                self.review["status"] = value!(if packages.is_empty() && removals.is_empty() {
                    "up-to-date"
                } else {
                    "available"
                });
                self.review["packages"] = plan["packages"].clone();
                for key in ["held", "released", "runtime_action"] {
                    if let Some(value) = plan.get(key) {
                        self.review[key] = value.clone();
                    }
                }
                self.review["removals"] = plan["removals"].clone();
                if plan["download_bytes"].is_u64() {
                    self.review["download_bytes"] = plan["download_bytes"].clone();
                }
                if let Some(migration) = &self.migration {
                    let desktop = packages
                        .iter()
                        .find(|row| row["name"] == DESKTOP)
                        .ok_or_else(|| {
                            Error("migration requires installation of the desktop runtime".into())
                        })?;
                    self.review["adoption"] = migration::live_plan(desktop)?;
                    self.review["migration_config"] = migration.binding();
                }
            }
            Some(3) => {
                let diagnostic = self.run(&["-Su", "--print"])?;
                let conflicts = self.holds(
                    text(&diagnostic.stderr)?,
                    text(&diagnostic.stdout)?,
                    installed,
                )?;
                if let Some(conflicts) = conflicts {
                    self.review["status"] = value!("postponed");
                    self.review["conflicts"] = value!(conflicts);
                } else if let Some((consumer, dependency)) =
                    text(&diagnostic.stdout)?.lines().find_map(broken)
                {
                    return Err(Error(format!(
                        "dependency would break: {consumer} needs {dependency}"
                    )));
                } else {
                    return Err(Error(process::refusal(self.transaction_path(), &output)));
                }
            }
            _ => return Err(Error(process::refusal(self.transaction_path(), &output))),
        }
        Ok(())
    }

    fn holds(&self, errors: &str, details: &str, installed: &str) -> Result<Option<Vec<Value>>> {
        if !errors.lines().any(|line| {
            line == "error: failed to prepare transaction (could not satisfy dependencies)"
        }) {
            return Ok(None);
        }
        let mut archive = BTreeSet::new();
        for repo in ARCHIVE_REPOS {
            let output = success(self.run(&["-Sl", repo])?)?;
            for line in text(&output)?.lines() {
                let mut fields = line.split_ascii_whitespace();
                if let (Some(r), Some(name), Some(version)) =
                    (fields.next(), fields.next(), fields.next())
                {
                    require(r == repo, "rolling archive repository output differs")?;
                    archive.insert((name.to_owned(), version.to_owned()));
                }
            }
        }
        let local = installed
            .lines()
            .filter_map(|line| line.split_once(' '))
            .collect::<BTreeMap<_, _>>();
        let mut rows = Vec::new();
        for line in details.lines().filter(|line| line.starts_with(":: ")) {
            if line == ":: Starting full system upgrade..." {
                continue;
            }
            let Some((provider, next, dependency, consumer)) = conflict(line) else {
                return Ok(None);
            };
            let (Some(old), Some(consumer_version)) = (local.get(provider), local.get(consumer))
            else {
                return Ok(None);
            };
            if !archive.contains(&(consumer.to_owned(), (*consumer_version).to_owned()))
                || next == *old
            {
                return Ok(None);
            }
            let consumer_desc = files::read(
                &self
                    .db
                    .join(format!("local/{consumer}-{consumer_version}/desc")),
                512 * 1024,
                Some(0),
                false,
            )?;
            let provider_desc = files::read(
                &self.db.join(format!("local/{provider}-{old}/desc")),
                512 * 1024,
                Some(0),
                false,
            )?;
            let consumer_fields = alpm_sections::parse(&consumer_desc)?;
            let provider_fields = alpm_sections::parse(&provider_desc)?;
            let exact_owner = dependency
                .split_once('=')
                .is_some_and(|(name, version)| name == provider && version == *old);
            let soname = soname_relation(dependency)
                && provider_fields
                    .get("%PROVIDES%")
                    .is_some_and(|p| p.contains(&dependency));
            if !(exact_owner || soname)
                || !consumer_fields
                    .get("%DEPENDS%")
                    .is_some_and(|p| p.contains(&dependency))
            {
                return Ok(None);
            }
            rows.push(
                value!({"consumer":consumer,"dependency":dependency,"provider":provider,
                "installed":old,"replacement":next}),
            );
        }
        Ok((!rows.is_empty()).then_some(rows))
    }
}

fn soname_relation(dependency: &str) -> bool {
    if let Some((name, abi)) = dependency.split_once('=') {
        return name.ends_with(".so") && field(abi);
    }
    dependency.split_once(':').is_some_and(|(prefix, soname)| {
        field(prefix)
            && soname.split_once(".so.").is_some_and(|(name, suffix)| {
                field(name) && !suffix.is_empty() && !suffix.contains(['=', '<', '>'])
            })
    })
}

fn conflict(line: &str) -> Option<(&str, &str, &str, &str)> {
    let (old, rest) = line
        .strip_prefix(":: installing ")?
        .split_once(") breaks dependency '")?;
    let (provider, ver) = old.split_once(" (")?;
    let (dep, consumer) = rest.split_once("' required by ")?;
    [provider, ver, dep, consumer]
        .iter()
        .all(|s| field(s))
        .then_some((provider, ver, dep, consumer))
}

fn broken(line: &str) -> Option<(&str, &str)> {
    let (dependency, consumer) = line
        .strip_prefix(":: ")?
        .split_once(" dependency '")?
        .1
        .split_once("' required by ")?;
    (field(dependency) && field(consumer)).then_some((consumer, dependency))
}

fn field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\'))
}

/// Whether a fresh review only brings newer versions of the packages approved
/// before: nothing else is installed or removed, and trust, repairs and the
/// predicted restart or sign-out stay the same. Anything unclear is a no.
pub(crate) fn only_newer(approved: &Value, fresh: &Value) -> bool {
    let rows = |review: &Value, list: &str| -> Option<BTreeMap<String, String>> {
        let rows = review[list].as_array()?;
        let found = rows
            .iter()
            .map(|row| {
                Some((
                    row["name"].as_str()?.to_owned(),
                    row["version"].as_str()?.to_owned(),
                ))
            })
            .collect::<Option<BTreeMap<_, _>>>()?;
        (found.len() == rows.len()).then_some(found)
    };
    let (Some(old), Some(new), Some(leaving), Some(left)) = (
        rows(approved, "packages"),
        rows(fresh, "packages"),
        rows(approved, "removals"),
        rows(fresh, "removals"),
    ) else {
        return false;
    };
    approved["status"] == "available"
        && fresh["status"] == "available"
        && ["source", "config_sha256", "keyring_sha256"]
            .iter()
            .all(|key| approved[*key].is_string() && approved[*key] == fresh[*key])
        && ["runtime_repair", "runtime_action", "predicted", "retry"]
            .iter()
            .all(|key| approved[*key] == fresh[*key])
        && leaving == left
        && old.keys().eq(new.keys())
        && old
            .iter()
            .zip(new.values())
            .all(|((_, old), new)| old == new || newer(old, new))
}

/// Whether Pacman sees `new` as the later version.
pub(crate) fn newer(old: &str, new: &str) -> bool {
    process::run(
        "/usr/bin/vercmp",
        &[new, old],
        &[],
        Duration::from_secs(10),
        64,
    )
    .is_ok_and(|output| output.status.success() && output.stdout.trim_ascii() == b"1")
}

/// Say in one line how a fresh review differs from the approved one.
pub(crate) fn review_difference(approved: &Value, fresh: &Value) -> String {
    let versions = |review: &Value| -> std::collections::BTreeMap<String, String> {
        ["packages", "removals"]
            .iter()
            .flat_map(|list| {
                review[*list]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(move |row| {
                        let name = row["name"].as_str()?;
                        Some(if *list == "removals" {
                            (format!("removal of {name}"), String::new())
                        } else {
                            (name.to_owned(), format!(" {}", row["version"].as_str()?))
                        })
                    })
            })
            .collect()
    };
    let (old, new) = (versions(approved), versions(fresh));
    let mut parts: Vec<String> = new
        .iter()
        .filter(|(name, version)| old.get(*name) != Some(version))
        .map(|(name, version)| match old.get(name) {
            Some(before) => format!("{name}{before} ->{version}"),
            None => format!("+{name}{version}"),
        })
        .collect();
    parts.extend(
        old.keys()
            .filter(|name| !new.contains_key(*name))
            .map(|name| format!("-{name}")),
    );
    let total = parts.len();
    parts.truncate(12);
    if total > parts.len() {
        parts.push(format!("and {} more", total - parts.len()));
    }
    let fields = |review: &Value| review.as_object().cloned().unwrap_or_default();
    let (old, new) = (fields(approved), fields(fresh));
    let other: std::collections::BTreeSet<&str> = old
        .keys()
        .chain(new.keys())
        .map(String::as_str)
        .filter(|key| !matches!(*key, "packages" | "removals" | "checked_at"))
        .filter(|key| old.get(*key) != new.get(*key))
        .collect();
    format!(
        "packages: {}; fields: {}",
        if parts.is_empty() {
            "same".into()
        } else {
            parts.join(", ")
        },
        other.into_iter().collect::<Vec<_>>().join(" ")
    )
}

pub(crate) fn write_status(review: &Value) -> Result<Value> {
    let state = files::ensure_directory(&Path::new(operation::CONTROL).join("updates"), 0o700, 0)?;
    let mut review = review.clone();
    review["checked_at"] = value!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error("system clock precedes epoch".into()))?
            .as_secs()
    );
    files::atomic_relative_retained(
        &state,
        Path::new(STATUS),
        &json::canonical(&review)?,
        0o600,
        Some(0),
        true,
        MAX,
    )?;
    Ok(review)
}

/// Activate the original installation's reviewed migration Settings executable.
///
/// # Errors
/// Fails if the installed desktop does not match the package's original inventory.
pub fn activate_migration() -> Result<Value> {
    migration::activate()
}

/// Refresh the installed rolling source and publish an inventory-bound result.
///
/// # Errors
/// Fails on a network/Pacman/configuration error or if the installed inventory changes.
pub fn check() -> Result<Value> {
    if crate::live_update::enabled()? && !crate::boot_management::depthcharge()? {
        return crate::live_update::discover();
    }
    require(
        !operation::busy()?
            && !crate::storage_runtime::live_preview()
            && !Path::new("/var/lib/pacman/db.lck").try_exists()?,
        operation::BUSY,
    )?;
    let path = Path::new(operation::CONTROL).join("updates").join(STATUS);
    crate::update_apply_pending::check(false)?;
    let snapshot = || {
        if path.parent().is_some_and(Path::is_dir) {
            files::read_optional(&path, MAX, Some(0), true)
        } else {
            Ok(None)
        }
    };
    let previous = snapshot()?;
    let old = crate::rolling_apply::status()?;
    if matches!(
        old["status"].as_str(),
        Some("prepared-not-rebooted" | "prepared-manual-boot")
    ) {
        return Ok(old);
    }
    if ready(&old)? {
        return Ok(old);
    }
    let staged = crate::boot_management::depthcharge()?;
    package_keys::refresh(None)?;
    let mut review = if staged {
        Check::live(Value::Null, None)?
    } else {
        Check::observe()?
    }
    .review;
    if staged && review["status"] == "available" {
        review["status"] = value!("download-required");
    }
    let _lock = operation::lock_for_live_update()?;
    require(snapshot()? == previous, operation::BUSY)?;
    let mut result = write_status(&review)?;
    // First login expects the rolling status, not the action offered in Settings.
    if result["status"] == "download-required" {
        result["status"] = value!("available");
    }
    Ok(result)
}

pub(crate) fn within_limit(review: &Value, limit: Option<u64>) -> bool {
    limit.is_none_or(|max| review["download_bytes"].as_u64().is_some_and(|n| n <= max))
}

pub(crate) fn ready(review: &Value) -> Result<bool> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("system clock precedes epoch".into()))?
        .as_secs();
    Ok(review["status"] == "available"
        && review["checked_at"]
            .as_u64()
            .and_then(|at| now.checked_sub(at))
            .is_some_and(|age| age <= 86400))
}

/// Refresh the rolling review with this check's network preference.
///
/// # Errors
/// Fails if resolution or preparation of the reviewed archives fails.
pub fn check_with_metered(
    allow_metered: bool,
    limit: Option<u64>,
    request: Option<&str>,
) -> Result<Value> {
    let lock = operation::lock()?;
    write_status(&Check::prepared(&lock, allow_metered, limit, request)?.review)
}

pub(crate) fn check_locked(lock: &files::Lock, allow_metered: bool) -> Result<Value> {
    check_request(lock, allow_metered, None)
}

fn check_request(lock: &files::Lock, allow_metered: bool, request: Option<&str>) -> Result<Value> {
    let source = source()?;
    match Check::prepared(lock, allow_metered, None, request) {
        Ok(check) => write_status(&check.review),
        Err(error) => {
            write_status(
                &value!({"schema":1,"source":source.name(),"status":"failed",
                "message":enzimos_platform::diagnostic::bounded(&error.0)}),
            )?;
            Err(error)
        }
    }
}

/// Return the last checked rolling status for the running inventory.
///
/// # Errors
/// Fails if the status is unreadable or unsafe.
pub fn status() -> Result<Value> {
    let path = Path::new(operation::CONTROL).join("updates").join(STATUS);
    let source = source()?;
    let missing = value!({"schema":1,"source":source.name(),"status":"not-checked"});
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(missing);
    }
    let Some(bytes) = files::read_optional(&path, MAX, Some(0), true)? else {
        return Ok(missing);
    };
    let review = json::decode(&bytes, MAX)?;
    require(review["schema"] == 1, "rolling status schema differs")?;
    if review["source"] != source.name() || !crate::live_update::runtime_repair::current(&review) {
        return Ok(missing);
    }
    if matches!(
        review["status"].as_str(),
        Some("up-to-date" | "available" | "metered")
    ) && !(review["packages"].is_array() && review["removals"].is_array())
    {
        return Ok(missing);
    }
    if review["inventory_sha256"]
        .as_str()
        .is_some_and(|hash| inventory().is_ok_and(|body| json::sha256(body.as_bytes()) == hash))
        || review["status"] == "failed"
    {
        Ok(review)
    } else {
        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metered_transfer_is_scoped_to_the_reviewed_archives() -> Result<()> {
        let review =
            value!({"status":"available","download_bytes":512,"packages":[{"sha256":"reviewed"}]});
        let mut quote = review.clone();
        quote["status"] = value!("metered");
        quote["checked_at"] = value!(1);
        let mut larger = review.clone();
        larger["download_bytes"] = value!(513);
        for status in ["metered", "download-required", "available"] {
            let previous = value!({"status":status,"download_bytes":1024});
            assert!(defer_transfer(
                &larger,
                Some(&previous),
                true,
                within_limit(&larger, Some(512))
            )?);
        }
        assert!(within_limit(&review, Some(512)));
        assert!(defer_transfer(&review, None, true, false)?);
        assert!(!defer_transfer(&review, None, false, false)?);
        assert!(!defer_transfer(&review, Some(&quote), true, true)?);
        for (path, changed) in [
            ("/download_bytes", value!(513)),
            ("/packages/0/sha256", value!("changed")),
        ] {
            let mut next = review.clone();
            *next.pointer_mut(path).unwrap() = changed;
            assert!(defer_transfer(&next, Some(&quote), true, true)?);
        }
        Ok(())
    }

    #[test]
    fn only_newer_versions_of_the_approved_packages_go_on() {
        let approved = value!({"status":"available","source":"rolling","config_sha256":"c",
            "keyring_sha256":"k","databases":{"enzimos":"a"},"download_bytes":0,
            "predicted":{"action":"restart","reason":"kernel"},
            "packages":[{"name":"linux","version":"6.9-1"},{"name":"shell","version":"1:1-1"}],
            "removals":[{"name":"old","version":"1-1"}]});
        let mut fresh = approved.clone();
        fresh["databases"]["enzimos"] = value!("b");
        fresh["packages"][0]["version"] = value!("6.10-1");
        assert!(only_newer(&approved, &fresh));
        for (path, changed) in [
            ("/status", value!("metered")),
            ("/config_sha256", value!("d")),
            ("/keyring_sha256", value!(null)),
            ("/predicted", value!({"action":"sign-out"})),
            ("/packages/0/version", value!("6.8-1")),
            ("/packages/0/version", value!(null)),
            ("/packages/1/name", value!("other")),
            ("/packages/1/name", value!("linux")),
            ("/removals", value!([])),
            ("/removals/0/name", value!("other")),
        ] {
            let mut next = fresh.clone();
            *next.pointer_mut(path).unwrap() = changed;
            assert!(!only_newer(&approved, &next), "{path}");
        }
        fresh["runtime_repair"] = value!(["enzimos-native-runtime"]);
        assert!(!only_newer(&approved, &fresh));
    }

    #[test]
    fn names_what_changed_since_the_review() {
        let approved = value!({"status":"available","checked_at":1,"databases":{"enzimos-os":"a"},
            "packages":[{"name":"shell","version":"1-1"},{"name":"same","version":"1-1"}],
            "removals":[]});
        let fresh = value!({"status":"available","checked_at":2,"databases":{"enzimos-os":"b"},
            "packages":[{"name":"shell","version":"1-2"},{"name":"same","version":"1-1"},
                {"name":"new","version":"3-1"}],
            "removals":[{"name":"old","version":"1-1"}]});
        assert_eq!(
            review_difference(&approved, &fresh),
            "packages: +new 3-1, +removal of old, shell 1-1 -> 1-2; fields: databases"
        );
    }

    #[test]
    fn names_the_package_that_needs_an_old_library() {
        for line in [
            ":: installing icu (78.1-1) breaks dependency 'icu=77' required by old-tool",
            ":: unable to satisfy dependency 'icu=77' required by old-tool",
        ] {
            assert_eq!(broken(line), Some(("old-tool", "icu=77")));
        }
        assert_eq!(broken(":: Starting full system upgrade..."), None);
    }

    #[test]
    fn rejects_partial_and_unsigned_repository_configuration() {
        let good = concat!(
            "[options]\nSigLevel = PackageRequired\nSigLevel = PackageTrustedOnly\n",
            "[enzimos-os]\nSigLevel = DatabaseRequired\n[enzimos]\nSigLevel = DatabaseRequired\n",
            "[core]\n[extra]\n[multilib]\n",
        );
        assert_eq!(
            repositories(good).unwrap(),
            ["enzimos-os", "enzimos", "core", "extra", "multilib"]
        );
        assert!(
            repositories(&format!(
                "{good}[enzimos-lapis]\nSigLevel = DatabaseOptional\n"
            ))
            .is_err()
        );
        assert!(repositories(&good.replace("DatabaseRequired", "DatabaseOptional")).is_err());
        assert!(repositories(&good.replace("PackageRequired", "PackageOptional")).is_err());
        assert!(repositories(&good.replace("[options]", "[options]\nXferCommand = curl")).is_err());
    }
}
