// SPDX-License-Identifier: MIT
//! Resolve and conditionally commit the same prepared libalpm transaction.
#![allow(
    unsafe_code,
    reason = "Narrow bindings to the system libalpm transaction API."
)]

mod ai_component;
mod alpm;
mod runtime_repair;

use alpm::*;
use enzimos_platform::{Error, Result, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, c_char, c_uint, c_void},
    fs,
    io::{self, Write},
    process::ExitCode,
    ptr::{self, NonNull},
};

const MAX: usize = 2 * 1024 * 1024;

struct Session(NonNull<Handle>, Option<NonNull<Db>>);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: This session owns the handle until drop; the release calls accept an idle handle.
        unsafe {
            alpm_trans_release(self.0.as_ptr());
            alpm_release(self.0.as_ptr());
        }
    }
}

fn alpm_text(pointer: *const c_char) -> Result<String> {
    require(!pointer.is_null(), "libalpm returned a missing field")?;
    // SAFETY: Getters return NUL-terminated strings valid until the handle or process exits.
    let text = unsafe { CStr::from_ptr(pointer) };
    Ok(text
        .to_str()
        .map_err(|_| Error("invalid libalpm text".into()))?
        .to_owned())
}

fn alpm_error(code: c_uint) -> String {
    // SAFETY: libalpm accepts any error discriminant and returns a static diagnostic.
    alpm_text(unsafe { alpm_strerror(code) }).unwrap_or_else(|_| "libalpm error".into())
}

fn c_string(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error("NUL in Pacman configuration".into()))
}

unsafe extern "C" fn answer(context: *mut c_void, question: *mut Question) {
    // SAFETY: The kind names the variant, whose fields stay valid during the callback.
    if unsafe { (*question).kind } == IMPORT_KEY
        && let Ok(key) = alpm_text(unsafe { (*question.cast::<KeyQuestion>()).fingerprint })
    {
        let _ = writeln!(io::stderr(), "missing key: {key}");
    }
    // SAFETY: All alpm question variants begin with a question kind and integer answer.
    let question = unsafe { &mut *question };
    let reviewed = matches!(question.kind, REPLACE_PKG | CONFLICT_PKG | CORRUPTED_PKG);
    question.answer = i32::from(reviewed);
    // Answer 0 takes the first provider, as Pacman does by default.
    if !reviewed && question.kind != SELECT_PROVIDER && !context.is_null() {
        // SAFETY: Live transactions pass a unique bool valid for the synchronous ALPM calls.
        unsafe { *context.cast::<bool>() = true };
    }
}

unsafe extern "C" fn log(_: *mut c_void, level: c_uint, format: *const c_char, args: *mut c_void) {
    if level == LOG_ERROR {
        let mut buffer = [0_u8; 4096];
        // SAFETY: libalpm supplies the format and va_list for this callback invocation.
        let count = unsafe { vsnprintf(buffer.as_mut_ptr().cast(), buffer.len(), format, args) };
        if let Ok(count) = usize::try_from(count) {
            let _ = writeln!(
                io::stderr(),
                "error: {}",
                String::from_utf8_lossy(&buffer[..count.min(buffer.len() - 1)]).trim_end()
            );
        }
    }
}

#[derive(Default)]
struct Repo<'a> {
    name: &'a str,
    servers: Vec<(&'a str, bool)>,
    database_optional: Option<bool>,
}

impl Session {
    fn setup(
        configuration: &str,
        db: &str,
        gpg: &str,
        cache: &str,
        mode: &str,
        live: bool,
        sync: bool,
    ) -> Result<Self> {
        let mut err = 0;
        // SAFETY: Initialize copies the paths; callbacks are static and use no context.
        unsafe {
            let handle = alpm_initialize(c"/".as_ptr(), c_string(db)?.as_ptr(), &mut err);
            let mut s = Self(
                NonNull::new(handle).ok_or_else(|| Error(alpm_error(err)))?,
                None,
            );
            s.check(alpm_option_set_logcb(handle, log, ptr::null_mut()))?;
            s.check(alpm_option_set_questioncb(handle, answer, ptr::null_mut()))?;
            s.check(alpm_option_set_gpgdir(handle, c_string(gpg)?.as_ptr()))?;
            s.check(alpm_option_add_cachedir(handle, c_string(cache)?.as_ptr()))?;
            if mode != "commit" {
                s.check(alpm_option_set_logfile(handle, c"/dev/null".as_ptr()))?;
            }
            s.configure(configuration, mode == "commit", sync)?;
            if mode == "commit" && !live {
                s.check(alpm_option_add_hookdir(
                    handle,
                    c"/run/rolling-inputs".as_ptr(),
                ))?;
            }
            Ok(s)
        }
    }

    fn check(&self, result: i32) -> Result<()> {
        if result == 0 {
            Ok(())
        } else {
            // SAFETY: The handle is live.
            Err(Error(alpm_error(unsafe { alpm_errno(self.0.as_ptr()) })))
        }
    }

    /// Let the packages that `released` accepts update although the configuration ignores
    /// them, and return the names of all packages that it ignores. Dependencies never ask
    /// about an ignored package, so the ignore settings themselves are replaced.
    fn release(
        &self,
        configuration: &str,
        released: &dyn Fn(&str) -> bool,
    ) -> Result<BTreeSet<String>> {
        let handle = self.0.as_ptr();
        let mut ignored = BTreeSet::new();
        let options = |key| {
            let lines = configuration
                .lines()
                .filter_map(|line| line.split_once(" = "));
            lines.filter_map(move |(option, value)| (option == key).then_some(value))
        };
        if options("IgnorePkg")
            .chain(options("IgnoreGroup"))
            .next()
            .is_none()
        {
            return Ok(ignored);
        }
        // SAFETY: All package and database pointers belong to this session.
        unsafe {
            let mut databases = vec![alpm_get_localdb(handle)];
            let mut cursor = alpm_get_syncdbs(handle);
            while let Some(node) = cursor.as_ref() {
                databases.push(node.data.cast());
                cursor = node.next;
            }
            for database in databases {
                let mut cursor = alpm_db_get_pkgcache(database);
                while let Some(node) = cursor.as_ref() {
                    if alpm_pkg_should_ignore(handle, node.data) != 0 {
                        ignored.insert(alpm_text(alpm_pkg_get_name(node.data))?);
                    }
                    cursor = node.next;
                }
            }
            for name in options("IgnorePkg") {
                alpm_option_remove_ignorepkg(handle, c_string(name)?.as_ptr());
            }
            for group in options("IgnoreGroup") {
                alpm_option_remove_ignoregroup(handle, c_string(group)?.as_ptr());
            }
            for name in &ignored {
                if !always_updates(name) && !released(name) {
                    self.check(alpm_option_add_ignorepkg(handle, c_string(name)?.as_ptr()))?;
                }
            }
        }
        Ok(ignored)
    }

    fn replacements(&self, names: &mut BTreeSet<String>) -> Result<()> {
        // SAFETY: The transaction owns each target and its list of alpm_depend_t replacements.
        unsafe {
            let mut cursor = alpm_trans_get_add(self.0.as_ptr());
            while let Some(node) = cursor.as_ref() {
                let mut replaces = alpm_pkg_get_replaces(node.data);
                while let Some(item) = replaces.as_ref() {
                    names.insert(alpm_text((*item.data.cast::<Dependency>()).name)?);
                    replaces = item.next;
                }
                cursor = node.next;
            }
        }
        Ok(())
    }

    /// Describe the prepared transaction.
    fn plan(
        &self,
        configuration: &str,
        repairs: &[runtime_repair::Candidate],
        ignored: &BTreeSet<String>,
        released: &dyn Fn(&str) -> bool,
    ) -> Result<Value> {
        let mut download_bytes = 0u64;
        let mut installed_bytes = 0u64;
        // SAFETY: The prepared transaction owns these lists and their packages.
        let mut plan = unsafe {
            let add = alpm_trans_get_add(self.0.as_ptr());
            let mut cursor = add;
            while let Some(node) = cursor.as_ref() {
                let bytes = u64::try_from(alpm_pkg_download_size(node.data))
                    .map_err(|_| Error("unknown archive size".into()))?;
                download_bytes = download_bytes
                    .checked_add(bytes)
                    .ok_or_else(|| Error("archive size overflow".into()))?;
                if let Ok(bytes) = u64::try_from(alpm_pkg_get_isize(node.data)) {
                    installed_bytes = installed_bytes.saturating_add(bytes);
                }
                cursor = node.next;
            }
            value!({
                "packages": package_rows(add, true)?,
                "removals": package_rows(alpm_trans_get_remove(self.0.as_ptr()), false)?,
                "download_bytes": download_bytes,
                "installed_bytes": installed_bytes,
            })
        };
        let held = held(&plan, ignored);
        let exceptions: Vec<_> = held
            .iter()
            .filter(|name| always_updates(name) || released(name))
            .collect();
        if exceptions.len() != held.len() {
            plan["released"] = value!(exceptions);
        }
        if !held.is_empty() {
            plan["held"] = value!(held);
        }
        if !repairs.is_empty() {
            plan["runtime_action"] = value!(runtime_repair::action(repairs, &plan)?);
        }
        for name in configuration
            .lines()
            .filter_map(|line| line.strip_prefix("HoldPkg = "))
        {
            require(
                !json::array(&plan["removals"])?
                    .iter()
                    .any(|r| r["name"] == name),
                &format!("Rolling transaction would remove held package {name}"),
            )?;
        }
        Ok(plan)
    }

    fn adopt_desktop(&self) -> Result<()> {
        // SAFETY: The registered repository and package belong to this live handle.
        unsafe {
            let db = self
                .1
                .ok_or_else(|| Error("migration repository was not registered".into()))?;
            let package = alpm_db_get_pkg(db.as_ptr(), c"enzimos-desktop-runtime".as_ptr());
            require(
                !package.is_null(),
                "managed desktop missing from migration repository",
            )?;
            self.check(alpm_add_pkg(self.0.as_ptr(), package))?;
            let local = alpm_get_localdb(self.0.as_ptr());
            require(!local.is_null(), "migration local database is unavailable")?;
            let bridge = alpm_db_get_pkg(local, c"enzimos-migration-bridge".as_ptr());
            require(!bridge.is_null(), "installed migration bridge is missing")?;
            self.check(alpm_remove_pkg(self.0.as_ptr(), bridge))
        }
    }

    fn overwrite(&self, review: &Value) -> Result<()> {
        for path in json::array(&review["adoption"]["overwrite"])? {
            let path = json::string(path)?;
            require(
                (path.starts_with("etc/") || path.starts_with("usr/"))
                    && path.split('/').all(|p| !matches!(p, "" | "." | ".."))
                    && path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./+@ -".contains(&b)),
                "migration overwrite must be a literal path",
            )?;
            // SAFETY: The live handle copies the exact path.
            self.check(unsafe {
                alpm_option_add_overwrite_file(self.0.as_ptr(), c_string(path)?.as_ptr())
            })?;
        }
        Ok(())
    }

    fn configure(&mut self, configuration: &str, commit: bool, sync: bool) -> Result<()> {
        let handle = self.0.as_ptr();
        let mut global = Repo::default();
        let mut repos = Vec::<Repo<'_>>::new();
        for line in configuration.lines() {
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if name != "options" {
                    repos.push(Repo {
                        name,
                        ..Repo::default()
                    });
                }
                continue;
            }
            let repo = repos.last_mut().unwrap_or(&mut global);
            let (option, argument) = line.split_once(" = ").unwrap_or((line, ""));
            match option {
                "" => {}
                "SigLevel" => match argument {
                    "DatabaseRequired" => repo.database_optional = Some(false),
                    "DatabaseOptional" => repo.database_optional = Some(true),
                    "PackageRequired" | "PackageTrustedOnly" | "DatabaseTrustedOnly" => {}
                    _ => return Err(Error(format!("Unsupported rolling SigLevel {argument}"))),
                },
                "Server" | "CacheServer" if !repo.name.is_empty() => {
                    repo.servers.push((argument, option == "CacheServer"));
                }
                _ if repo.name.is_empty() => {
                    let arg = c_string(argument)?;
                    // SAFETY: The handle is live and each libalpm string setter copies its argument.
                    self.check(unsafe {
                        match option {
                            "Architecture" => match argument {
                                "auto" => alpm_option_add_architecture(handle, c"x86_64".as_ptr()),
                                _ => alpm_option_add_architecture(handle, arg.as_ptr()),
                            },
                            "HookDir" => alpm_option_add_hookdir(handle, arg.as_ptr()),
                            "DownloadUser" => alpm_option_set_sandboxuser(handle, arg.as_ptr()),
                            "IgnorePkg" => alpm_option_add_ignorepkg(handle, arg.as_ptr()),
                            "IgnoreGroup" => alpm_option_add_ignoregroup(handle, arg.as_ptr()),
                            "UseSyslog" => alpm_option_set_usesyslog(handle, i32::from(commit)),
                            "NoExtract" => alpm_option_add_noextract(handle, arg.as_ptr()),
                            "NoUpgrade" => alpm_option_add_noupgrade(handle, arg.as_ptr()),
                            "CheckSpace" => alpm_option_set_checkspace(handle, 1),
                            "ParallelDownloads" => {
                                let count = argument
                                    .parse()
                                    .map_err(|_| Error("Invalid ParallelDownloads".into()))?;
                                alpm_option_set_parallel_downloads(handle, count)
                            }
                            "DisableDownloadTimeout" => {
                                alpm_option_set_disable_dl_timeout(handle, 1)
                            }
                            "DisableSandbox" => {
                                self.check(alpm_option_set_disable_sandbox_filesystem(handle, 1))?;
                                alpm_option_set_disable_sandbox_syscalls(handle, 1)
                            }
                            "DisableSandboxFilesystem" => {
                                alpm_option_set_disable_sandbox_filesystem(handle, 1)
                            }
                            "DisableSandboxSyscalls" => {
                                alpm_option_set_disable_sandbox_syscalls(handle, 1)
                            }
                            "LogFile" if commit => alpm_option_set_logfile(handle, arg.as_ptr()),
                            "LogFile" | "CacheDir" | "RootDir" | "DBPath" | "GPGDir"
                            | "HoldPkg" | "LocalFileSigLevel" | "RemoteFileSigLevel" | "Color"
                            | "ILoveCandy" | "NoProgressBar" | "VerbosePkgLists"
                            | "CleanMethod" => 0,
                            _ => {
                                return Err(Error(format!(
                                    "Pacman option not supported: {option}"
                                )));
                            }
                        }
                    })?;
                }
                "Usage" if argument == "All" => {}
                _ => {
                    return Err(Error(format!("Pacman option not supported: {option}")));
                }
            }
        }
        for repo in repos.into_iter().filter(|_| sync) {
            let mut siglevel = SIG_PACKAGE | SIG_DATABASE;
            if repo
                .database_optional
                .or(global.database_optional)
                .unwrap_or(true)
            {
                siglevel |= SIG_DATABASE_OPTIONAL;
            }
            let name = c_string(repo.name)?;
            // SAFETY: The handle owns the registered database and libalpm copies each server URL.
            unsafe {
                let db = alpm_register_syncdb(handle, name.as_ptr(), siglevel);
                if db.is_null() {
                    return self.check(-1);
                }
                if repo.name == "enzimos-os" {
                    self.1 = NonNull::new(db);
                }
                for (url, cache) in repo.servers {
                    let url = c_string(url)?;
                    self.check(if cache {
                        alpm_db_add_cache_server(db, url.as_ptr())
                    } else {
                        alpm_db_add_server(db, url.as_ptr())
                    })?;
                }
            }
        }
        Ok(())
    }
}

fn package_rows(mut list: *mut List, additions: bool) -> Result<Vec<Value>> {
    let mut rows = std::collections::BTreeMap::new();
    while let Some(node) = NonNull::new(list) {
        // SAFETY: The prepared transaction owns this libalpm list and its packages.
        let (name, row, next) = unsafe {
            let node = node.as_ref();
            let name = alpm_text(alpm_pkg_get_name(node.data))?;
            let version = alpm_text(alpm_pkg_get_version(node.data))?;
            let row = if additions {
                let db = alpm_pkg_get_db(node.data);
                require(!db.is_null(), "rolling package has no source database")?;
                let repo = alpm_text(alpm_db_get_name(db))?;
                let sha256 = alpm_text(alpm_pkg_get_sha256sum(node.data))?;
                require(
                    sha256.len() == 64
                        && sha256
                            .bytes()
                            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
                    "rolling package has no valid archive hash",
                )?;
                value!({"name":name,"version":version,"repo":repo,"sha256":sha256})
            } else {
                value!({"name":name,"version":version})
            };
            (name, row, node.next)
        };
        require(
            rows.insert(name, row).is_none(),
            "duplicate package in rolling transaction",
        )?;
        require(
            rows.len() <= 16384,
            "rolling transaction package count bound",
        )?;
        list = next;
    }
    Ok(rows.into_values().collect())
}

/// The system's own packages work only as one version, and later updates need newer keys.
fn always_updates(name: &str) -> bool {
    name.starts_with("enzimos-") || name == "archlinux-keyring"
}

/// Ignored packages that a plan updates or replaces.
fn held(plan: &Value, ignored: &BTreeSet<String>) -> Vec<String> {
    let names = |list: &str| {
        let rows = plan[list].as_array().into_iter().flatten();
        rows.filter_map(|row| row["name"].as_str())
            .filter(|name| ignored.contains(*name))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };
    let mut held = names("packages");
    held.extend(names("removals"));
    held.into_iter().collect()
}

fn conflicting_files(conflict: &FileConflict) -> Result<String> {
    let [path, package, other] =
        [conflict.file, conflict.target, conflict.owner].map(|text| alpm_text(text));
    let (path, package, other) = (path?, package?, other?);
    let path = path.trim_start_matches('/');
    Ok(if conflict.kind == FILECONFLICT_TARGET {
        format!("file in two packages: /{path} in {package} and {other}")
    } else if other.is_empty() {
        format!("file in the way: /{path} owned by no package")
    } else {
        format!("file in the way: /{path} owned by {other}")
    })
}

fn same_transaction(plan: &Value, review: &Value) -> bool {
    plan["packages"] == review["packages"]
        && plan["removals"] == review["removals"]
        && (review["databases"].get("enzimos-lapis").is_none()
            || (review["download_bytes"].is_u64()
                && plan["download_bytes"] == review["download_bytes"]))
}

struct Request<'a> {
    mode: &'a str,
    configuration: &'a str,
    db: &'a str,
    gpg: &'a str,
    cache: &'a str,
    expected: &'a str,
    live_review: Option<&'a str>,
    migration: bool,
    manual: *mut bool,
}

/// A transaction prepared on its own session, since a failed one cannot be prepared again.
struct Attempt {
    session: Session,
    ignored: BTreeSet<String>,
    plan: Result<Value>,
    blocked: BTreeSet<String>,
}

impl Attempt {
    fn prepare(request: &Request, released: &dyn Fn(&str) -> bool) -> Result<Self> {
        let &Request {
            mode,
            configuration,
            expected,
            live_review,
            migration,
            ..
        } = request;
        let session = Session::setup(
            configuration,
            request.db,
            request.gpg,
            request.cache,
            mode,
            live_review.is_some(),
            true,
        )?;
        let ignored = session.release(configuration, released)?;
        let handle = session.0.as_ptr();
        let flags = if mode == "download" { DOWNLOAD_ONLY } else { 0 };
        // SAFETY: The session owns the handle, and the caller's flag outlives the session.
        unsafe {
            session.check(alpm_trans_init(handle, flags))?;
            if let Some(digest) = live_review {
                session.check(alpm_option_set_questioncb(
                    handle,
                    answer,
                    request.manual.cast(),
                ))?;
                let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"alpm_enzimos_live_review".as_ptr());
                require(
                    !symbol.is_null(),
                    "managed libalpm admission adapter unavailable",
                )?;
                let bind: unsafe extern "C" fn(*mut Handle, *const c_char) -> i32 =
                    std::mem::transmute(symbol);
                let digest_c = c_string(digest)?;
                require(
                    bind(handle, digest_c.as_ptr()) == 0,
                    "managed libalpm review not accepted",
                )?;
                let review = json::decode(&fs::read(expected)?, MAX)?;
                enzimos_policy::live_update::verify_review(
                    &review,
                    digest,
                    configuration.as_bytes(),
                )?;
            }
            session.check(alpm_sync_sysupgrade(handle, 0))?;
            let repairs = if !migration && expected != "/dev/null" {
                let review = json::decode(&fs::read(expected)?, MAX)?;
                let repairs = runtime_repair::prepare(&session, &review)?;
                let cache = live_review.map(|_| std::path::Path::new(request.cache));
                runtime_repair::repeat(&session, &review, cache)?;
                repairs
            } else {
                Vec::new()
            };
            if migration {
                session.adopt_desktop()?;
            }
            let mut diagnostics = ptr::null_mut();
            let mut blocked = BTreeSet::new();
            let plan = match session.check(alpm_trans_prepare(handle, &mut diagnostics)) {
                Ok(()) => Ok(session.plan(configuration, &repairs, &ignored, released)?),
                Err(error) => {
                    if error.0 == "could not satisfy dependencies" && !ignored.is_empty() {
                        // ALPM_ERR_UNSATISFIED_DEPS returns a list of alpm_depmissing_t.
                        while let Some(item) = diagnostics.as_ref() {
                            let missing = &*item.data.cast::<Missing>();
                            for name in
                                [(*missing.dependency).name, missing.target, missing.causing]
                            {
                                if !name.is_null() {
                                    blocked.insert(alpm_text(name)?);
                                }
                            }
                            diagnostics = item.next;
                        }
                    }
                    Err(error)
                }
            };
            Ok(Self {
                blocked,
                session,
                ignored,
                plan,
            })
        }
    }

    fn ignored_blocks(&self) -> bool {
        !self.ignored.is_empty()
            && self.plan.as_ref().is_err_and(|error| {
                matches!(
                    error.0.as_str(),
                    "could not satisfy dependencies" | "conflicting dependencies"
                )
            })
    }
}

fn run() -> Result<ExitCode> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [mode, config, db, gpg, request] = args.as_slice()
        && mode == "ai-resolve"
    {
        let request = json::decode(&fs::read(request)?, MAX)?;
        let plan = ai_component::resolve(&fs::read_to_string(config)?, db, gpg, &request)?;
        serde_json::to_writer(io::stdout().lock(), &plan)
            .map_err(|error| Error(error.to_string()))?;
        return Ok(ExitCode::SUCCESS);
    }
    if let [mode, config, db, gpg, review] = args.as_slice()
        && mode == "ai-download"
    {
        unsafe { libc::umask(0o022) };
        let review = json::decode(&fs::read(review)?, MAX)?;
        ai_component::download(&fs::read_to_string(config)?, db, gpg, &review)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let [mode, config, active] = args.as_slice()
        && mode == "ai-component"
    {
        unsafe { libc::umask(0o022) };
        let active = json::decode(&fs::read(active)?, MAX)?;
        ai_component::commit(&fs::read_to_string(config)?, &active)?;
        return Ok(ExitCode::SUCCESS);
    }
    let (args, live_review) = match args.as_slice() {
        [common @ .., digest] if common.len() == 6 && common[0] == "live-commit" => {
            (common, Some(digest))
        }
        args => (args, None),
    };
    let (args, migration) = match args {
        [common @ .., flag] if flag == "migration" && common.len() == 6 => (common, true),
        common => (common, false),
    };
    let [mode, conf, db, gpg, cache, expected] = args else {
        return Err(Error(
            "Expected mode, configuration, DB, keyring, cache and review paths".into(),
        ));
    };
    let mode = if live_review.is_some() {
        "commit"
    } else {
        mode.as_str()
    };
    require(
        matches!(mode, "resolve" | "download" | "commit"),
        "Unknown rolling transaction mode",
    )?;
    // Private service umasks otherwise prevent Pacman's configured download user from traversing its output directory.
    unsafe { libc::umask(0o022) };
    let configuration = fs::read_to_string(conf)?;
    if live_review.is_some() {
        enzimos_policy::live_update::detach_running_view()?;
    }
    let mut manual_intervention = false;
    let manual = &raw mut manual_intervention;
    let attempt = |released: &dyn Fn(&str) -> bool| {
        Attempt::prepare(
            &Request {
                mode,
                configuration: &configuration,
                db,
                gpg,
                cache,
                expected,
                live_review: live_review.map(String::as_str),
                migration,
                manual,
            },
            released,
        )
    };
    let approved = if mode == "resolve" {
        Vec::new()
    } else {
        let review = json::decode(&fs::read(expected)?, MAX)?;
        let rows = review
            .get("released")
            .unwrap_or(&review["held"])
            .as_array()
            .into_iter()
            .flatten();
        rows.map(|name| json::string(name).map(str::to_owned))
            .collect::<Result<Vec<_>>>()?
    };
    let mut prepared = attempt(&|name| approved.iter().any(|held| held == name))?;
    // An ignored package must not keep everything else from updating.
    if mode == "resolve" && prepared.ignored_blocks() {
        let mut blocked = std::mem::take(&mut prepared.blocked);
        drop(prepared);
        let all = attempt(&|_| true)?;
        let mut affected = match &all.plan {
            Ok(plan) => held(plan, &all.ignored),
            Err(_) => {
                all.session.replacements(&mut blocked)?;
                blocked.extend(all.blocked.iter().cloned());
                blocked
                    .intersection(&all.ignored)
                    .chain(all.ignored.difference(&blocked))
                    .cloned()
                    .collect()
            }
        };
        affected.retain(|name| !always_updates(name));
        prepared = if affected.is_empty() {
            all
        } else {
            // Each session holds the lock of the database.
            drop(all);
            let mut single = None;
            for name in affected.iter().take(16) {
                if let Ok(one) = attempt(&|held| held == name)
                    && one.plan.is_ok()
                {
                    single = Some(one);
                    break;
                }
            }
            match single {
                Some(one) => one,
                None => attempt(&|_| true)?,
            }
        };
    }
    let Attempt { session, plan, .. } = prepared;
    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("Cannot prepare rolling transaction: {}", error.0);
            return Ok(ExitCode::from(3));
        }
    };
    let handle = session.0.as_ptr();
    let mut diagnostics = ptr::null_mut();
    // SAFETY: The transaction is prepared, compared and committed on the same open handle.
    unsafe {
        require(!*manual, "package resolution requires manual intervention")?;
        if mode == "resolve" {
            io::stdout().write_all(&json::canonical(&plan)?)?;
        } else {
            let review = json::decode(&fs::read(expected)?, MAX)?;
            if !same_transaction(&plan, &review) {
                eprintln!("Rolling transaction differs from the reviewed additions or removals");
                return Ok(ExitCode::from(4));
            }
            if let Some(digest) = live_review {
                enzimos_policy::live_update::verify_review(
                    &review,
                    digest,
                    configuration.as_bytes(),
                )?;
            }
            require(
                review["source"] == if migration { "migration" } else { "rolling" },
                "review source and transaction mode differ",
            )?;
            if migration && mode == "commit" {
                session.overwrite(&review)?;
            }
            if let Err(error) = session.check(alpm_trans_commit(handle, &mut diagnostics)) {
                if error.0 == "conflicting files"
                    && let Some(node) = diagnostics.as_ref()
                {
                    return Err(Error(conflicting_files(&*node.data.cast())?));
                }
                return Err(error);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {}", error.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_review_cannot_authorize_a_fresh_transfer() {
        let review = value!({
            "databases":{"enzimos-lapis":"signed"},
            "runtime_board":true, "download_bytes":0,
            "packages":[{"name":"enzimos-desktop-runtime","sha256":"reviewed"}],
            "removals":[]
        });
        let mut staging = review.clone();
        assert!(same_transaction(&staging, &review));
        staging["download_bytes"] = value!(512);
        assert!(!same_transaction(&staging, &review));
    }

    #[test]
    fn binds_archive_repository_version_and_removal_lists() {
        let plan = value!({
            "packages": [{"name":"new","version":"2-1","repo":"extra","sha256":"reviewed"}],
            "removals": [{"name":"old","version":"1-1"}],
        });
        let mut review = plan.clone();
        review["checked_at"] = value!(123);
        assert!(same_transaction(&plan, &review));

        for (pointer, changed) in [
            ("/packages/0/sha256", value!("different")),
            ("/packages/0/repo", value!("core")),
            ("/packages/0/version", value!("3-1")),
            ("/removals/0/version", value!("1-2")),
            ("/removals/0/name", value!("other")),
            ("/removals", value!([])),
            ("/removals", Value::Null),
        ] {
            let mut changed_review = review.clone();
            *changed_review.pointer_mut(pointer).unwrap() = changed;
            assert!(!same_transaction(&plan, &changed_review), "{pointer}");
        }
    }
}
