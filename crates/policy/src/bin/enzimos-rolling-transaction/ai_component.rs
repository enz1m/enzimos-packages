// SPDX-License-Identifier: MIT
use super::{Session, alpm::*, c_string, package_rows, same_transaction};
use enzimos_platform::{Error, Result, json, require};
use serde_json::{Value, json as value};
use std::{ffi::c_char, os::unix::fs::DirBuilderExt, path::Path, ptr};

const LOCAL_DB: &str = "/var/lib/pacman";
const CACHE: &str = "/var/cache/pacman/pkg";
const GPG: &str = "/etc/pacman.d/gnupg";

fn private_sync(source: &Path) -> Result<()> {
    let source = c_string(
        source
            .to_str()
            .ok_or_else(|| Error("sync path encoding".into()))?,
    )?;
    let target = c"/var/lib/pacman/sync";
    // A system that has never synchronized pacman has no mount point yet.
    let directory = Path::new(LOCAL_DB).join("sync");
    match std::fs::DirBuilder::new().mode(0o755).create(&directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error.into()),
        _ => {}
    }
    require(
        std::fs::symlink_metadata(&directory)?.is_dir(),
        "pacman sync directory required",
    )?;
    // SAFETY: The strings live for the calls. Only this process and its children see the bind.
    let result = unsafe {
        libc::unshare(libc::CLONE_NEWNS) == 0
            && libc::mount(
                ptr::null(),
                c"/".as_ptr(),
                ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                ptr::null(),
            ) == 0
            && libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            ) == 0
            && libc::mount(
                ptr::null(),
                target.as_ptr(),
                ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                ptr::null(),
            ) == 0
    };
    if result {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

/// A sync package by name, from the databases that `serves` accepts, in configuration order.
///
/// # Safety
///
/// The handle must be live; the returned package belongs to it.
pub(super) unsafe fn sync_package(
    handle: *mut Handle,
    name: &std::ffi::CStr,
    serves: &dyn Fn(&str) -> bool,
) -> Result<*mut Pkg> {
    // SAFETY: The caller guarantees a live handle; the list and databases belong to it.
    unsafe {
        let mut cursor = alpm_get_syncdbs(handle);
        while let Some(node) = cursor.as_ref() {
            let db = node.data.cast::<Db>();
            if serves(&super::alpm_text(alpm_db_get_name(db))?) {
                let package = alpm_db_get_pkg(db, name.as_ptr());
                if !package.is_null() {
                    return Ok(package);
                }
            }
            cursor = node.next;
        }
    }
    Ok(ptr::null_mut())
}

/// Kernel header packages are the only further packages a request may add by name.
fn extra_allowed(name: &str) -> bool {
    name.strip_suffix("-headers").is_some_and(|base| {
        !base.is_empty()
            && base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    }) || enzimos_platform::hardware_drivers::repository(name).is_some()
}

fn prepare(
    session: &Session,
    configuration: &str,
    install: Option<&str>,
    extras: &[&str],
    removals: &[&str],
    flags: i32,
) -> Result<Value> {
    let handle = session.0.as_ptr();
    let mut manual_intervention = false;
    let adding = install.is_some() || !extras.is_empty();
    // SAFETY: Package pointers belong to this session. The callback context lives through prepare.
    let result = unsafe {
        session.check(alpm_option_set_questioncb(
            handle,
            super::answer,
            (&raw mut manual_intervention).cast(),
        ))?;
        (|| {
            session.check(alpm_trans_init(handle, flags))?;
            let local = alpm_get_localdb(handle);
            require(!local.is_null(), "local package database unavailable")?;
            if let Some(name) = install {
                let cname = c_string(name)?;
                require(
                    alpm_db_get_pkg(local, cname.as_ptr()).is_null(),
                    "job-plan-changed",
                )?;
                let package = match enzimos_platform::mesh_providers::optional_repository(name) {
                    Some(repository) => sync_package(handle, &cname, &|db| repository.serves(db))?,
                    None => {
                        let repo = session
                            .1
                            .ok_or_else(|| Error("enzimOS repository unavailable".into()))?;
                        alpm_db_get_pkg(repo.as_ptr(), cname.as_ptr())
                    }
                };
                require(!package.is_null(), "ai-component-unpublished")?;
                session.check(alpm_add_pkg(handle, package))?;
            }
            for name in extras {
                require(extra_allowed(name), "job-plan-invalid")?;
                let cname = c_string(name)?;
                require(
                    alpm_db_get_pkg(local, cname.as_ptr()).is_null(),
                    "job-plan-changed",
                )?;
                let serves = |db: &str| match enzimos_platform::hardware_drivers::repository(name) {
                    Some(repository) => repository.serves(db),
                    None => true,
                };
                let package = sync_package(handle, &cname, &serves)?;
                require(!package.is_null(), "ai-component-unpublished")?;
                session.check(alpm_add_pkg(handle, package))?;
            }
            for name in removals {
                let name = c_string(name)?;
                let package = alpm_db_get_pkg(local, name.as_ptr());
                require(!package.is_null(), "job-plan-changed")?;
                session.check(alpm_remove_pkg(handle, package))?;
            }
            let mut diagnostics = ptr::null_mut();
            if let Err(error) = session.check(alpm_trans_prepare(handle, &mut diagnostics)) {
                if adding {
                    eprintln!("optional component resolution: {error}");
                    return Err(Error("ai-update-required".into()));
                }
                return Err(error);
            }
            require(!manual_intervention, "ai-update-required")?;
            let removed = package_rows(alpm_trans_get_remove(handle), false)?;
            if adding {
                require(removed.is_empty(), "ai-update-required")?;
                let mut cursor = alpm_trans_get_add(handle);
                while let Some(node) = cursor.as_ref() {
                    require(
                        alpm_db_get_pkg(local, alpm_pkg_get_name(node.data)).is_null(),
                        "ai-update-required",
                    )?;
                    cursor = node.next;
                }
            }
            for name in configuration
                .lines()
                .filter_map(|line| line.strip_prefix("HoldPkg = "))
            {
                require(
                    !removed.iter().any(|row| row["name"] == name),
                    "AI removal includes a held package",
                )?;
            }
            Ok(
                value!({"packages": package_rows(alpm_trans_get_add(handle), true)?, "removals": removed}),
            )
        })()
    };
    // SAFETY: Reset before the bool goes out of scope, including on prepare failures.
    session.check(unsafe { alpm_option_set_questioncb(handle, super::answer, ptr::null_mut()) })?;
    result
}

fn extras(request: &Value) -> Result<Vec<&str>> {
    let Some(rows) = request["extras"].as_array() else {
        return Ok(Vec::new());
    };
    require(rows.len() <= 8, "job-plan-invalid")?;
    rows.iter().map(json::string).collect()
}

/// The package to name in the transaction, or none when only extras are added.
fn named<'a>(request: &'a Value, name: &'a str) -> Option<&'a str> {
    (request["change"] == "install").then_some(name)
}

fn owned_removals<'a>(name: &'a str, rows: &'a [Value], owned: &Value) -> Result<Vec<&'a str>> {
    let mut selected = vec![name];
    for row in rows {
        let candidate = json::string(&row["name"])?;
        if candidate != name
            && !enzimos_policy::ai_components::optional_package(candidate)
            && owned[candidate].is_string()
        {
            selected.push(candidate);
        }
    }
    Ok(selected)
}

pub(super) fn resolve(configuration: &str, db: &str, gpg: &str, request: &Value) -> Result<Value> {
    let name = json::string(&request["package"])?;
    let extras = extras(request)?;
    let adding = match request["change"].as_str() {
        Some("install" | "headers") => true,
        Some("remove") => false,
        _ => return Err(Error("job-plan-invalid".into())),
    };
    require(
        request["change"] != "headers" || !extras.is_empty(),
        "job-plan-invalid",
    )?;
    let setup = || Session::setup(configuration, db, gpg, CACHE, "resolve", false, adding);
    if adding {
        return prepare(
            &setup()?,
            configuration,
            named(request, name),
            &extras,
            &[],
            0,
        );
    }
    // Use the recursive result solely to discover unshared dependencies. The reviewed
    // transaction and the live commit both explicitly name the authorized packages.
    // Kernel headers the driver brought are removed with it when nothing else needs them.
    let mut first = vec![name];
    first.extend(extras.iter().filter(|extra| extra.ends_with("-headers")));
    let recursive = prepare(&setup()?, configuration, None, &[], &first, RECURSE);
    if let Ok(recursive) = recursive {
        let targets = owned_removals(
            name,
            json::array(&recursive["removals"])?,
            &request["owned"],
        )?;
        if targets.len() > 1
            && let Ok(plan) = prepare(&setup()?, configuration, None, &[], &targets, 0)
        {
            return Ok(plan);
        }
    }
    prepare(&setup()?, configuration, None, &[], &[name], 0)
}

pub(super) fn download(configuration: &str, db: &str, gpg: &str, plan: &Value) -> Result<()> {
    let name = json::string(&plan["package"])?;
    let extras = extras(plan)?;
    let session = Session::setup(configuration, db, gpg, CACHE, "download", false, true)?;
    let prepared = prepare(
        &session,
        configuration,
        named(plan, name),
        &extras,
        &[],
        DOWNLOAD_ONLY,
    )?;
    require(same_transaction(&prepared, plan), "job-plan-changed")?;
    let mut diagnostics = ptr::null_mut();
    // SAFETY: This handle owns the disposable database and the download-only transaction.
    session.check(unsafe { alpm_trans_commit(session.0.as_ptr(), &mut diagnostics) })
}

fn commit_allowed(managed: bool, depthcharge_ai: bool, name: &str, extras: &[&str]) -> Result<()> {
    if managed {
        require(
            enzimos_policy::ai_components::optional_package(name),
            "unknown AI component",
        )?;
        return Ok(());
    }
    require(depthcharge_ai, "managed live update mode disabled")?;
    require(
        enzimos_policy::ai_components::ai_package(name) && extras.is_empty(),
        "only AI components are allowed without managed live updates",
    )
}

pub(super) fn commit(configuration: &str, active: &Value) -> Result<()> {
    let managed = enzimos_policy::live_update::managed()?;
    let depthcharge_ai = !managed && enzimos_policy::ai_components::ai_enabled()?;
    let plan = &active["plan"];
    let name = json::string(&plan["package"])?;
    let extras = extras(plan)?;
    commit_allowed(managed, depthcharge_ai, name, &extras)?;
    let installing = plan["change"] == "install";
    let adding = plan["change"] != "remove";
    if installing {
        require(
            enzimos_policy::ai_components::optional_detected(name),
            "job-plan-changed",
        )?;
    }
    if adding {
        private_sync(Path::new(json::string(&active["sync"])?))?;
    }
    let session = Session::setup(configuration, LOCAL_DB, GPG, CACHE, "commit", true, adding)?;
    let removals = json::array(&plan["removals"])?
        .iter()
        .map(|row| json::string(&row["name"]))
        .collect::<Result<Vec<_>>>()?;
    let prepared = prepare(
        &session,
        configuration,
        named(plan, name),
        if adding { &extras } else { &[] },
        &removals,
        0,
    )?;
    require(same_transaction(&prepared, plan), "job-plan-changed")?;
    let handle = session.0.as_ptr();
    let name = c_string(name)?;
    let digest = c_string(&json::sha256(&json::canonical(active)?))?;
    let mut diagnostics = ptr::null_mut();
    // SAFETY: The handle owns the prepared transaction. Both adapter setters have the same ABI.
    unsafe {
        if managed {
            for (symbol, value) in [
                (c"alpm_enzimos_live_component", &name),
                (c"alpm_enzimos_live_review", &digest),
            ] {
                let symbol = libc::dlsym(libc::RTLD_DEFAULT, symbol.as_ptr());
                require(
                    !symbol.is_null(),
                    "managed AI package admission is unavailable",
                )?;
                let bind: unsafe extern "C" fn(*mut Handle, *const c_char) -> i32 =
                    std::mem::transmute(symbol);
                require(
                    bind(handle, value.as_ptr()) == 0,
                    "could not bind the reviewed AI plan",
                )?;
            }
        } else {
            enzimos_policy::ai_components::mark_depthcharge_commit_entered()?;
        }
        session.check(alpm_trans_commit(handle, &mut diagnostics))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_owned_exclusive_dependencies_become_explicit_removal_targets() {
        let recursive = [
            value!({"name":"enzimos-openvino-npu"}),
            value!({"name":"existing"}),
            value!({"name":"owned"}),
            value!({"name":"enzimos-openvino"}),
        ];
        assert_eq!(
            owned_removals(
                "enzimos-openvino-npu",
                &recursive,
                &value!({"owned":"digest","enzimos-openvino":"digest"})
            )
            .unwrap(),
            ["enzimos-openvino-npu", "owned"]
        );
    }

    #[test]
    fn a_changed_archive_or_an_extra_removal_requires_new_approval() {
        let approved = value!({"packages":[{"name":"ai", "sha256":"old"}], "removals":[]});
        for changed in [
            value!({"packages":[{"name":"ai", "sha256":"new"}], "removals":[]}),
            value!({"packages":[{"name":"ai", "sha256":"old"}], "removals":[{"name":"extra"}]}),
        ] {
            assert!(!same_transaction(&changed, &approved));
        }
    }

    #[test]
    fn depthcharge_commit_boundary_admits_only_ai_packages_without_extras() {
        assert!(commit_allowed(false, true, "enzimos-openvino-npu", &[]).is_ok());
        assert!(commit_allowed(false, true, "enzimos-openvino", &[]).is_ok());
        assert!(commit_allowed(false, false, "enzimos-openvino-npu", &[]).is_err());
        assert!(commit_allowed(false, true, "enzimos-openvino-npu", &["linux-headers"]).is_err());
        assert!(commit_allowed(false, true, "tailscale", &[]).is_err());
        assert!(commit_allowed(false, true, "netbird", &[]).is_err());
        assert!(commit_allowed(false, true, "nvidia-open-dkms", &[]).is_err());
        assert!(commit_allowed(true, false, "tailscale", &[]).is_ok());
    }
}
