// SPDX-License-Identifier: MIT
use super::{Session, alpm::*, c_string, package_rows, same_transaction};
use enzimos_platform::{Error, Result, ai_components, json, require};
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

fn prepare(
    session: &Session,
    configuration: &str,
    install: Option<&str>,
    removals: &[&str],
    flags: i32,
) -> Result<Value> {
    let handle = session.0.as_ptr();
    let mut manual_intervention = false;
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
                let name = c_string(name)?;
                require(
                    alpm_db_get_pkg(local, name.as_ptr()).is_null(),
                    "job-plan-changed",
                )?;
                let repo = session
                    .1
                    .ok_or_else(|| Error("enzimOS repository unavailable".into()))?;
                let package = alpm_db_get_pkg(repo.as_ptr(), name.as_ptr());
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
                if install.is_some() {
                    eprintln!("optional component resolution: {error}");
                    return Err(Error("ai-update-required".into()));
                }
                return Err(error);
            }
            require(!manual_intervention, "ai-update-required")?;
            let removed = package_rows(alpm_trans_get_remove(handle), false)?;
            if install.is_some() {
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

fn owned_removals<'a>(name: &'a str, rows: &'a [Value], owned: &Value) -> Result<Vec<&'a str>> {
    let mut selected = vec![name];
    for row in rows {
        let candidate = json::string(&row["name"])?;
        if candidate != name
            && !ai_components::COMPONENTS
                .iter()
                .any(|row| row.package == candidate)
            && owned[candidate].is_string()
        {
            selected.push(candidate);
        }
    }
    Ok(selected)
}

pub(super) fn resolve(configuration: &str, db: &str, gpg: &str, request: &Value) -> Result<Value> {
    let name = json::string(&request["package"])?;
    let installing = request["change"] == "install";
    let setup = || Session::setup(configuration, db, gpg, CACHE, "resolve", false, installing);
    if installing {
        return prepare(&setup()?, configuration, Some(name), &[], 0);
    }
    // Use the recursive result solely to discover unshared dependencies. The reviewed
    // transaction and the live commit both explicitly name the authorized packages.
    let recursive = prepare(&setup()?, configuration, None, &[name], RECURSE);
    if let Ok(recursive) = recursive {
        let targets = owned_removals(
            name,
            json::array(&recursive["removals"])?,
            &request["owned"],
        )?;
        if targets.len() > 1
            && let Ok(plan) = prepare(&setup()?, configuration, None, &targets, 0)
        {
            return Ok(plan);
        }
    }
    prepare(&setup()?, configuration, None, &[name], 0)
}

pub(super) fn download(configuration: &str, db: &str, gpg: &str, plan: &Value) -> Result<()> {
    let name = json::string(&plan["package"])?;
    let session = Session::setup(configuration, db, gpg, CACHE, "download", false, true)?;
    let prepared = prepare(&session, configuration, Some(name), &[], DOWNLOAD_ONLY)?;
    require(same_transaction(&prepared, plan), "job-plan-changed")?;
    let mut diagnostics = ptr::null_mut();
    // SAFETY: This handle owns the disposable database and the download-only transaction.
    session.check(unsafe { alpm_trans_commit(session.0.as_ptr(), &mut diagnostics) })
}

pub(super) fn commit(configuration: &str, active: &Value) -> Result<()> {
    require(
        enzimos_policy::live_update::managed()?,
        "managed live update mode disabled",
    )?;
    let plan = &active["plan"];
    let name = json::string(&plan["package"])?;
    require(
        ai_components::COMPONENTS
            .iter()
            .any(|row| row.package == name),
        "unknown AI component",
    )?;
    let installing = plan["change"] == "install";
    if installing {
        require(
            ai_components::detect()
                .iter()
                .any(|row| row.package == name),
            "job-plan-changed",
        )?;
        private_sync(Path::new(json::string(&active["sync"])?))?;
    }
    let session = Session::setup(
        configuration,
        LOCAL_DB,
        GPG,
        CACHE,
        "commit",
        true,
        installing,
    )?;
    let removals = json::array(&plan["removals"])?
        .iter()
        .map(|row| json::string(&row["name"]))
        .collect::<Result<Vec<_>>>()?;
    let prepared = prepare(
        &session,
        configuration,
        installing.then_some(name),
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
}
