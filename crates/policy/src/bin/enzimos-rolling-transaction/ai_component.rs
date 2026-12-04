// SPDX-License-Identifier: MIT
use super::{Session, alpm::*, c_string};
use enzimos_platform::{Error, Result, ai_components, require};
use std::{ffi::c_char, ptr};

pub(super) fn commit(configuration: &str, action: &str, name: &str) -> Result<()> {
    require(
        enzimos_policy::live_update::managed()?,
        "managed live update mode disabled",
    )?;
    require(
        ai_components::COMPONENTS
            .iter()
            .any(|row| row.package == name),
        "unknown AI component",
    )?;
    let installing = match action {
        "install" => true,
        "remove" => false,
        _ => return Err(Error("unknown AI component action".into())),
    };
    let session = Session::setup(
        configuration,
        "/var/lib/pacman",
        "/etc/pacman.d/gnupg",
        "/var/cache/pacman/pkg",
        "commit",
        true,
        installing,
    )?;
    let handle = session.0.as_ptr();
    let name_c = c_string(name)?;
    let mut manual_intervention = false;
    // SAFETY: All package pointers come from the same live handle, which owns the transaction.
    unsafe {
        session.check(alpm_option_set_questioncb(
            handle,
            super::answer,
            (&raw mut manual_intervention).cast(),
        ))?;
        session.check(alpm_trans_init(
            handle,
            if installing { 0 } else { RECURSE },
        ))?;
        let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"alpm_enzimos_live_component".as_ptr());
        require(
            !symbol.is_null(),
            "managed AI package admission is unavailable",
        )?;
        let bind: unsafe extern "C" fn(*mut Handle, *const c_char) -> i32 =
            std::mem::transmute(symbol);
        require(
            bind(handle, name_c.as_ptr()) == 0,
            "could not bind the AI component",
        )?;
        let local = alpm_get_localdb(handle);
        require(!local.is_null(), "local package database unavailable")?;
        let installed = alpm_db_get_pkg(local, name_c.as_ptr());
        if installing {
            require(installed.is_null(), "AI component is already installed")?;
            let repo = session
                .1
                .ok_or_else(|| Error("enzimOS repository unavailable".into()))?;
            let candidate = alpm_db_get_pkg(repo.as_ptr(), name_c.as_ptr());
            require(!candidate.is_null(), "AI component is not published")?;
            session.check(alpm_add_pkg(handle, candidate))?;
        } else {
            require(!installed.is_null(), "AI component is already removed")?;
            session.check(alpm_remove_pkg(handle, installed))?;
        }
        let mut diagnostics = ptr::null_mut();
        session.check(alpm_trans_prepare(handle, &mut diagnostics))?;
        require(
            !manual_intervention,
            "AI component requires package intervention",
        )?;
        if installing {
            require(
                alpm_trans_get_remove(handle).is_null(),
                "ai-update-required",
            )?;
            let mut cursor = alpm_trans_get_add(handle);
            while let Some(node) = cursor.as_ref() {
                require(
                    alpm_db_get_pkg(local, alpm_pkg_get_name(node.data)).is_null(),
                    "ai-update-required",
                )?;
                cursor = node.next;
            }
            require(
                ai_components::detect()
                    .iter()
                    .any(|row| row.package == name),
                "AI component no longer matches detected hardware",
            )?;
        }
        let removals = super::package_rows(alpm_trans_get_remove(handle), false)?;
        for name in configuration
            .lines()
            .filter_map(|line| line.strip_prefix("HoldPkg = "))
        {
            require(
                !removals.iter().any(|row| row["name"] == name),
                "AI removal includes a held package",
            )?;
        }
        session.check(alpm_trans_commit(handle, &mut diagnostics))
    }
}
