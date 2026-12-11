// SPDX-License-Identifier: MIT
//! Kernel command line options that bind a root subvolume and enzimOS markers.
use crate::identity::safe_id;
use crate::kernel_arguments::{self, Edit};
use enzimos_platform::{Error, Result, require};
/// Kernel options `options` bound to root `subvolume`.
///
/// # Errors
///
/// Fails when the options are invalid, already bind another subvolume
/// ambiguously, or would exceed the kernel's command line limit once bound.
pub fn root_options(options: &str, subvolume: &str) -> Result<String> {
    safe_id(subvolume)?;
    require(
        options.len() <= 4096 && !options.chars().any(|c| c.is_control() && c != '\t'),
        "invalid root boot options",
    )?;
    let found = kernel_arguments::arguments(options)
        .iter()
        .filter(|argument| argument.parameter && argument.key() == Some("rootflags"))
        .count();
    require(found == 1, "one explicit rootflags value required")?;
    let mut bound = false;
    let mut empty = false;
    let result = kernel_arguments::edit(options, |argument| {
        let Some(("rootflags", Some(flags), quoting)) = argument.parts() else {
            return Edit::Keep;
        };
        bound = true;
        let mut flags = flags
            .split(',')
            .filter(|s| !s.starts_with("subvol=") && !s.starts_with("subvolid="))
            .collect::<Vec<_>>();
        empty |= flags.iter().any(|s| s.is_empty());
        let root = format!("subvol={subvolume}");
        flags.push(&root);
        Edit::Replace(quoting.write("rootflags", &flags.join(",")))
    });
    require(!empty, "empty root mount option")?;
    require(bound, "one explicit rootflags value required")?;
    kernel_arguments::bounded(result)
}
pub(crate) fn generation_options(options: &str, generation: &str) -> Result<String> {
    safe_id(generation)?;
    require(
        options.len() <= 4096 && !options.chars().any(|c| c.is_control() && c != '\t'),
        "invalid boot options",
    )?;
    let kept = kernel_arguments::edit(options, |argument| {
        if argument.key() == Some("enzimos.generation") {
            Edit::Drop
        } else {
            Edit::Keep
        }
    });
    kernel_arguments::append(&kept, &format!("enzimos.generation={generation}"))
}
/// The root subvolume named by `options`.
///
/// # Errors
///
/// Fails without exactly one named root subvolume.
pub fn subvolume_from_options(options: &str) -> Result<String> {
    let values = kernel_arguments::arguments(options)
        .into_iter()
        .filter(|argument| argument.parameter)
        .filter_map(|argument| match argument.key_value() {
            Some(("rootflags", flags)) => Some(flags),
            _ => None,
        })
        .collect::<Vec<_>>();
    require(values.len() == 1, "one explicit rootflags value required")?;
    let flags = values[0].split(',').collect::<Vec<_>>();
    require(
        !flags.iter().any(|s| s.starts_with("subvolid=")),
        "named root binding required",
    )?;
    let roots = flags
        .iter()
        .filter_map(|s| s.strip_prefix("subvol="))
        .collect::<Vec<_>>();
    require(roots.len() == 1, "one named root subvolume required")?;
    Ok(safe_id(roots[0])?.into())
}
/// Value of the enzimOS boot marker `key` in `cmdline`.
///
/// # Errors
///
/// Fails for unknown keys or without exactly one marker.
pub fn marker(cmdline: &str, key: &str) -> Result<String> {
    require(
        cmdline.len() <= 65536
            && matches!(key, "enzimos.generation" | "enzimos.staged" | "enzimos.run"),
        "boot marker key/bound",
    )?;
    let found = kernel_arguments::arguments(cmdline)
        .iter()
        .filter(|argument| argument.parameter)
        .filter_map(|argument| argument.key_value().filter(|(k, _)| *k == key))
        .map(|(_, value)| value)
        .collect::<Vec<_>>();
    if found.len() != 1 {
        return Err(Error("one actual boot marker required".into()));
    }
    Ok(safe_id(found[0])?.into())
}
