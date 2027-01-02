// SPDX-License-Identifier: MIT
//! Explicit installation capability for non-EFI boot publication.

use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::Value;
use std::{path::Path, time::Duration};

const CONFIG: &str = "/etc/enzimos/boot-management.json";
const PUBLISHER: &str = "/usr/lib/enzimos-lapis/republisher/republish.py";
pub(crate) const STAGER: &str = "/usr/lib/enzimos-lapis/republisher/stage.py";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Management {
    Existing,
    Depthcharge,
}

fn select(record: Option<&Value>, vendor: &str, board: &str, efi: bool) -> Result<Management> {
    let Some(record) = record else {
        return Ok(Management::Existing);
    };
    json::fields(record, "schema provider")?;
    require(
        record["schema"] == 1 && record["provider"] == "depthcharge-android-v4",
        "unsupported boot management capability",
    )?;
    require(
        vendor.trim() == "Google" && matches!(board.trim(), "Lapis" | "Ruby" | "Moonstone") && !efi,
        "depthcharge boot management requires a supported Googlebook installation in depthcharge mode",
    )?;
    Ok(Management::Depthcharge)
}

pub(crate) fn observe() -> Result<Management> {
    match std::fs::symlink_metadata(CONFIG) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Management::Existing);
        }
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    let bytes = files::read(Path::new(CONFIG), 4096, Some(0), true)?;
    let record = json::decode(&bytes, 4096)?;
    let vendor = std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")?;
    let board = std::fs::read_to_string("/sys/class/dmi/id/product_name")?;
    select(
        Some(&record),
        &vendor,
        &board,
        Path::new("/sys/firmware/efi").try_exists()?,
    )
}

/// Whether this installation explicitly delegates boot publication to depthcharge.
///
/// # Errors
/// Refuses a malformed record or hardware inconsistent with the capability.
pub fn depthcharge() -> Result<bool> {
    Ok(observe()? == Management::Depthcharge)
}

pub(crate) fn publisher(
    args: &[&str],
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    require(
        observe()? == Management::Depthcharge,
        "depthcharge capability changed",
    )?;
    let bin = Path::new("/usr/bin");
    let parent = files::directory(bin, Some(0))?;
    let python = bin.join("python3").canonicalize()?;
    let executable = python
        .strip_prefix(bin)
        .map_err(|_| Error("unexpected system Python path".into()))?;
    let interpreter = files::open_relative(&parent, executable)?;
    let script = files::directory(Path::new("/usr/lib/enzimos-lapis/republisher"), Some(0))?;
    let script = files::open_relative(&script, Path::new("republish.py"))?;
    files::read_file(&script, 128 * 1024, Some(0), true)?;
    let mut command = vec!["-I", "-B", PUBLISHER];
    // Isolated Python omits the script directory; the runtime adds its own trusted imports.
    command.extend_from_slice(args);
    let output = process::run_pinned_with_checkpoint(
        "/usr/bin/python3",
        &interpreter,
        &command,
        &[],
        Duration::from_secs(300),
        128 * 1024,
        &[],
        checkpoint,
    )?;
    if !output.status.success() {
        return Err(Error(process::refusal(PUBLISHER, &output)));
    }
    json::decode(&output.stdout, 8192)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_recorded_googlebook_install_changes_the_existing_path() {
        let marker = json!({"schema":1,"provider":"depthcharge-android-v4"});
        assert!(select(None, "Google", "Lapis", false).is_ok_and(|v| v == Management::Existing));
        assert!(select(None, "", "", true).is_ok_and(|v| v == Management::Existing));
        for model in ["Lapis\n", "Ruby", "Moonstone"] {
            assert!(
                select(Some(&marker), "Google\n", model, false)
                    .is_ok_and(|v| v == Management::Depthcharge)
            );
            assert!(select(Some(&marker), "Google", model, true).is_err());
            assert!(select(Some(&marker), "Other", model, false).is_err());
        }
        assert!(select(Some(&marker), "Google", "Other", false).is_err());
        assert!(
            select(
                Some(&json!({"schema":2,"provider":"depthcharge-android-v4"})),
                "Google",
                "Lapis",
                false
            )
            .is_err()
        );
    }
}
