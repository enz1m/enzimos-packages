// SPDX-License-Identifier: MIT
//! Generation of the boot menu material from installed loader entries.
use crate::live_update::install_update;
use enzimos_platform::{Error, Result, files, require};
use std::collections::BTreeMap;
use std::path::Path;

/// Menu title of the installed version while its update can still be left.
pub(crate) const MEDIA_VERSION: &str = "enzimOS (from installer)";

/// Fields of a loader configuration file, by key.
pub fn parse(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::<String, Vec<String>>::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(index) = line.find(char::is_whitespace) {
            let (key, value) = line.split_at(index);
            let value = value.trim();
            if !value.is_empty() {
                result
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
        }
    }
    result
}
fn entry_name(s: &str) -> bool {
    s.ends_with(".conf")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._@+-".contains(&c))
}
fn read(path: &Path) -> Result<String> {
    String::from_utf8(files::read(path, 65536, Some(0), true)?)
        .map_err(|_| Error("invalid boot entry text".into()))
}
fn tools(names: &[&str]) -> Vec<String> {
    let mut names = names.to_vec();
    names.resize(23, "gptsync");
    vec![
        format!("showtools {}", names.join(",")),
        "dont_scan_tools gptsync.efi,gptsync_x64.efi,gptsync_ia32.efi,gptsync_aa64.efi".into(),
    ]
}
fn lines(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).into()).collect()
}
/// Boot menu files for the ESP at `boot`, optionally with a pending restore entry.
///
/// # Errors
///
/// Fails unless the caller is Root, or when the loader configuration or entries are missing or
/// ambiguous.
pub fn material(boot: &Path, restore_pending: bool) -> Result<BTreeMap<String, Vec<u8>>> {
    require(
        enzimos_platform::process_identity::effective_uid() == 0,
        "Root boot configuration writer required",
    )?;
    let directory = boot.join("EFI/enzimos");
    files::directory(&directory, Some(0))?;
    let loader = files::directory(&boot.join("loader"), Some(0))?;
    let config = files::optional_relative(&loader, Path::new("loader.conf"))?
        .map(|file| {
            let bytes = files::read_file(&file, 65536, Some(0), true)?;
            String::from_utf8(bytes).map_err(|_| Error("invalid loader configuration".into()))
        })
        .transpose()?
        .unwrap_or_default();
    let variable = if boot == Path::new("/boot") {
        // Another system's choice, such as `@saved` or its own entry, names nothing to show here.
        crate::loader_default::raw_variable("LoaderEntryDefault")?.filter(|id| {
            crate::loader_default::names_entry(id) && boot.join("loader/entries").join(id).is_file()
        })
    } else {
        None
    };
    let mut default = variable
        .or(crate::loader_default::literal(&config)?)
        .unwrap_or_else(|| "linux.conf".to_owned());
    if restore_pending && default.starts_with("enzimos-recovery-run-") {
        let runs =
            crate::recovery_journal::Journal::open(crate::recovery_journal::Kind::Runs, false)?;
        let matching = runs
            .records
            .values()
            .filter(|run| run["phase"] == "staged" && run["entry"]["uefi_entry"] == default)
            .collect::<Vec<_>>();
        require(
            matching.len() == 1,
            "Exact pending recovery run default required",
        )?;
        default = crate::recovery_records::text(&matching[0]["entry"], "uefi_previous")?.into();
        runs.unchanged()?;
    }
    require(entry_name(&default), "Unsupported loader default")?;
    let entries = boot.join("loader/entries");
    read(&entries.join(&default))?;
    let unsettled = default.starts_with(install_update::ENTRY_PREFIX);
    let previous = entries.join(format!("{}linux.conf", install_update::PREVIOUS_PREFIX));
    let media = if previous.is_file() {
        Some(read(&previous)?)
    } else if unsettled {
        Some(read(&entries.join("linux.conf"))?)
    } else {
        None
    };
    // Older artwork has no picture for the installed version.
    let icon = if directory.join("icons/os_enzimos-installer.png").is_file() {
        "os_enzimos-installer"
    } else {
        "os_enzimos"
    };
    let media = media.as_deref().map(|entry| (entry, icon));
    menus(&default, media, unsettled, |candidate| {
        let path = entries.join(candidate);
        if !path.is_file() {
            return Ok(false);
        }
        read(&path)?;
        Ok(true)
    })
}
/// A menu entry that starts the installed version directly. The selector only
/// knows the default version.
fn media_version(entry: &str, icon: &str) -> Result<Vec<String>> {
    let fields = crate::boot_entries::fields(entry, false)?;
    let field = |key: &str| {
        fields
            .get(key)
            .filter(|value| !value.contains('"'))
            .ok_or_else(|| Error(format!("installed boot entry has no usable {key}")))
    };
    let mut result = vec![
        format!("menuentry \"{MEDIA_VERSION}\" {{"),
        format!(" icon /EFI/enzimos/icons/{icon}.png"),
        " graphics on".into(),
    ];
    if fields.contains_key("uki") {
        result.push(format!(" loader {}", field("uki")?));
    } else {
        result.push(format!(" loader {}", field("linux")?));
        result.push(format!(" initrd {}", field("initrd")?));
        result.push(format!(" options \"{}\"", field("options")?));
    }
    result.push("}".into());
    Ok(result)
}
/// Render the three rEFInd menus for a selected loader entry. `alternate` reports
/// whether the other kernel flavor's entry exists and is readable. `media` is
/// the installed version's entry and icon while its update can be left. The menu waits
/// until the update is settled.
fn menus(
    default: &str,
    media: Option<(&str, &str)>,
    unsettled: bool,
    alternate: impl FnOnce(&str) -> Result<bool>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut main = lines(&[
        // rEFInd paints its banner during setup even with an immediate timeout.
        if unsettled { "timeout 5" } else { "timeout 1" },
        // -1 starts with a blank screen, which would hide the choice.
        if unsettled {
            "screensaver 0"
        } else {
            "screensaver -1"
        },
        "use_graphics_for linux,windows,grub,elilo,osx",
        "enable_mouse",
        "scanfor manual,internal,external,optical",
        "scan_all_linux_kernels false",
        "selection_big icons/selection-big.png",
        "selection_small icons/selection-small.png",
        "font icons/font.png",
        "hideui hints,arrows,badges",
        "banner background.png",
        "banner_scale fillscreen",
        "icons_dir icons",
        "big_icon_size 128",
        "small_icon_size 48",
        if unsettled {
            "default_selection \"enzimOS\""
        } else {
            "default_selection \"Start enzimOS\""
        },
        if unsettled {
            "menuentry \"enzimOS\" {"
        } else {
            "menuentry \"Start enzimOS\" {"
        },
        " icon /EFI/enzimos/icons/os_enzimos.png",
        " loader /EFI/systemd/systemd-bootx64.efi",
        " graphics on",
        "}",
        "dont_scan_dirs +,enzimos-esp:EFI/enzimos,enzimos-esp:EFI/systemd,enzimos-esp:EFI/BOOT",
        "dont_scan_files +,enzimos-esp:/vmlinuz-linux,enzimos-esp:/vmlinuz-linux-lts",
    ]);
    main.extend(tools(&[]));
    if let Some((entry, icon)) = media {
        main.extend(media_version(entry, icon)?);
    }
    let (flavor, label, candidate) = if let Some(prefix) = default.strip_suffix("linux-lts.conf") {
        ("linux", "Standard kernel", format!("{prefix}linux.conf"))
    } else if let Some(prefix) = default.strip_suffix("linux.conf") {
        (
            "linux-lts",
            "Long-term support kernel",
            format!("{prefix}linux-lts.conf"),
        )
    } else {
        return Err(Error("unsupported selected kernel entry".into()));
    };
    if alternate(&candidate)? {
        main.extend([
            format!("menuentry \"enzimOS - {label}\" {{"),
            format!(
                " icon /EFI/enzimos/icons/{}.png",
                if flavor == "linux-lts" {
                    "kernel-lts"
                } else {
                    "kernel"
                }
            ),
            " graphics on".into(),
            " loader /EFI/enzimos/select-entry.efi".into(),
            format!(" options \"{flavor}\""),
            "}".into(),
        ]);
    }
    for (label, icon, name) in [
        ("System Recovery", "tool_rescue", "recovery.conf"),
        ("Power", "menu-power", "power.conf"),
    ] {
        main.extend([
            format!("menuentry \"{label}\" {{"),
            format!(" icon /EFI/enzimos/icons/{icon}.png"),
            " graphics on".into(),
            " loader /EFI/enzimos/refind_x64.efi".into(),
            format!(" options \"refind -c {name}\""),
            "}".into(),
        ]);
    }
    let common = lines(&[
        "timeout 0",
        "resolution max",
        "enable_mouse",
        "scanfor manual",
        "scan_all_linux_kernels false",
        "selection_big icons/selection-big.png",
        "selection_small icons/selection-small.png",
        "font icons/font.png",
        "hideui hints,arrows,badges,label",
        "banner background.png",
        "banner_scale fillscreen",
        "icons_dir icons",
        "big_icon_size 128",
        "small_icon_size 128",
    ]);
    let mut recovery = common.clone();
    recovery.push("banner icons/recovery-background.png".into());
    recovery.extend(tools(&["exit"]));
    for (label, icon, mode) in [
        ("Graphical recovery", "recovery-graphical", "recovery"),
        (
            "Command-line recovery",
            "recovery-console",
            "recovery-console",
        ),
    ] {
        recovery.extend([
            format!("menuentry \"{label}\" {{"),
            format!(" icon /EFI/enzimos/icons/{icon}.png"),
            " graphics on".into(),
            " loader /EFI/enzimos/select-entry.efi".into(),
            format!(" options \"{mode}\""),
            "}".into(),
        ]);
    }
    let mut power = common;
    power.push("banner icons/power-background.png".into());
    power.extend(tools(&["reboot", "shutdown", "firmware", "exit"]));
    Ok([
        ("recovery.conf", recovery),
        ("power.conf", power),
        ("refind.conf", main),
    ]
    .into_iter()
    .map(|(name, content)| (name.into(), (content.join("\n") + "\n").into_bytes()))
    .collect())
}
/// Write the boot menu files to the ESP at `boot`.
///
/// # Errors
///
/// Fails when the material is incomplete or a file cannot be written.
pub fn render(boot: &Path, restore_pending: bool) -> Result<()> {
    // The menu service writes the same files whenever a loader entry changes.
    for _ in 0..4 {
        if write(boot, restore_pending).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    write(boot, restore_pending)
}

fn write(boot: &Path, restore_pending: bool) -> Result<()> {
    let mut contents = material(boot, restore_pending)?;
    let directory = files::directory(&boot.join("EFI/enzimos"), Some(0))?;
    let mode = files::public_file_mode(&directory)?;
    // Publish the parent menu last, after both child menus are durable.
    for name in ["recovery.conf", "power.conf", "refind.conf"] {
        let content = contents
            .remove(name)
            .ok_or_else(|| Error("boot menu material incomplete".into()))?;
        files::atomic_relative(
            &directory,
            Path::new(name),
            &content,
            mode,
            Some(0),
            true,
            65536,
        )?;
    }
    Ok(())
}
/// Write the boot menu files to the retained ESP `volume`.
///
/// # Errors
///
/// Fails when the volume changed, the material is incomplete, or a file cannot be written.
pub fn render_live(volume: &crate::boot_volume::Volume, restore_pending: bool) -> Result<()> {
    volume.writable()?;
    volume.directory(Path::new("EFI/enzimos"))?;
    volume.directory(Path::new("loader/entries"))?;
    render(Path::new("/boot"), restore_pending)?;
    volume.recheck()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refind_excludes_duplicate_loaders_only_from_the_enzimos_esp() {
        let material = menus("linux.conf", None, false, |_| Ok(true)).unwrap();
        let menu = std::str::from_utf8(&material["refind.conf"]).unwrap();
        assert!(menu.contains("timeout 1\nscreensaver -1\n"));
        assert!(menu.contains("scanfor manual,internal,external,optical"));
        for directive in ["dont_scan_dirs", "dont_scan_files"] {
            let exclusions = menu
                .lines()
                .find(|line| line.starts_with(directive))
                .unwrap();
            assert!(
                exclusions
                    .split_once("+,")
                    .unwrap()
                    .1
                    .split(',')
                    .all(|entry| { entry.starts_with("enzimos-esp:") })
            );
        }
    }
}
