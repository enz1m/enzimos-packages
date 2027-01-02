// SPDX-License-Identifier: MIT
//! The version from the installation media and an updated copy of it, side by side.
//!
//! The installer updates a snapshot of the finished root, adds that copy's boot
//! files and entries under their own names and makes it the default. The first
//! version that reaches the desktop is kept. One record on control storage
//! describes both versions in full, so every step can be repeated after an
//! interruption, and nothing is deleted while a boot text still names it.
use super::{State, boot, cleanup, esp_refresh, restore, retention};
use crate::{
    boot_entries, boot_menu, boot_options, boot_volume::Volume, fallback, limine_default,
    loader_default, operation, root_rebind_plan, signed_entry, storage_runtime, subvolume,
    update_resources,
};
use enzimos_platform::{Error, Result, files, json, require, stream_copy};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::fd::AsFd,
    path::Path,
    time::Duration,
};

mod apps;
mod desktop;
mod packages;
pub use apps::{update_apps, update_apps_at};
pub use packages::{Progress, Upgrade, Watch, fetch, upgrade, upgrade_googlebook};

/// Record on control storage until one version is kept. Units that publish boot
/// files or restore points wait for it to go.
const RECORD: &str = "install-update.json";
/// The same record afterwards, until the other version is removed.
const KEPT_RECORD: &str = "install-update-kept.json";
/// Subvolume of the updated copy.
pub const UPDATED_ROOT: &str = "enzimos-root-updated";
/// Loader entries of the updated copy until it is kept.
pub(crate) const ENTRY_PREFIX: &str = "enzimos-update-";
/// Loader entries of the media version while it is only a way back.
pub(crate) const PREVIOUS_PREFIX: &str = "enzimos-previous-";
/// Refusal of other storage and boot transitions while no version is kept yet.
pub(crate) const UNSETTLED: &str = "the update from the installation is not settled yet";

const FLAVORS: [&str; 2] = ["linux", "linux-lts"];
const ENTRIES: &str = "loader/entries";
const LOADER: &str = loader_default::CONFIG;
const MENU: &str = limine_default::MENU;
const MAX_RECORD: usize = 1024 * 1024;
const MAX_IMAGE: u64 = 256 * super::MIB;
/// ESP space left while both versions are complete.
const ESP_MARGIN: u64 = 512 * super::MIB;
/// ESP space for the recovery image and environment, the first restore point and one update.
const ESP_FIRST_START: u64 = 2048 * super::MIB;
/// Btrfs space below which the media version does not stay for one more start.
const BTRFS_FIRST_START: u64 = 6144 * super::MIB;

/// The mounted parts of one installation.
pub struct Target<'a> {
    /// Mount point of the Btrfs top level.
    pub top: &'a Path,
    /// The ESP.
    pub volume: &'a Volume,
    /// Mount point of the ESP.
    pub boot: &'a Path,
    /// The control subvolume.
    pub control: &'a File,
    /// The operation lock.
    pub lock: &'a files::Lock,
    /// Whether this machine started through UEFI.
    pub uefi: bool,
}

/// One file the updated copy boots from.
pub struct Image {
    /// Path below the ESP.
    pub name: String,
    /// Finished content.
    pub file: File,
}

/// The updated copy's boot files.
pub struct Boot {
    /// Kernels, initramfs images and signed images.
    pub images: Vec<Image>,
    /// Signed image of each kernel flavor, as a path below the ESP.
    pub signed: BTreeMap<String, String>,
}

/// ESP name of the updated copy's kernel. Live updates later retire files with this prefix.
#[must_use]
pub fn kernel_name(flavor: &str) -> String {
    format!("vmlinuz-updated-{flavor}")
}

/// ESP name of the updated copy's initramfs.
#[must_use]
pub fn initramfs_name(flavor: &str) -> String {
    format!("initramfs-updated-{flavor}.img")
}

type Texts = BTreeMap<String, String>;

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| Error("installation update record text missing".into()))
}

fn read_record(control: &File, name: &str) -> Result<Option<Value>> {
    let Some(file) = files::optional_relative(control, Path::new(name))? else {
        return Ok(None);
    };
    let record = json::decode(
        &files::read_file(&file, MAX_RECORD, Some(0), true)?,
        MAX_RECORD,
    )?;
    require(
        record["schema"] == 1
            && matches!(
                record["phase"].as_str(),
                Some("staging" | "switching" | "kept")
            ),
        "unknown installation update record",
    )?;
    Ok(Some(record))
}

fn write_record(control: &File, name: &str, record: &Value, replace: bool) -> Result<()> {
    files::atomic_relative(
        control,
        Path::new(name),
        &json::canonical(record)?,
        0o600,
        Some(0),
        replace,
        MAX_RECORD,
    )?;
    subvolume::sync(control.as_fd())
}

fn remove_record(control: &File, name: &str) -> Result<()> {
    files::remove_tree(control, std::ffi::OsStr::new(name), 1)?;
    control.sync_all()?;
    subvolume::sync(control.as_fd())
}

/// Refuse while no version is kept yet, and in the version that was not kept.
pub(crate) fn settled(control: &File) -> Result<()> {
    require(
        files::optional_relative(control, Path::new(RECORD))?.is_none(),
        UNSETTLED,
    )?;
    let Some(kept) = read_record(control, KEPT_RECORD)? else {
        return Ok(());
    };
    require(
        running(&kept).ok().flatten() != Some("media"),
        "this is the version from the installer; restart, choose enzimOS in the start menu and try again",
    )
}

/// Let boot files and restore points be published only by the version that is kept.
///
/// # Errors
///
/// Fails while no version is kept, and in the version that was not kept.
pub fn publishable() -> Result<Value> {
    operation::root_only()?;
    settled(&files::directory(Path::new(operation::CONTROL), Some(0))?)?;
    Ok(value!({"status":"settled"}))
}

/// Refuse package changes while two installed versions share the ESP.
pub(super) fn packages_allowed() -> Result<()> {
    let control = Path::new(operation::CONTROL);
    require(
        !control.join(RECORD).exists(),
        "the first start is not finished yet; sign in and try again in a few minutes",
    )?;
    if control.join(KEPT_RECORD).exists() {
        settled(&files::directory(control, Some(0))?)?;
    }
    Ok(())
}

/// Refuse a change of the disk unlock until the boot files it is bound to are final.
///
/// # Errors
///
/// Fails with [`operation::BUSY`] while no version is kept, and otherwise in the version
/// that was not kept.
pub fn disk_unlock_allowed() -> Result<()> {
    require(
        !Path::new(operation::CONTROL).join(RECORD).exists(),
        operation::BUSY,
    )?;
    packages_allowed().map_err(|_| Error("disk-unlock-other-version".into()))
}

/// Record the attempt and create the writable copy of `media`, named for its new place.
///
/// # Errors
///
/// Fails when an attempt already exists or the copy cannot be created. The caller then
/// calls [`discard`].
pub fn prepare(target: &Target<'_>, media: &str) -> Result<()> {
    let top = files::directory(target.top, Some(0))?;
    let source = files::directory(&target.top.join(media), Some(0))?;
    let (media_root, readonly) = subvolume::observe(source.as_fd(), media)?;
    require(
        !readonly && media != UPDATED_ROOT,
        "writable installed root required",
    )?;
    require(
        files::optional_directory_relative(&top, Path::new(UPDATED_ROOT), Some(0))?.is_none(),
        "an updated root already exists",
    )?;
    for name in [RECORD, KEPT_RECORD] {
        require(
            files::optional_relative(target.control, Path::new(name))?.is_none(),
            "an installation update already exists",
        )?;
    }
    let configuration = json::decode(
        &files::read(
            &target.top.join(media).join("etc/enzimos/storage.json"),
            MAX_RECORD,
            Some(0),
            true,
        )?,
        MAX_RECORD,
    )?;
    let mut record = value!({"schema":1,"phase":"staging","media":{"root":media_root},
        "updated":{"root":{"path":UPDATED_ROOT}},"display_driver":desktop::display_driver()});
    write_record(target.control, RECORD, &record, false)?;
    subvolume::snapshot(top.as_fd(), source.as_fd(), UPDATED_ROOT, false)?;
    let path = target.top.join(UPDATED_ROOT);
    let copy = files::directory(&path, Some(0))?;
    record["updated"]["root"] = subvolume::observe(copy.as_fd(), UPDATED_ROOT)?.0;
    write_record(target.control, RECORD, &record, true)?;
    fallback::normalize(&path, UPDATED_ROOT, &configuration, &copy)?;
    subvolume::sync(top.as_fd())
}

fn loader_entry(title: &str, flavor: &str, options: &str, signed: Option<&str>) -> Result<String> {
    let entry = format!(
        "title {title}\nlinux /{}\ninitrd /{}\noptions {options}\n",
        kernel_name(flavor),
        initramfs_name(flavor)
    );
    match signed {
        Some(path) => signed_entry::rewrite(&entry, &format!("/{path}")),
        None => Ok(entry),
    }
}

fn retitled(entry: &boot_entries::Entry, title: &str) -> String {
    let body = entry.text.split_once('\n').map_or("", |(_, body)| body);
    format!("/{title}\n{body}")
}

/// The Limine header with a menu that waits long enough to be read.
fn waiting_header(header: &str) -> String {
    let mut result = String::from("timeout: 5\n");
    for line in header.lines() {
        if !line.starts_with("timeout:")
            && !line.starts_with("quiet:")
            && !line.starts_with("default_entry:")
        {
            result.push_str(line);
            result.push('\n');
        }
    }
    result.push_str("default_entry: 1\n");
    result
}

fn text_field<'a>(fields: &'a Texts, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error(format!("installed boot text {key} is missing")))
}

/// Boot texts of each version alone, and while both can be started.
#[derive(Debug)]
struct Plan {
    media: Texts,
    updated: Texts,
    /// Nothing is kept yet: the updated copy is the default under its own entries.
    both: Texts,
    /// The updated copy is kept and the media version stays as a way back.
    kept: Texts,
}

fn suffix(flavor: &str) -> &'static str {
    if flavor == "linux" {
        ""
    } else {
        ", long-term support kernel"
    }
}

fn plan(media: Texts, root: &str, signed: &BTreeMap<String, String>) -> Result<Plan> {
    let menu = boot_entries::menu(text_field(&media, MENU)?)?;
    require(
        menu.entries.len() == FLAVORS.len() && menu.selected == 1,
        "the installed boot menu was changed",
    )?;
    let mut updated = Texts::new();
    let mut both = Texts::new();
    let mut previous = Texts::new();
    let mut standard_menu = String::new();
    let mut titled_menu = String::new();
    let mut previous_menu = String::new();
    for flavor in FLAVORS {
        let name = format!("{ENTRIES}/{flavor}.conf");
        let body = text_field(&media, &name)?;
        let fields = boot_entries::fields(body, false)?;
        let entry = loader_entry(
            text_field(&fields, "title")?,
            flavor,
            &boot_options::root_options(text_field(&fields, "options")?, root)?,
            signed.get(flavor).map(String::as_str),
        )?;
        both.insert(
            format!("{ENTRIES}/{ENTRY_PREFIX}{flavor}.conf"),
            entry.clone(),
        );
        previous.insert(
            format!("{ENTRIES}/{PREVIOUS_PREFIX}{flavor}.conf"),
            body.to_owned(),
        );
        updated.insert(name, entry);
        let title = format!("enzimOS {flavor}");
        let old = menu
            .entries
            .iter()
            .find(|entry| entry.title == title)
            .ok_or_else(|| Error("installed BIOS entry missing".into()))?;
        let bound = root_rebind_plan::replace_options(&old.text, true, root)?;
        let entry = boot_entries::Entry {
            text: format!(
                "/{title}\n    protocol: linux\n    path: boot():/{}\n    module_path: boot():/{}\n    cmdline: {}\n",
                kernel_name(flavor),
                initramfs_name(flavor),
                text_field(&boot_entries::fields(&bound, true)?, "cmdline")?
            ),
            title,
        };
        standard_menu.push_str(&entry.text);
        titled_menu.push_str(&retitled(&entry, &format!("enzimOS{}", suffix(flavor))));
        previous_menu.push_str(&retitled(
            old,
            &format!("{}{}", boot_menu::MEDIA_VERSION, suffix(flavor)),
        ));
    }
    let loader = text_field(&media, LOADER)?;
    updated.insert(LOADER.into(), loader.to_owned());
    updated.insert(MENU.into(), format!("{}{standard_menu}", menu.header));
    both.insert(
        LOADER.into(),
        loader_default::with_default(loader, &format!("{ENTRY_PREFIX}linux.conf"))?,
    );
    both.insert(
        MENU.into(),
        format!(
            "{}{titled_menu}{previous_menu}",
            waiting_header(&menu.header)
        ),
    );
    let mut kept = updated.clone();
    kept.append(&mut previous);
    kept.insert(
        MENU.into(),
        format!("{}{standard_menu}{previous_menu}", menu.header),
    );
    for texts in [&updated, &both, &kept] {
        boot_entries::menu(&texts[MENU])?;
    }
    Ok(Plan {
        media,
        updated,
        both,
        kept,
    })
}

/// Files on the ESP that the loader entries in `texts` start.
fn images(texts: &Texts) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    for (name, body) in texts {
        if !name.starts_with(ENTRIES) {
            continue;
        }
        let fields = boot_entries::fields(body, false)?;
        for key in ["linux", "initrd", "uki"] {
            if let Some(path) = fields.get(key) {
                found.insert(path.trim_start_matches('/').to_owned());
            }
        }
    }
    Ok(found)
}

fn read_text(volume: &Volume, name: &str) -> Result<Option<String>> {
    volume
        .read_optional_config(Path::new(name), boot_entries::MAX_TEXT)?
        .map(|bytes| String::from_utf8(bytes).map_err(|_| Error("boot text encoding".into())))
        .transpose()
}

fn write_text(target: &Target<'_>, name: &str, body: &str) -> Result<()> {
    if read_text(target.volume, name)?.as_deref() == Some(body) {
        return Ok(());
    }
    target.lock.recheck()?;
    target.volume.writable()?;
    let path = Path::new(name);
    let directory = target
        .volume
        .directory(path.parent().unwrap_or_else(|| Path::new("")))?;
    let leaf = Path::new(
        path.file_name()
            .ok_or_else(|| Error("boot text name missing".into()))?,
    );
    files::atomic_relative(
        &directory,
        leaf,
        body.as_bytes(),
        files::public_file_mode(&directory)?,
        Some(0),
        true,
        boot_entries::MAX_TEXT,
    )?;
    // FAT records a renamed file's size and first cluster with the file itself.
    files::open_relative(&directory, leaf)?.sync_all()?;
    require(
        read_text(target.volume, name)?.as_deref() == Some(body),
        "boot text readback differs",
    )
}

/// `body` followed by the entries of `current` that belong to neither version.
fn with_other_entries(body: &str, current: &str) -> Result<String> {
    let mut next = body.to_owned();
    // An unreadable menu has nothing to keep.
    if let Ok(menu) = boot_entries::menu(current) {
        let written = boot_entries::menu(body)?;
        for entry in menu.entries {
            let title = entry.title.as_str();
            let ours = title.starts_with(boot_menu::MEDIA_VERSION)
                || FLAVORS.iter().any(|flavor| {
                    title == format!("enzimOS {flavor}")
                        || title == format!("enzimOS{}", suffix(flavor))
                });
            if !ours && !written.entries.iter().any(|other| other.title == title) {
                if !next.ends_with('\n') {
                    next.push('\n');
                }
                next.push_str(&entry.text);
            }
        }
        boot_entries::menu(&next)?;
    }
    Ok(next)
}

fn write_menu(target: &Target<'_>, body: &str) -> Result<()> {
    limine_default::recover(target.volume, target.lock)?;
    let current = read_text(target.volume, MENU)?
        .ok_or_else(|| Error("installed BIOS menu missing".into()))?;
    let next = with_other_entries(body, &current)?;
    limine_default::replace(target.volume, &current, &next, target.lock)
}

/// Entries first, then the loader this machine does not use, then the one it does.
fn write_texts(target: &Target<'_>, texts: &Texts) -> Result<()> {
    // The way back exists before a standard name starts the updated copy.
    for prefix in [PREVIOUS_PREFIX, ENTRY_PREFIX, ""] {
        for flavor in FLAVORS.iter().rev() {
            let name = format!("{ENTRIES}/{prefix}{flavor}.conf");
            if let Some(body) = texts.get(&name) {
                write_text(target, &name, body)?;
            }
        }
    }
    target.volume.sync()?;
    let loader = || write_text(target, LOADER, text_field(texts, LOADER)?);
    let menu = || write_menu(target, text_field(texts, MENU)?);
    if target.uefi {
        menu()?;
        target.volume.sync()?;
        loader()?;
    } else {
        loader()?;
        target.volume.sync()?;
        menu()?;
    }
    target.volume.sync()
}

fn render_menu(target: &Target<'_>) -> Result<()> {
    if target.boot.join("EFI/enzimos").is_dir() {
        boot_menu::render(target.boot, false)?;
    }
    Ok(())
}

fn decode_texts(record: &Value, version: &str) -> Result<Texts> {
    json::object(&record[version]["texts"])?
        .iter()
        .map(|(name, body)| Ok((name.clone(), json::string(body)?.to_owned())))
        .collect()
}

fn verify_images(volume: &Volume, version: &Value) -> Result<()> {
    for (name, sha) in json::object(&version["files"])? {
        require(
            value!(volume.artifact(Path::new(name), MAX_IMAGE)?.sha) == *sha,
            "a boot file of the version to keep differs",
        )?;
    }
    Ok(())
}

/// Clear a firmware default that would override `loader.conf` on this ESP.
/// Another system's own value names no entry of ours and stays.
fn clear_firmware_default(target: &Target<'_>, owned: impl Fn(&str) -> bool) -> Result<()> {
    if !target.uefi {
        return Ok(());
    }
    match loader_default::raw_variable("LoaderEntryDefault")? {
        Some(id) if owned(&id) => loader_default::clear_variable(),
        _ => Ok(()),
    }
}

/// Copy the updated version's boot files beside the media version's, then make it the default.
///
/// # Errors
///
/// Fails when the ESP is too small or a file cannot be written and read back. The caller
/// then calls [`discard`].
pub fn switch(target: &Target<'_>, boot: Boot) -> Result<()> {
    let mut record = read_record(target.control, RECORD)?
        .filter(|record| record["phase"] == "staging")
        .ok_or_else(|| Error("prepared installation update required".into()))?;
    let mut media = Texts::new();
    for name in [
        LOADER.to_owned(),
        MENU.to_owned(),
        format!("{ENTRIES}/linux.conf"),
        format!("{ENTRIES}/linux-lts.conf"),
    ] {
        let body = read_text(target.volume, &name)?
            .ok_or_else(|| Error(format!("installed boot text {name} is missing")))?;
        media.insert(name, body);
    }
    let plan = plan(media, UPDATED_ROOT, &boot.signed)?;
    let mut hashes = BTreeMap::new();
    let mut added = 0u64;
    for image in &boot.images {
        let (bytes, sha) = stream_copy::hash_borrowed(&image.file, MAX_IMAGE, Some(0))?;
        added = added.saturating_add(bytes);
        hashes.insert(image.name.clone(), (bytes, sha));
    }
    let expected = images(&plan.updated)?;
    let installed = images(&plan.media)?;
    require(
        hashes.keys().cloned().collect::<BTreeSet<_>>() == expected
            && expected.is_disjoint(&installed),
        "updated boot files differ from their entries",
    )?;
    let mut installed_hashes = BTreeMap::new();
    let mut replaced = 0u64;
    for name in installed {
        let artifact = target.volume.artifact(Path::new(&name), MAX_IMAGE)?;
        replaced = replaced.saturating_add(artifact.bytes);
        installed_hashes.insert(name, artifact.sha);
    }
    let available = update_resources::available(&target.volume.directory)?;
    require(
        available >= added.saturating_add(ESP_MARGIN)
            && available.saturating_add(replaced) >= added.saturating_add(ESP_FIRST_START),
        "not enough space on the boot partition for the update",
    )?;
    record["phase"] = value!("switching");
    record["media"]["texts"] = value!(plan.media);
    record["media"]["files"] = value!(installed_hashes);
    record["updated"]["texts"] = value!(plan.updated);
    record["updated"]["files"] = value!(
        hashes
            .iter()
            .map(|(name, (_, sha))| (name, sha))
            .collect::<BTreeMap<_, _>>()
    );
    record["both"] = value!({"texts":plan.both});
    record["kept"] = value!({"texts":plan.kept});
    write_record(target.control, RECORD, &record, true)?;
    for mut image in boot.images {
        let (bytes, sha) = &hashes[&image.name];
        let path = Path::new(&image.name);
        let directory = target
            .volume
            .directory(path.parent().unwrap_or_else(|| Path::new("")))?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error("boot file name encoding".into()))?;
        stream_copy::verified(&mut image.file, &directory, name, *bytes, sha, 0)?;
    }
    target.volume.sync()?;
    verify_images(target.volume, &record["updated"])?;
    packages::clean(&files::directory(&target.top.join(UPDATED_ROOT), Some(0))?)?;
    clear_firmware_default(target, |id| {
        id.starts_with("enzimos-") || plan.media.contains_key(&format!("{ENTRIES}/{id}"))
    })?;
    write_texts(target, &plan.both)?;
    // The version is switched. A menu that is not refreshed still starts it.
    if let Err(error) = render_menu(target) {
        eprintln!("installation update: boot menu not refreshed: {error}");
    }
    target.volume.sync()
}

/// Interrupted writes leave their private temporary names behind.
fn remove_partial(target: &Target<'_>) -> Result<()> {
    for directory in ["", "loader", ENTRIES, "limine", "enzimos/secure-boot"] {
        let Some(directory) = (if directory.is_empty() {
            Some(target.volume.directory.try_clone()?)
        } else {
            files::optional_directory_relative(
                &target.volume.directory,
                Path::new(directory),
                Some(0),
            )?
        }) else {
            continue;
        };
        for name in files::directory_names(&directory, 4096)? {
            if name.to_str().is_some_and(|name| {
                name.starts_with(".copy-") || name.starts_with(".enzimos-write-")
            }) {
                target.lock.recheck()?;
                files::remove_tree(&directory, &name, 1)?;
            }
        }
    }
    Ok(())
}

/// Every text that can still start something: entries, both loaders and firmware selections.
fn references(target: &Target<'_>) -> Result<Texts> {
    let mut texts = crate::root_rebind_boot::texts(target.volume)?;
    if let Some(body) = read_text(target.volume, "limine.conf")? {
        texts.insert("limine.conf".into(), body);
    }
    if target.uefi {
        for variable in ["LoaderEntryDefault", "LoaderEntryOneShot"] {
            if let Some(id) = loader_default::raw_variable(variable)? {
                texts.insert(variable.to_owned(), id);
            }
        }
    }
    Ok(texts)
}

/// Whether a boot text mounts the root by its name or its subvolume number.
fn starts_root(texts: &Texts, root: &Value) -> Result<bool> {
    let path = text(root, "path")?;
    let mut names = vec![format!("subvol={path}"), format!("subvol=/{path}")];
    names.extend(root["id"].as_u64().map(|id| format!("subvolid={id}")));
    Ok(texts.values().any(|body| {
        body.split(|c: char| c.is_whitespace() || matches!(c, ',' | '"'))
            .map(|token| token.trim_start_matches("rootflags="))
            .any(|token| names.iter().any(|name| name == token))
    }))
}

fn remove_text(target: &Target<'_>, name: &str) -> Result<()> {
    let digest = match read_text(target.volume, name)? {
        None => return Ok(()),
        Some(_) => retention::member_digest(target.volume, name)?,
    };
    retention::remove_present(target.volume, name, &digest, target.lock)
}

/// Remove boot files of `version` that no text names any more.
fn remove_files(target: &Target<'_>, record: &Value, version: &str) -> Result<()> {
    let Some(recorded) = record[version]["files"].as_object() else {
        return Ok(());
    };
    let texts = references(target)?;
    for name in recorded.keys() {
        if esp_refresh::referenced(&texts, name)
            || std::fs::symlink_metadata(target.volume.path(Path::new(name))?).is_err()
        {
            continue;
        }
        let digest = retention::member_digest(target.volume, name)?;
        retention::remove_present(target.volume, name, &digest, target.lock)?;
    }
    target.volume.sync()
}

/// Retire the installer's private copy, including the new Snapper history.
/// The installer must never call this after attempting slot publication.
///
/// # Errors
/// Refuses a replaced snapshot, an unrelated child or a changed lock.
pub fn discard_unpublished_googlebook(
    top: &Path,
    snapshot: &Value,
    lock: &files::Lock,
) -> Result<()> {
    let name = text(snapshot, "path")?;
    let id = name.strip_prefix("enzimos-lapis-").unwrap_or_default();
    require(
        id.len() == 32
            && id.bytes().all(|c| c.is_ascii_hexdigit())
            && !snapshot["parent_uuid"].is_null(),
        "invalid unpublished installation snapshot",
    )?;
    let actual = files::directory(&top.join(name), Some(0))?;
    require(
        subvolume::observe(actual.as_fd(), name)?.0 == *snapshot,
        "unpublished installation snapshot changed",
    )?;
    drop(actual);
    let nested = cleanup::nested_subvolumes(top, name)?
        .ok_or_else(|| Error("unexpected nested installation subvolume".into()))?;
    cleanup::destroy_root(top, name, snapshot, &nested, lock)
}

/// Delete one version's root by its recorded identity, never by its name alone.
fn remove_root(target: &Target<'_>, record: &Value, version: &str) -> Result<()> {
    let recorded = &record[version]["root"];
    let name = text(recorded, "path")?;
    let top = files::directory(target.top, Some(0))?;
    let Some(root) = retention::optional_directory(&top, name)? else {
        return Ok(());
    };
    let (actual, _) = subvolume::observe(root.as_fd(), name)?;
    let ours = if recorded["uuid"].is_null() {
        // Interrupted between creating the copy and recording its identity.
        actual["parent_uuid"] == record["media"]["root"]["uuid"]
    } else {
        actual["uuid"] == recorded["uuid"] && actual["id"] == recorded["id"]
    };
    require(
        ours && !starts_root(&references(target)?, &actual)?,
        "the other version is still named by the boot menu or is not ours; it stays",
    )?;
    drop(root);
    let nested = cleanup::nested_subvolumes(target.top, name)?
        .ok_or_else(|| Error("the other version holds a foreign subvolume; it stays".into()))?;
    cleanup::destroy_root(target.top, name, &actual, &nested, target.lock)?;
    subvolume::sync(top.as_fd())
}

/// Keep the media version and remove the updated copy.
fn keep_media(target: &Target<'_>, record: &Value) -> Result<()> {
    if record["phase"] == "switching" {
        verify_images(target.volume, &record["media"])?;
        write_texts(target, &decode_texts(record, "media")?)?;
        remove_own_entries(target)?;
        remove_partial(target)?;
        render_menu(target)?;
        target.volume.sync()?;
        remove_files(target, record, "updated")?;
    }
    // An interrupted choice of the updated version no longer holds.
    remove_record(target.control, KEPT_RECORD)?;
    remove_root(target, record, "updated")?;
    remove_record(target.control, RECORD)
}

/// Remove the entries that exist only beside the standard names.
fn remove_own_entries(target: &Target<'_>) -> Result<()> {
    clear_firmware_default(target, |id| {
        id.starts_with(ENTRY_PREFIX) || id.starts_with(PREVIOUS_PREFIX)
    })?;
    for flavor in FLAVORS {
        for prefix in [ENTRY_PREFIX, PREVIOUS_PREFIX] {
            remove_text(target, &format!("{ENTRIES}/{prefix}{flavor}.conf"))?;
        }
    }
    Ok(())
}

/// Give the updated copy the standard entry names. The entry that started it and the
/// media version stay until the next start.
fn keep_updated(target: &Target<'_>, record: &Value) -> Result<()> {
    verify_images(target.volume, &record["updated"])?;
    let mut record = record.clone();
    if !record["room"].is_boolean() {
        // Decided once: a deletion that was interrupted has already made room.
        let root = files::directory(target.top, Some(0))?;
        record["room"] = value!(
            update_resources::available(&root)? >= BTRFS_FIRST_START
                && update_resources::available(&target.volume.directory)? >= ESP_FIRST_START
        );
        write_record(target.control, RECORD, &record, true)?;
    }
    let record = &record;
    let room = record["room"] == true;
    let texts = decode_texts(record, if room { "kept" } else { "updated" })?;
    write_texts(target, &texts)?;
    if !room {
        for flavor in FLAVORS {
            remove_text(target, &format!("{ENTRIES}/{PREVIOUS_PREFIX}{flavor}.conf"))?;
        }
    }
    remove_partial(target)?;
    render_menu(target)?;
    target.volume.sync()?;
    if let Err(error) = packages::move_log(target.top) {
        eprintln!("installation update: package log not moved: {error}");
    }
    let mut kept = record.clone();
    kept["phase"] = value!("kept");
    kept["boot_id"] = value!(operation::boot_id()?);
    write_record(target.control, KEPT_RECORD, &kept, true)?;
    if !room {
        remove_files(target, record, "media")?;
        remove_root(target, record, "media")?;
    }
    remove_record(target.control, RECORD)
}

/// Remove the media version after the kept one started once more.
fn remove_media(target: &Target<'_>, record: &Value) -> Result<()> {
    remove_own_entries(target)?;
    remove_partial(target)?;
    limine_default::recover(target.volume, target.lock)?;
    let menu = read_text(target.volume, MENU)?
        .ok_or_else(|| Error("installed BIOS menu missing".into()))?;
    let next = boot::menu_without(&menu, |title| title.starts_with(boot_menu::MEDIA_VERSION))?
        .ok_or_else(|| Error("the media version is the default of the boot menu".into()))?;
    write_menu(target, &next)?;
    render_menu(target)?;
    target.volume.sync()?;
    remove_files(target, record, "media")?;
    remove_files(target, record, "updated")?;
    remove_root(target, record, "media")?;
    remove_record(target.control, KEPT_RECORD)
}

/// Remove an update that failed or was skipped.
///
/// # Errors
///
/// Fails when a leftover cannot be removed. The record then stays and the first start
/// finishes the removal.
pub fn discard(target: &Target<'_>) -> Result<()> {
    match read_record(target.control, RECORD)? {
        Some(record) => keep_media(target, &record),
        None => Ok(()),
    }
}

/// Whether the loader this machine uses certainly starts the media version by default.
fn media_selected(volume: &Volume, record: &Value, uefi: bool) -> Result<bool> {
    if record["phase"] == "staging" {
        return Ok(true);
    }
    if uefi {
        let id = match loader_default::raw_variable("LoaderEntryDefault")? {
            Some(id) => Some(id),
            None => boot_entries::fields(&read_text(volume, LOADER)?.unwrap_or_default(), false)?
                .remove("default"),
        };
        // A choice such as `@saved` or `auto-windows` says nothing certain.
        // The kept update takes the standard names, so the name alone says nothing.
        let Some(entry) = id
            .filter(|id| loader_default::names_entry(id))
            .map(|id| read_text(volume, &format!("{ENTRIES}/{id}")))
            .transpose()?
            .flatten()
        else {
            return Ok(false);
        };
        return starts_media(&boot_entries::fields(&entry, false)?, "options", record);
    }
    let Some(menu) = read_text(volume, MENU)?.and_then(|body| boot_entries::menu(&body).ok())
    else {
        return Ok(false);
    };
    let default = boot_entries::fields(&menu.entries[menu.selected - 1].text, true)?;
    starts_media(&default, "cmdline", record)
}

fn starts_media(entry: &Texts, options: &str, record: &Value) -> Result<bool> {
    Ok(
        boot_options::subvolume_from_options(text_field(entry, options)?)?
            == text(&record["media"]["root"], "path")?,
    )
}

/// The version this system runs, by the identity of its root. None is a restored system.
fn running(record: &Value) -> Result<Option<&'static str>> {
    require(
        !storage_runtime::live_preview(),
        "a restore point preview cannot settle an update",
    )?;
    let root = files::directory(Path::new("/"), Some(0))?;
    let actual = subvolume::containing_identity(root.as_fd())?;
    Ok(["media", "updated"].into_iter().find(|version| {
        let recorded = &record[version]["root"];
        !actual["uuid"].is_null()
            && recorded["uuid"] == actual["uuid"]
            && recorded["id"] == actual["id"]
    }))
}

/// What this start can do about the two versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Discard,
    Choose,
    Remove,
    Nothing,
}

fn step(guard: &storage_runtime::Guard, uefi: bool) -> Result<(Step, Value)> {
    if let Some(record) = read_record(guard.control(), RECORD)? {
        let version = running(&record)?.ok_or_else(|| {
            Error("the running system is not one of the installed versions".into())
        })?;
        let unused = version == "media" && media_selected(&Volume::observe()?, &record, uefi)?;
        return Ok((if unused { Step::Discard } else { Step::Choose }, record));
    }
    let Some(record) = read_record(guard.control(), KEPT_RECORD)? else {
        return Ok((Step::Nothing, Value::Null));
    };
    let later = record["boot_id"] != operation::boot_id()?.as_str();
    // Confirming a restored version needs the boot texts it was prepared with.
    let restoring = match State::optional()? {
        Some(state) => restore::idle(&state).is_err(),
        None => false,
    };
    Ok((
        if later && !restoring && running(&record)? != Some("media") {
            Step::Remove
        } else {
            Step::Nothing
        },
        record,
    ))
}

/// Keep the version that reaches the desktop, and remove the other one once the kept
/// version reached it again. An update that never became the default is removed at once.
///
/// # Errors
///
/// Fails without a deletion when the running system is neither version or a boot file
/// or text differs from the record. It can be repeated.
pub fn settle() -> Result<Value> {
    operation::root_only()?;
    let uefi = Path::new("/sys/firmware/efi").is_dir();
    let (planned, record) = step(&storage_runtime::Guard::observe()?, uefi)?;
    match planned {
        Step::Nothing => return Ok(value!({"status":"nothing-to-settle"})),
        Step::Discard => {}
        Step::Choose | Step::Remove => desktop::wait(&record["display_driver"])?,
    }
    let lock = operation::lock_wait(Duration::from_secs(900))?;
    let guard = storage_runtime::Guard::observe()?;
    require(
        step(&guard, uefi)? == (planned, record.clone()),
        "the installed versions changed while waiting",
    )?;
    let volume = Volume::observe()?;
    let mut top = storage_runtime::TopMount::open(&guard)?;
    let result = {
        let target = Target {
            top: top.path(),
            volume: &volume,
            boot: Path::new("/boot"),
            control: guard.control(),
            lock: &lock,
            uefi,
        };
        match planned {
            Step::Remove => remove_media(&target, &record),
            Step::Choose if running(&record)? == Some("updated") => keep_updated(&target, &record),
            _ => keep_media(&target, &record),
        }
    };
    top.close()?;
    result?;
    drop(lock);
    if planned != Step::Remove {
        // They publish boot files, the first restore point and the trusted keys of the
        // kept version. The timer for owed work repeats a refresh that was interrupted.
        operation::query(
            "/usr/bin/systemctl",
            &[
                "start",
                "--no-block",
                "enzimos-recovery-image.service",
                "enzimos-recovery-env-publish.service",
                "enzimos-live-adopt.service",
                "enzimos-authority-refresh.service",
            ],
            Duration::from_secs(30),
            65536,
            &[0],
        )?;
    }
    Ok(
        value!({"status":"settled","kept":if planned == Step::Discard {Some("media")} else {running(&record)?}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_versions_stay_complete_until_one_is_kept() {
        let options =
            "root=UUID=11111111-1111-4111-8111-111111111111 rootflags=subvol=enzimos-root rw quiet";
        let mut media = Texts::from([(
            LOADER.to_owned(),
            "default linux.conf\ntimeout menu-hidden\neditor no\n".to_owned(),
        )]);
        let mut menu = "timeout: 1\nquiet: yes\ndefault_entry: 1\nserial: yes\n".to_owned();
        for flavor in FLAVORS {
            media.insert(
                format!("{ENTRIES}/{flavor}.conf"),
                format!("title enzimOS ({flavor})\nlinux /vmlinuz-{flavor}\ninitrd /initramfs-{flavor}.img\noptions {options}\n"),
            );
            menu = format!(
                "{menu}/enzimOS {flavor}\n    protocol: linux\n    path: boot():/vmlinuz-{flavor}\n    module_path: boot():/initramfs-{flavor}.img\n    cmdline: {options}\n"
            );
        }
        media.insert(MENU.into(), menu);
        let plan = plan(media, UPDATED_ROOT, &BTreeMap::new()).unwrap();
        let entries = |texts: &Texts| {
            boot_entries::menu(&texts[MENU])
                .unwrap()
                .entries
                .iter()
                .map(|entry| {
                    let fields = boot_entries::fields(&entry.text, true).unwrap();
                    (
                        entry.title.clone(),
                        fields["path"].clone(),
                        boot_options::subvolume_from_options(&fields["cmdline"]).unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let row = |title: &str, path: &str, root: &str| {
            (title.to_owned(), format!("boot():/{path}"), root.to_owned())
        };
        let media_row = row("enzimOS (from installer)", "vmlinuz-linux", "enzimos-root");
        assert!(!plan.both.contains_key("loader/entries/linux.conf"));
        assert!(plan.both[LOADER].contains("default enzimos-update-linux.conf\n"));
        assert!(plan.both[MENU].contains("timeout: 5\n") && !plan.both[MENU].contains("quiet: "));
        let both = entries(&plan.both);
        assert_eq!(
            both[0],
            row("enzimOS", "vmlinuz-updated-linux", UPDATED_ROOT)
        );
        assert_eq!(both[2], media_row);
        assert_eq!(plan.kept[LOADER], plan.media[LOADER]);
        let kept = entries(&plan.kept);
        assert_eq!(kept[1].0, "enzimOS linux-lts");
        assert_eq!(kept[2], media_row);
        let other = "/enzimOS Recovery\n    protocol: linux\n    path: boot():/recovery\n    cmdline: quiet\n";
        let current = format!("{}{other}", plan.both[MENU]);
        assert_eq!(
            with_other_entries(&plan.kept[MENU], &current).unwrap(),
            format!("{}{other}", plan.kept[MENU])
        );

        let media_root = value!({"path":"enzimos-root","id":256});
        let updated_root = value!({"path":UPDATED_ROOT,"id":300});
        assert!(starts_root(&plan.kept, &media_root).unwrap());
        assert!(!starts_root(&plan.updated, &media_root).unwrap());
        assert!(starts_root(&plan.updated, &updated_root).unwrap());
        for name in images(&plan.media).unwrap() {
            assert!(esp_refresh::referenced(&plan.kept, &name));
            assert!(!esp_refresh::referenced(&plan.updated, &name));
        }
    }
}
