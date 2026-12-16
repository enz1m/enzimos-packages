// SPDX-License-Identifier: MIT
//! Boot publication for the live transaction, before the ALPM writer is admitted.
use crate::kernel_arguments::{self, Edit};
use crate::{
    boot_entries, boot_volume::Volume, loader_default, operation, recovery_activation_runtime,
    recovery_boot, root_rebind_boot, signed_entry, update_plan, update_resources,
};
use enzimos_platform::{Error, Result, files, json, process, publication, require, stream_copy};
use serde_json::{Value, json as value};
use std::{fs, path::Path, time::Duration};

const LOADER: &str = loader_default::CONFIG;
const LIMINE: &str = "limine/limine.conf";
const FLAVORS: [&str; 2] = ["linux", "linux-lts"];
const MAX_IMAGE: u64 = 256 * super::MIB;
/// Restore points kept: the newest good one. During an update the previous
/// point stays until the new one is applied, so two can exist briefly.
pub(super) const KEEP: usize = 1;

pub(super) fn text(volume: &Volume, name: &str) -> Result<String> {
    if name == LOADER {
        return loader_default::effective(&loader_default::read(volume)?.unwrap_or_default());
    }
    String::from_utf8(root_rebind_boot::body(
        volume,
        name,
        boot_entries::MAX_TEXT,
    )?)
    .map_err(|_| Error("boot metadata encoding".into()))
}

pub(super) fn reference_texts(volume: &Volume) -> Result<crate::root_rebind_plan::Texts> {
    let mut texts = root_rebind_boot::texts(volume)?;
    for variable in [
        "LoaderEntryDefault",
        "LoaderEntryOneShot",
        "LoaderEntrySelected",
    ] {
        if let Some(id) = loader_default::optional_variable(variable)? {
            texts.insert(variable.to_owned(), id);
        }
    }
    Ok(texts)
}

fn current_options() -> Result<String> {
    let command = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let command = kernel_arguments::running(&command)?;
    let root = crate::boot_options::subvolume_from_options(command)?;
    Ok(kernel_arguments::edit(
        &update_plan::options(command, &root)?,
        |argument| match argument.key() {
            Some("initrd" | "BOOT_IMAGE" | "enzimos.live-restored") => Edit::Drop,
            _ => Edit::Keep,
        },
    ))
}

// The preview's own parameters go last before any arguments for init.
fn preview_options(options: &str, snapshot_id: u64) -> Result<String> {
    let mut preview = kernel_arguments::edit(options, |argument| match argument.parts() {
        Some(("rootflags", Some(flags), quoting)) => {
            let mut flags = flags
                .split(',')
                .filter(|flag| !flag.starts_with("subvol=") && !flag.starts_with("subvolid="))
                .collect::<Vec<_>>();
            let root = format!("subvolid={snapshot_id}");
            flags.push(&root);
            Edit::Replace(quoting.write("rootflags", &flags.join(",")))
        }
        Some(("rw" | "ro", None, _) | ("resume" | "resume_offset", Some(_), _)) => Edit::Drop,
        _ => Edit::Keep,
    });
    for argument in [
        "ro",
        "enzimos.live-preview=1",
        "fstab=no",
        "rd.systemd.gpt_auto=no",
        "systemd.gpt_auto=no",
        "noresume",
    ] {
        preview = kernel_arguments::append(&preview, argument)?;
    }
    Ok(preview)
}

fn boot_next_absent() -> Result<()> {
    let path = Path::new(recovery_activation_runtime::EFI)
        .join("BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(_) => Err(Error(
            "firmware one-time boot selection requires review".into(),
        )),
    }
}

/// Capture the old selector and prove it points to the live root.
pub(super) fn intent() -> Result<Value> {
    let volume = Volume::observe()?;
    observe_selector(&volume)
}

pub(super) fn restore_intent() -> Result<Value> {
    observe_selector(&Volume::observe()?)
}

fn observe_selector(volume: &Volume) -> Result<Value> {
    let options = current_options()?;
    let root = crate::boot_options::subvolume_from_options(&options)?;
    let texts = root_rebind_boot::texts(volume)?;
    let uefi = crate::rolling_boot::predecessor(&root, volume, &texts)?;
    if uefi {
        boot_next_absent()?;
    }
    if !uefi {
        let version = operation::update_query("/usr/bin/pacman", &["-Q", "limine"], 4096)?;
        let version =
            std::str::from_utf8(&version).map_err(|_| Error("Limine version encoding".into()))?;
        require(
            version
                .strip_prefix("limine ")
                .and_then(|v| v.split('.').next())
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|major| major >= 12),
            "grouped restore points require Limine 12 or newer",
        )?;
    }
    let selector = if uefi { LOADER } else { LIMINE };
    let bios = &texts[LIMINE];
    let recovery =
        crate::recovery_journal::Journal::open(crate::recovery_journal::Kind::Images, false)?;
    require(
        !recovery.records.is_empty(),
        "a published recovery image is required",
    )?;
    for image in recovery.records.values() {
        crate::recovery_image::verify_published(image)?;
    }
    recovery.unchanged()?;
    Ok(value!({"uuid":volume.uuid,"uefi":uefi,"selector":selector,
        "before":if uefi {loader_default::effective(&texts[LOADER])?} else {bios.clone()},
        "bios_before":bios,"options":options}))
}
pub(super) fn restore_from_safe_default(record: &Value) -> Result<Value> {
    verify(record)?;
    let observed = recovery_intent()?;
    let ready = record
        .get("live_publication")
        .unwrap_or(&record["publication"]);
    require(
        observed["uuid"] == record["boot"]["uuid"]
            && observed["uefi"] == record["boot"]["uefi"]
            && observed["before"] == ready["safe"],
        "safe boot selection changed since the interrupted transaction",
    )?;
    Ok(observed)
}

/// Find a complete UEFI loader entry whose publication was already journaled.
/// Refuse the half of a write where the journal exists and the entry is old.
pub(super) fn resumable_entry(record: &Value) -> Result<Option<(Volume, String)>> {
    let volume = Volume::observe()?;
    let saved = &record["publication"];
    if volume.uuid != super::field(&record["boot"], "uuid")?
        || text(&volume, LOADER)? != super::field(saved, "safe")?
        || !recovery_activation_runtime::efi_guard_with_default()?
    {
        return Ok(None);
    }
    let selected = crate::rolling_boot::variable("LoaderEntrySelected")?;
    if !FLAVORS.iter().any(|flavor| {
        saved["entries"][flavor]["name"]
            .as_str()
            .and_then(|path| path.strip_prefix("loader/entries/"))
            == Some(selected.as_str())
    }) {
        return Ok(None);
    }
    boot_next_absent()?;
    let Some(publication) = record
        .get("live_publication")
        .or_else(|| record.get("live_partial"))
    else {
        return Ok(None);
    };
    let mut target = None;
    for flavor in FLAVORS {
        let row = &publication["entries"][flavor];
        let Some(name) = row["name"].as_str() else {
            continue;
        };
        let leaf = name
            .strip_prefix("loader/entries/")
            .ok_or_else(|| Error("installed loader path".into()))?;
        crate::identity::safe_id(leaf)?;
        let body = text(&volume, name)?;
        if value!(json::sha256(body.as_bytes())) != row["sha256"] {
            continue;
        }
        let entry = boot_entries::fields(&body, false)?;
        let options = entry
            .get("options")
            .ok_or_else(|| Error("installed kernel options missing".into()))?;
        update_plan::options(options, super::field(&record["root"], "path")?)?;
        signed_entry::verify(&entry)?;
        target = Some(leaf.to_owned());
        break;
    }
    let Some(target) = target else {
        return Ok(None);
    };
    for (name, sha) in json::object(&publication["artifacts"])? {
        require(
            value!(volume.artifact(Path::new(name), MAX_IMAGE)?.sha) == *sha,
            "interrupted live boot artifact changed",
        )?;
    }
    verify(record)?;
    Ok(Some((volume, target)))
}

pub(super) fn recovery_intent() -> Result<Value> {
    let volume = Volume::observe()?;
    let uefi = recovery_activation_runtime::efi_guard_with_default()?;
    if uefi {
        boot_next_absent()?;
    }
    let selector = if uefi { LOADER } else { LIMINE };
    let bios = text(&volume, LIMINE)?;
    Ok(value!({"uuid":volume.uuid,"uefi":uefi,"selector":selector,
        "before":text(&volume, selector)?,"bios_before":bios}))
}

pub(super) fn write(
    volume: &Volume,
    name: &str,
    before: Option<&str>,
    body: &str,
    lock: &files::Lock,
) -> Result<()> {
    lock.recheck()?;
    volume.writable()?;
    if name == LOADER {
        let previous = loader_default::variable()?;
        let raw = loader_default::read(volume)?.unwrap_or_default();
        let actual = match &previous {
            Some(id) => loader_default::with_default(&raw, id)?,
            None => raw,
        };
        let next = loader_default::literal(body)?
            .ok_or_else(|| Error("live EFI default missing".into()))?;
        require(
            before == Some(actual.as_str())
                && loader_default::with_default(&actual, &next)? == body,
            "EFI selector changed after inspection",
        )?;
        return loader_default::set(volume, &next, previous.as_deref(), lock);
    }
    if name == LIMINE {
        let before = before.ok_or_else(|| Error("original Limine configuration missing".into()))?;
        return crate::limine_default::replace(volume, before, body, lock);
    }
    let original = before
        .map(|previous| {
            let artifact = volume.artifact(Path::new(name), boot_entries::MAX_TEXT as u64)?;
            require(
                files::read_file(&artifact.file, boot_entries::MAX_TEXT, Some(0), true)?
                    == previous.as_bytes(),
                "boot metadata changed after inspection",
            )?;
            Ok::<_, Error>(artifact)
        })
        .transpose()?;
    let prepared =
        publication::Prepared::write(&volume.path(Path::new(name))?, body.as_bytes(), 0)?;
    if let Some(original) = &original {
        prepared.require_original(&original.file)?;
    }
    prepared.commit_authorized(original.is_some(), &mut || {
        lock.recheck()?;
        volume.writable()
    })?;
    volume
        .directory(
            Path::new(name)
                .parent()
                .ok_or_else(|| Error("boot metadata parent missing".into()))?,
        )?
        .sync_all()?;
    require(
        text(volume, name)? == body,
        "boot metadata readback differs",
    )
}

fn efi_entry(id: &str, flavor: &str) -> String {
    format!("enzimos-{id}-{flavor}.conf")
}

fn title(date: &str, id: &str, flavor: &str) -> String {
    let kernel = if flavor == "linux" {
        "Linux"
    } else {
        "Linux LTS"
    };
    // Two transactions can be captured in the same second.
    let suffix = id.rsplit('-').next().unwrap_or(id);
    format!("enzimOS restore point {date} UTC ({kernel}, {suffix})")
}

const BIOS_RESTORE_GROUP: &str = "Restore points";

/// The menu without the entries `owned` selects, keeping the same default.
/// `None` while the default itself is owned. Already removed entries are a no-op.
pub(super) fn menu_without(body: &str, owned: impl Fn(&str) -> bool) -> Result<Option<String>> {
    let parsed = boot_entries::menu(body)?;
    let selected = &parsed.entries[parsed.selected - 1].title;
    if owned(selected) {
        return Ok(None);
    }
    if !parsed.entries.iter().any(|entry| owned(&entry.title)) {
        return Ok(Some(body.to_owned()));
    }
    let kept = parsed
        .entries
        .iter()
        .filter(|entry| !owned(&entry.title))
        .collect::<Vec<_>>();
    let number = kept
        .iter()
        .position(|entry| &entry.title == selected)
        .ok_or_else(|| Error("BIOS default entry missing".into()))?;
    let mut next = parsed.header;
    for entry in kept {
        next.push_str(&entry.text);
    }
    let next = recovery_boot::replace_default(&next, "default_entry: ", &(number + 1).to_string())?;
    boot_entries::menu(&next)?;
    Ok(Some(next))
}

fn append_bios_date(original: &str, body: &str) -> Result<String> {
    let menu = boot_entries::menu(original)?;
    let count = menu.entries.len();
    let member = format!("{BIOS_RESTORE_GROUP}/");
    let group = menu
        .entries
        .iter()
        .position(|entry| entry.title == BIOS_RESTORE_GROUP);
    let at = group.map_or(count, |index| {
        menu.entries
            .iter()
            .enumerate()
            .skip(index + 1)
            .find(|(_, entry)| !entry.title.starts_with(&member))
            .map_or(count, |(position, _)| position)
    });
    let mut text = menu.header;
    for (index, entry) in menu.entries.into_iter().enumerate() {
        if index == at {
            text.push_str(body);
        }
        text.push_str(&entry.text);
    }
    text = text.trim_end().to_owned();
    text.push('\n');
    if group.is_none() {
        text.push_str(&format!("/+{BIOS_RESTORE_GROUP}\n"));
        text.push_str(body);
    } else if at == count {
        text.push_str(body);
    }
    let inserted = 1 + FLAVORS.len();
    let selected = menu.selected + usize::from(at < menu.selected) * inserted;
    recovery_boot::replace_default(&text, "default_entry: ", &selected.to_string())
}

type BootInput = (String, fs::File, u64, String);

pub(super) struct Stage {
    _work: tempfile::TempDir,
    kernels: Value,
    sources: Vec<BootInput>,
}

impl Stage {
    pub(super) fn build(
        snapshot: &fs::File,
        preview: bool,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Self> {
        let kernels = update_plan::installed_kernels()?;
        let stage = tempfile::Builder::new()
            .prefix("live-boot-")
            .tempdir_in(operation::STATE)?;
        let mut sources = Vec::new();
        for flavor in FLAVORS {
            authorize()?;
            let release = crate::identity::safe_id(json::string(&kernels[flavor])?)?;
            let kernel_path = format!("usr/lib/modules/{release}/vmlinuz");
            let kernel = files::open_relative(snapshot, Path::new(&kernel_path))?;
            let live_kernel = files::open_relative(
                &files::directory(Path::new("/"), Some(0))?,
                Path::new(&kernel_path),
            )?;
            let (bytes, hash) = stream_copy::hash_borrowed(&kernel, MAX_IMAGE, Some(0))?;
            require(
                stream_copy::hash_borrowed(&live_kernel, MAX_IMAGE, Some(0))?
                    == (bytes, hash.clone()),
                "snapshot kernel differs from initramfs build input",
            )?;
            sources.push((format!("vmlinuz-{flavor}"), kernel, bytes, hash));
            let image = stage.path().join(format!("initramfs-{flavor}.img"));
            let image_path = image
                .to_str()
                .ok_or_else(|| Error("initramfs stage path encoding".into()))?;
            let kernel_path = format!("/{kernel_path}");
            let mut args = vec!["-k", &kernel_path, "-g", image_path];
            if preview {
                args.extend(["-A", "enzimos-live-preview"]);
            }
            // mkinitcpio reports each hook. A loaded or slow machine may need
            // much longer than usual; only a build that stops progressing is
            // given up.
            let output = process::run_with_inactivity(
                "/usr/bin/mkinitcpio",
                &args,
                Duration::from_secs(2 * 3600),
                Duration::from_secs(15 * 60),
                512 * 1024,
            )?;
            require(
                output.status.success(),
                &format!(
                    "fixed command refused: {}",
                    process::refusal("/usr/bin/mkinitcpio", &output)
                ),
            )?;
            let initrd = files::open_relative(
                &files::directory(stage.path(), Some(0))?,
                Path::new(&format!("initramfs-{flavor}.img")),
            )?;
            let (bytes, hash) = stream_copy::hash_borrowed(&initrd, MAX_IMAGE, Some(0))?;
            sources.push((format!("initramfs-{flavor}.img"), initrd, bytes, hash));
        }
        Ok(Self {
            _work: stage,
            kernels,
            sources,
        })
    }

    pub(super) fn live(root: &fs::File, authorize: &mut dyn FnMut() -> Result<()>) -> Result<Self> {
        let owner = crate::secure_owner_source::Owner::observe()?;
        if let Some(material) = owner.material() {
            let kernels = update_plan::installed_kernels()?;
            crate::secure_modules::sign_live(root, &kernels, material, &mut || {
                authorize()?;
                owner.recheck()
            })?;
        }
        Self::build(root, false, authorize)
    }

    /// Build the live boot inputs in a child process that sees the updated
    /// module and firmware trees instead of the running kernel's retained view.
    pub(super) fn resumed(lock: &files::Lock) -> Result<Self> {
        let kernels = update_plan::installed_kernels()?;
        let stage = tempfile::Builder::new()
            .prefix("live-boot-")
            .tempdir_in(operation::STATE)?;
        let path = stage
            .path()
            .to_str()
            .ok_or_else(|| Error("boot stage path encoding".into()))?;
        lock.recheck()?;
        // The child's own image builds are bounded by their progress.
        let output = process::run_with_inactivity(
            super::worker::GATE,
            &["stage-boot", path],
            Duration::from_secs(5 * 3600),
            Duration::from_secs(30 * 60),
            512 * 1024,
        )?;
        require(
            output.status.success(),
            &process::refusal(super::worker::GATE, &output),
        )?;
        lock.recheck()?;
        let directory = files::directory(stage.path(), Some(0))?;
        require(
            files::directory_names(&directory, 8)?.len() == 4,
            "unexpected live boot stage output",
        )?;
        let mut sources = Vec::new();
        for flavor in FLAVORS {
            for name in [
                format!("vmlinuz-{flavor}"),
                format!("initramfs-{flavor}.img"),
            ] {
                let file = files::open_relative(&directory, Path::new(&name))?;
                let (bytes, hash) = stream_copy::hash_borrowed(&file, MAX_IMAGE, Some(0))?;
                sources.push((name, file, bytes, hash));
            }
        }
        Ok(Self {
            _work: stage,
            kernels,
            sources,
        })
    }

    /// Copy a freshly built live stage into the caller's empty directory.
    pub(super) fn export(&self, target: &Path) -> Result<()> {
        let directory = files::directory(target, Some(0))?;
        require(
            files::directory_names(&directory, 1)?.is_empty(),
            "live boot stage directory is not empty",
        )?;
        for (name, source, bytes, hash) in &self.sources {
            let mut source = source.try_clone()?;
            stream_copy::verified_with_checkpoint(
                &mut source,
                &directory,
                name,
                *bytes,
                hash,
                0,
                &mut || Ok(()),
            )?;
        }
        directory.sync_all()?;
        Ok(())
    }

    pub(super) fn required_space(&self, volume: &Volume) -> Result<u64> {
        let (_, allocation_unit) = update_resources::capacity(&volume.directory)?;
        let mut artifact_bytes = 0u64;
        for (_, _, bytes, _) in &self.sources {
            artifact_bytes = super::space::add(
                artifact_bytes,
                super::space::allocated(*bytes, allocation_unit)?,
            )?;
        }
        // Signing happens on the root filesystem. Only the finished UKIs
        // take ESP space alongside the raw inputs kept for entry verification.
        update_resources::publication_required(artifact_bytes, crate::secure_boot::configured()?)
    }

    fn install(
        &self,
        volume: &Volume,
        parent: &str,
        id: &str,
        reserve: u64,
        lock: &files::Lock,
    ) -> Result<Value> {
        require(
            update_resources::available(&volume.directory)?
                >= super::space::add(self.required_space(volume)?, reserve)?,
            "insufficient ESP space for restore point and publication reserve",
        )?;
        let mode = files::public_directory_mode(&volume.directory)?;
        files::ensure_directory(&volume.path(Path::new(parent))?, mode, 0)?;
        let relative = format!("{parent}/{id}");
        let directory = files::create_directory(&volume.path(Path::new(&relative))?, mode, 0)?;
        let mut artifacts = value!({});
        for (name, source, bytes, hash) in &self.sources {
            let mut source = source.try_clone()?;
            stream_copy::verified_with_checkpoint(
                &mut source,
                &directory,
                name,
                *bytes,
                hash,
                0,
                &mut || {
                    lock.recheck()?;
                    volume.writable()
                },
            )?;
            let path = format!("{relative}/{name}");
            let readback = volume.artifact(Path::new(&path), MAX_IMAGE)?;
            require(
                readback.bytes == *bytes && readback.sha == *hash,
                "restore point artifact readback differs",
            )?;
            artifacts[&path] = value!(hash);
        }
        directory.sync_all()?;
        volume.directory(Path::new(parent))?.sync_all()?;
        Ok(artifacts)
    }
}

fn prepare_signed(
    volume: &Volume,
    entry: &str,
    artifacts: &mut Value,
    lock: &files::Lock,
) -> Result<signed_entry::Wrapped> {
    let wrapped = signed_entry::wrap_retained_authorized(entry, lock, &mut || lock.recheck())?;
    let body = wrapped.text(&mut || lock.recheck())?;
    let fields = boot_entries::fields(body, false)?;
    signed_entry::verify(&fields)?;
    if let Some(path) = fields.get("uki") {
        let relative = path.trim_start_matches('/');
        artifacts[relative] = value!(volume.artifact(Path::new(relative), MAX_IMAGE)?.sha);
    }
    Ok(wrapped)
}

pub(super) fn publish(record: &Value, snapshot: &fs::File, lock: &files::Lock) -> Result<Value> {
    let stage = Stage::build(snapshot, true, &mut || lock.recheck())?;
    publish_staged(record, &stage, lock)
}

fn reserve(record: &Value) -> Result<u64> {
    record
        .get("esp_reserve")
        .map(json::unsigned)
        .transpose()
        .map(|value| value.unwrap_or(128 * super::MIB))
}

pub(super) fn publish_staged(record: &Value, stage: &Stage, lock: &files::Lock) -> Result<Value> {
    let intent = &record["boot"];
    let volume = Volume::observe()?;
    require(
        volume.uuid == super::field(intent, "uuid")?,
        "restore point ESP changed",
    )?;
    let id = crate::identity::safe_id(super::field(record, "id")?)?;
    let captured = chrono::DateTime::from_timestamp(
        i64::try_from(json::unsigned(&record["utc_seconds"])?)
            .map_err(|_| Error("restore point time overflow".into()))?,
        0,
    )
    .ok_or_else(|| Error("invalid restore point time".into()))?;
    let date = captured.format("%Y-%m-%d %H:%M:%S").to_string();
    let version = captured.format("%Y.%m.%d.%H%M%S");
    let options = preview_options(
        super::field(intent, "options")?,
        json::unsigned(&record["snapshot"]["id"])?,
    )?;
    let relative = format!("enzimos/live-restore/{id}");
    let mut artifacts =
        stage.install(&volume, "enzimos/live-restore", id, reserve(record)?, lock)?;
    let kernels = &stage.kernels;
    let signed = crate::secure_boot::configured()?;
    let bios_before = super::field(intent, "bios_before")?;
    let bios_date = format!("{date} UTC ({})", id.rsplit('-').next().unwrap_or(id));
    let mut bios_entries = format!("//+{bios_date}\n");
    let mut entries = value!({});
    let uefi = intent["uefi"] == true;
    for flavor in FLAVORS {
        let title = title(&date, id, flavor);
        let kernel = format!("/{relative}/vmlinuz-{flavor}");
        let initrd = format!("/{relative}/initramfs-{flavor}.img");
        if uefi {
            let name = format!("loader/entries/{}", efi_entry(id, flavor));
            let entry = format!(
                "title {title}\nsort-key enzimos-restore\nversion {version}\nlinux {kernel}\ninitrd {initrd}\noptions {options}\n"
            );
            let wrapped = prepare_signed(&volume, &entry, &mut artifacts, lock)?;
            let body = wrapped.text(&mut || lock.recheck())?;
            write(&volume, &name, None, body, lock)?;
            wrapped.recheck(&mut || lock.recheck())?;
            entries[flavor] = value!({"name":name,"sha256":json::sha256(body.as_bytes())});
        } else {
            let name = if flavor == "linux" {
                "Linux"
            } else {
                "Linux LTS"
            };
            let body = format!(
                "///{name}\n    protocol: linux\n    path: boot():{kernel}\n    module_path: boot():{initrd}\n    cmdline: {options}\n"
            );
            bios_entries.push_str(&body);
            entries[flavor] = value!({"name":format!("{BIOS_RESTORE_GROUP}/{bios_date}/{name}"),
                "sha256":json::sha256(body.as_bytes())});
        }
    }
    let selector = super::field(intent, "selector")?;
    let before = super::field(intent, "before")?;
    let (select_from, safe) = if uefi {
        (
            before.to_owned(),
            recovery_boot::replace_default(before, "default ", &efi_entry(id, "linux"))?,
        )
    } else {
        let bios = append_bios_date(bios_before, &bios_entries)?;
        let name = super::field(&entries["linux"], "name")?;
        let selected = recovery_boot::replace_default(&bios, "default_entry: ", name)?;
        boot_entries::menu(&selected)?;
        write(&volume, LIMINE, Some(bios_before), &bios, lock)?;
        (bios, selected)
    };
    require(
        text(&volume, selector)? == select_from,
        "selector changed during restore point publication",
    )?;
    Ok(
        value!({"from":select_from,"safe":safe,"entries":entries,"artifacts":artifacts,
        "kernels":kernels,"options":options,"signed":signed,"date":date}),
    )
}

pub(super) fn verify(record: &Value) -> Result<()> {
    let volume = Volume::observe()?;
    let intent = &record["boot"];
    verify_publication(&volume, intent, &record["publication"])
}

pub(super) fn verify_publication(volume: &Volume, intent: &Value, ready: &Value) -> Result<()> {
    require(
        volume.uuid == super::field(intent, "uuid")?,
        "restore point ESP changed",
    )?;
    let uefi = intent["uefi"] == true;
    let bios = if uefi {
        None
    } else {
        Some(boot_entries::menu(&text(volume, LIMINE)?)?)
    };
    for flavor in FLAVORS {
        let row = &ready["entries"][flavor];
        let name = super::field(row, "name")?;
        let body = if let Some(menu) = &bios {
            menu.entries
                .iter()
                .find(|entry| entry.title == name)
                .ok_or_else(|| Error("restore point BIOS entry missing".into()))?
                .text
                .clone()
        } else {
            let entry = text(volume, name)?;
            signed_entry::verify(&boot_entries::fields(&entry, false)?)?;
            entry
        };
        require(
            value!(json::sha256(body.as_bytes())) == row["sha256"],
            "restore point entry changed",
        )?;
    }
    for (name, sha) in json::object(&ready["artifacts"])? {
        require(
            value!(volume.artifact(Path::new(name), MAX_IMAGE)?.sha) == *sha,
            "restore point artifact changed",
        )?;
    }
    Ok(())
}

pub(super) fn select_safe(record: &Value, lock: &files::Lock) -> Result<()> {
    verify(record)?;
    let intent = &record["boot"];
    let volume = Volume::observe()?;
    if intent["uefi"] == true {
        require(
            recovery_activation_runtime::efi_guard_with_default()?,
            "UEFI selector authority changed",
        )?;
        boot_next_absent()?;
    }
    write(
        &volume,
        super::field(intent, "selector")?,
        Some(super::field(&record["publication"], "from")?),
        super::field(&record["publication"], "safe")?,
        lock,
    )
}

pub(super) fn restore_selector(
    record: &Value,
    lock: &files::Lock,
    allow_original: bool,
) -> Result<()> {
    let intent = &record["boot"];
    let volume = Volume::observe()?;
    require(
        volume.uuid == super::field(intent, "uuid")?,
        "restore point ESP changed",
    )?;
    if intent["uefi"] == true {
        require(
            recovery_activation_runtime::efi_guard_with_default()?,
            "UEFI selector authority changed",
        )?;
        boot_next_absent()?;
    }
    let selector = super::field(intent, "selector")?;
    let ready = record
        .get("live_publication")
        .unwrap_or(&record["publication"]);
    let from = super::field(ready, "from")?;
    let safe = super::field(ready, "safe")?;
    let actual = text(&volume, selector)?;
    if !(allow_original && actual == from) {
        write(&volume, selector, Some(safe), from, lock)?;
    }
    // The applied receipt follows; every boot file it names must be durable.
    volume.sync()
}

pub(super) fn try_once(record: &Value, flavor: &str, lock: &files::Lock) -> Result<Value> {
    require(FLAVORS.contains(&flavor), "unknown restore point kernel")?;
    let id = crate::identity::safe_id(super::field(record, "id")?)?;
    verify(record)?;
    lock.recheck()?;
    let uefi = record["boot"]["uefi"] == true;
    if uefi {
        boot_next_absent()?;
        crate::rolling_boot::arm_flavor(id, flavor, &Volume::observe()?)?;
    }
    Ok(
        value!({"id":id,"kernel":flavor,"entry": record["publication"]["entries"][flavor]["name"],
        "status": if uefi { "selected-once" } else { "select-from-boot-menu" }}),
    )
}

pub(super) fn publish_clone(record: &Value, point: &Value, lock: &files::Lock) -> Result<Value> {
    let volume = Volume::observe()?;
    let id = crate::identity::safe_id(super::field(record, "id")?)?;
    let point_id = crate::identity::safe_id(super::field(point, "id")?)?;
    let intent = &record["boot"];
    let uefi = intent["uefi"] == true;
    require(
        volume.uuid == super::field(intent, "uuid")?,
        "restore clone ESP changed",
    )?;
    verify(point)?;
    let options = kernel_arguments::append(
        &crate::boot_options::root_options(super::field(&point["boot"], "options")?, id)?,
        &format!("enzimos.live-restored={id}"),
    )?;
    let options = kernel_arguments::bounded(crate::display_handoff::for_running_system(&options))?;
    let relative = format!("/enzimos/live-restore/{point_id}");
    let mut artifacts = value!({});
    let mut entries = value!({});
    let bios_before = super::field(intent, "bios_before")?;
    let mut bios = bios_before.trim_end().to_owned();
    bios.push('\n');
    for flavor in FLAVORS {
        let title = format!(
            "enzimOS restored {} UTC ({flavor}, {id})",
            super::field(&point["publication"], "date")?
        );
        let kernel = format!("{relative}/vmlinuz-{flavor}");
        let initrd = format!("{relative}/initramfs-{flavor}.img");
        for name in [&kernel, &initrd] {
            let path = name.trim_start_matches('/');
            artifacts[path] = point["publication"]["artifacts"][path].clone();
        }
        if uefi {
            let name = format!("loader/entries/{}", efi_entry(id, flavor));
            let entry =
                format!("title {title}\nlinux {kernel}\ninitrd {initrd}\noptions {options}\n");
            let wrapped = prepare_signed(&volume, &entry, &mut artifacts, lock)?;
            let body = wrapped.text(&mut || lock.recheck())?;
            write(&volume, &name, None, body, lock)?;
            wrapped.recheck(&mut || lock.recheck())?;
            entries[flavor] = value!({"name":name,"sha256":json::sha256(body.as_bytes())});
        } else {
            let body = format!(
                "/{title}\n    protocol: linux\n    path: boot():{kernel}\n    module_path: boot():{initrd}\n    cmdline: {options}\n"
            );
            bios.push_str(&body);
            entries[flavor] = value!({"name":title,"sha256":json::sha256(body.as_bytes())});
        }
    }
    let from = if uefi {
        super::field(intent, "before")?.to_owned()
    } else {
        boot_entries::menu(&bios)?;
        write(&volume, LIMINE, Some(bios_before), &bios, lock)?;
        bios
    };
    Ok(value!({"from":from,"entries":entries,"artifacts":artifacts,
        "kernels":point["publication"]["kernels"],"options":options}))
}

pub(super) fn promote_clone(record: &Value, flavor: &str, lock: &files::Lock) -> Result<()> {
    require(FLAVORS.contains(&flavor), "unknown restored kernel")?;
    verify(record)?;
    let volume = Volume::observe()?;
    let selector = super::field(&record["boot"], "selector")?;
    let publication = &record["publication"];
    let original = super::field(publication, "from")?;
    let entry = super::field(&publication["entries"][flavor], "name")?;
    let next = if record["boot"]["uefi"] == true {
        require(
            recovery_activation_runtime::efi_guard_with_default()?,
            "UEFI selector authority changed",
        )?;
        boot_next_absent()?;
        let leaf = entry
            .strip_prefix("loader/entries/")
            .ok_or_else(|| Error("restored loader path".into()))?;
        require(
            crate::rolling_boot::variable("LoaderEntrySelected")? == leaf,
            "bootloader selected a different restored root",
        )?;
        recovery_boot::replace_default(original, "default ", leaf)?
    } else {
        let number = boot_entries::number(original, entry)?;
        recovery_boot::replace_default(original, "default_entry: ", &number.to_string())?
    };
    if text(&volume, selector)? == next {
        return Ok(());
    }
    write(&volume, selector, Some(original), &next, lock)
}

/// The staged updater's generation that started this boot, if any. An
/// installation that switched to live updates keeps booting that generation's
/// entries, which live publication then maintains.
fn running_generation() -> Result<Option<String>> {
    let command = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let command =
        std::str::from_utf8(&command).map_err(|_| Error("kernel options encoding".into()))?;
    if !kernel_arguments::arguments(command)
        .iter()
        .any(|argument| argument.parameter && argument.key() == Some("enzimos.generation"))
    {
        return Ok(None);
    }
    let generation = crate::boot_options::marker(command, "enzimos.generation")?;
    crate::identity::safe_id(&generation)?;
    Ok(Some(generation))
}

/// The loader entry live publication rewrites for `flavor`, from the default.
fn live_entry_name(
    selected: &str,
    root: &str,
    generation: Option<&str>,
    flavor: &str,
) -> Result<String> {
    if selected == "linux.conf" || selected == "linux-lts.conf" {
        return Ok(format!("loader/entries/{flavor}.conf"));
    }
    if root.starts_with("restored-") {
        return Ok(format!("loader/entries/{}", efi_entry(root, flavor)));
    }
    let generation = generation.ok_or_else(|| {
        Error("live kernel publication requires an installer, generation or restored entry".into())
    })?;
    require(
        FLAVORS
            .iter()
            .any(|kernel| selected == efi_entry(generation, kernel)),
        "the default entry is not the running generation's",
    )?;
    Ok(format!("loader/entries/{}", efi_entry(generation, flavor)))
}

pub(super) fn live_intent(intent: &Value) -> Result<Value> {
    let volume = Volume::observe()?;
    let root = crate::boot_options::subvolume_from_options(super::field(intent, "options")?)?;
    let uefi = intent["uefi"] == true;
    let bios = boot_entries::menu(super::field(intent, "bios_before")?)?;
    let generation = running_generation()?;
    let mut anchors = value!({});
    for flavor in FLAVORS {
        let name = if uefi {
            let config = boot_entries::fields(super::field(intent, "before")?, false)?;
            let selected = config
                .get("default")
                .ok_or_else(|| Error("live default entry missing".into()))?;
            live_entry_name(selected, &root, generation.as_deref(), flavor)?
        } else if let Some(generation) = generation
            .as_deref()
            .filter(|_| !root.starts_with("restored-"))
        {
            format!("enzimOS {generation} {flavor}")
        } else if root.starts_with("restored-") {
            let end = format!("({flavor}, {root})");
            bios.entries
                .iter()
                .find(|entry| {
                    entry.title.starts_with("enzimOS restored ") && entry.title.ends_with(&end)
                })
                .ok_or_else(|| Error("restored BIOS entry missing".into()))?
                .title
                .clone()
        } else {
            format!("enzimOS {flavor}")
        };
        let body = if uefi {
            text(&volume, &name)?
        } else {
            bios.entries
                .iter()
                .find(|entry| entry.title == name)
                .ok_or_else(|| Error("installed BIOS kernel entry missing".into()))?
                .text
                .clone()
        };
        let parsed = boot_entries::fields(&body, !uefi)?;
        let key = if uefi { "options" } else { "cmdline" };
        let options = parsed
            .get(key)
            .ok_or_else(|| Error("installed kernel options missing".into()))?;
        update_plan::options(options, &root)?;
        if uefi {
            signed_entry::verify(&parsed)?;
        }
        let mut files = value!({});
        for path in installed_files(&parsed) {
            files[&path] = value!(volume.artifact(Path::new(&path), MAX_IMAGE)?.sha);
        }
        anchors[flavor] = value!({"name":name,"body":body,"options":options,"files":files});
    }
    Ok(anchors)
}

/// The members of the initramfs each anchored entry boots, and the digest of
/// each entry's image file by flavor.
pub(super) fn initramfs_members(
    intent: &Value,
    anchors: &Value,
) -> Result<(std::collections::BTreeSet<String>, Value)> {
    use std::collections::BTreeSet;
    let mut members = BTreeSet::new();
    let mut images = value!({});
    visit_initramfs(intent, anchors, &mut |flavor, sha, initrd| {
        images[flavor] = value!(sha);
        for (path, entry) in crate::initramfs::inventory(initrd, &BTreeSet::new())? {
            if matches!(entry.mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK) {
                members.insert(path);
            }
        }
        Ok(())
    })?;
    Ok((members, images))
}

/// Called with a flavor, its image file digest and its initramfs bytes.
pub(super) type InitramfsVisitor<'a> = dyn FnMut(&str, &str, &[u8]) -> Result<()> + 'a;

/// Visit the initramfs each anchored kernel entry boots, with the flavor and
/// the digest of the image file the entry names (a UKI or the initramfs).
pub(super) fn visit_initramfs(
    intent: &Value,
    anchors: &Value,
    visit: &mut InitramfsVisitor<'_>,
) -> Result<()> {
    let volume = Volume::observe()?;
    let bios = intent["uefi"] != true;
    for flavor in FLAVORS {
        let fields = boot_entries::fields(super::field(&anchors[flavor], "body")?, bios)?;
        let (member, uki) = match fields.get("uki") {
            Some(path) => (path, true),
            None => (
                fields
                    .get(if bios { "module_path" } else { "initrd" })
                    .ok_or_else(|| Error("installed initramfs path missing".into()))?,
                false,
            ),
        };
        let path = member
            .trim()
            .trim_start_matches("boot():")
            .trim_start_matches('/');
        let artifact = volume.artifact(Path::new(path), MAX_IMAGE)?;
        let bytes = files::read_file(&artifact.file, MAX_IMAGE as usize, Some(0), true)?;
        artifact.recheck()?;
        let initrd = if uki {
            crate::pe::sections(&bytes)?
                .get(".initrd")
                .copied()
                .ok_or_else(|| Error("installed UKI lacks initramfs".into()))?
        } else {
            &bytes
        };
        visit(flavor, &artifact.sha, initrd)?;
    }
    Ok(())
}

/// Boot files the installer or its signer wrote for an entry, outside the
/// directories that dated points and live publications own.
fn installed_files(fields: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    ["linux", "initrd", "uki", "path", "module_path"]
        .iter()
        .filter_map(|key| fields.get(*key))
        .map(|value| {
            value
                .trim()
                .trim_start_matches("boot():")
                .trim_start_matches('/')
                .to_owned()
        })
        .filter(|path| {
            let root_image = !path.contains('/')
                && (path.starts_with("vmlinuz-") || path.starts_with("initramfs-"));
            let signed = path
                .strip_prefix("enzimos/secure-boot/")
                .is_some_and(|name| !name.contains('/') && name.ends_with(".efi"));
            (root_image || signed)
                && crate::identity::safe_id(path.rsplit('/').next().unwrap_or("")).is_ok()
        })
        .collect()
}

/// Each loader write is reported to `progress` first, so an interrupted
/// publication can be undone by [`undo_live`] before it is retried.
pub(super) fn publish_live(
    record: &Value,
    stage: &Stage,
    lock: &files::Lock,
    progress: &mut dyn FnMut(&Value) -> Result<()>,
) -> Result<Value> {
    let volume = Volume::observe()?;
    let intent = &record["boot"];
    let predecessor = &record["publication"];
    let safe = super::field(predecessor, "safe")?;
    let selector = super::field(intent, "selector")?;
    require(
        volume.uuid == super::field(intent, "uuid")? && text(&volume, selector)? == safe,
        "safe selection changed before live boot publication",
    )?;
    let id = crate::identity::safe_id(super::field(record, "id")?)?;
    let mut artifacts =
        stage.install(&volume, "enzimos/live-system", id, reserve(record)?, lock)?;
    let relative = format!("/enzimos/live-system/{id}");
    let mut entries = value!({});
    let uefi = intent["uefi"] == true;
    let mut safe_published = safe.to_owned();
    for flavor in FLAVORS {
        let anchor = &record["live_anchors"][flavor];
        let name = super::field(anchor, "name")?;
        let original = super::field(anchor, "body")?;
        let options = crate::secure_pcr::rotated_options(super::field(anchor, "options")?, || {
            crate::disk_unlock::tpm_enrolled(&crate::storage_runtime::Guard::observe()?)
        })?;
        let options =
            kernel_arguments::bounded(crate::display_handoff::for_running_system(&options))?;
        let kernel = format!("{relative}/vmlinuz-{flavor}");
        let initrd = format!("{relative}/initramfs-{flavor}.img");
        if uefi {
            let parsed = boot_entries::fields(original, false)?;
            let title = parsed
                .get("title")
                .ok_or_else(|| Error("installed loader title missing".into()))?;
            let entry = format!(
                "title {title}
linux {kernel}
initrd {initrd}
options {options}
"
            );
            let wrapped = prepare_signed(&volume, &entry, &mut artifacts, lock)?;
            let body = wrapped.text(&mut || lock.recheck())?;
            entries[flavor] = value!({"name":name,"sha256":json::sha256(body.as_bytes())});
            progress(&value!({"entries":entries,"artifacts":artifacts}))?;
            write(&volume, name, Some(original), body, lock)?;
            wrapped.recheck(&mut || lock.recheck())?;
        } else {
            require(
                safe_published.matches(original).count() == 1,
                "installed BIOS entry changed",
            )?;
            let entry = format!(
                "/{name}
    protocol: linux
    path: boot():{kernel}
    module_path: boot():{initrd}
    cmdline: {options}
"
            );
            safe_published = safe_published.replacen(original, &entry, 1);
            entries[flavor] = value!({"name":name,"sha256":json::sha256(entry.as_bytes())});
        }
    }
    let from = super::field(predecessor, "from")?;
    let live_selector = if uefi {
        from.to_owned()
    } else {
        progress(&value!({"bios":safe_published,"artifacts":artifacts}))?;
        write(&volume, selector, Some(safe), &safe_published, lock)?;
        let default = boot_entries::menu(from)?.selected;
        recovery_boot::replace_default(&safe_published, "default_entry: ", &default.to_string())?
    };
    Ok(
        value!({"from":live_selector,"safe":safe_published,"kernels":stage.kernels,
        "entries":entries,"artifacts":artifacts}),
    )
}

/// Undo an interrupted live publication: restore the installed entries it
/// rewrote, then remove the files only this attempt wrote.
pub(super) fn undo_live(record: &Value, lock: &files::Lock) -> Result<()> {
    let volume = Volume::observe()?;
    let intent = &record["boot"];
    require(
        volume.uuid == super::field(intent, "uuid")?,
        "live boot ESP changed",
    )?;
    let id = crate::identity::safe_id(super::field(record, "id")?)?;
    let partial = &record["live_partial"];
    if intent["uefi"] == true {
        for flavor in FLAVORS {
            let anchor = &record["live_anchors"][flavor];
            let name = super::field(anchor, "name")?;
            let original = super::field(anchor, "body")?;
            if partial["entries"][flavor]["name"] == name {
                // A cut after journaling but before the rename may leave the
                // prepared entry beside its original.
                super::space::remove_staging(&volume, Path::new(&format!("{name}.new")), lock)?;
            }
            let actual = text(&volume, name)?;
            if actual != original {
                require(
                    value!(json::sha256(actual.as_bytes())) == partial["entries"][flavor]["sha256"],
                    "installed boot entry changed outside the interrupted update",
                )?;
                write(&volume, name, Some(&actual), original, lock)?;
            }
        }
    } else {
        let selector = super::field(intent, "selector")?;
        let safe = super::field(&record["publication"], "safe")?;
        let actual = text(&volume, selector)?;
        if actual != safe {
            require(
                partial["bios"] == actual.as_str(),
                "boot menu changed outside the interrupted update",
            )?;
            write(&volume, selector, Some(&actual), safe, lock)?;
        }
    }
    let texts = root_rebind_boot::texts(&volume)?;
    let relative = format!("enzimos/live-system/{id}");
    require(
        !texts
            .values()
            .any(|body| body.contains(&format!("{relative}/"))),
        "interrupted live boot files are still referenced",
    )?;
    if fs::symlink_metadata(volume.path(Path::new(&relative))?).is_ok() {
        for member in files::directory_names(&volume.directory(Path::new(&relative))?, 16)? {
            let name = member
                .to_str()
                .filter(|name| super::retention::partial_member(name))
                .ok_or_else(|| Error("interrupted live boot directory has foreign files".into()))?;
            let path = format!("{relative}/{name}");
            let digest = super::retention::member_digest(&volume, &path)?;
            super::retention::remove_present(&volume, &path, &digest, lock)?;
        }
        lock.recheck()?;
        volume.writable()?;
        fs::remove_dir(volume.path(Path::new(&relative))?)?;
        volume
            .directory(Path::new("enzimos/live-system"))?
            .sync_all()?;
    }
    for (path, digest) in partial["artifacts"].as_object().into_iter().flatten() {
        if path.starts_with("enzimos/secure-boot/")
            && fs::symlink_metadata(volume.path(Path::new(path))?).is_ok()
            && !texts.values().any(|body| body.contains(path.as_str()))
        {
            super::retention::remove_artifact(&volume, path, digest, lock)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_publication_follows_the_running_generation_entries() {
        let name =
            |selected, root, generation| live_entry_name(selected, root, generation, "linux-lts");
        assert_eq!(
            name("linux.conf", "enzimos-root", None).unwrap(),
            "loader/entries/linux-lts.conf"
        );
        assert_eq!(
            name(
                "enzimos-api-1f-linux.conf",
                "enzimos-old-api-1f",
                Some("api-1f")
            )
            .unwrap(),
            "loader/entries/enzimos-api-1f-linux-lts.conf"
        );
        assert_eq!(
            name("enzimos-restored-0a-linux.conf", "restored-0a", None).unwrap(),
            "loader/entries/enzimos-restored-0a-linux-lts.conf"
        );
        assert!(
            name(
                "enzimos-api-2e-linux.conf",
                "enzimos-old-api-1f",
                Some("api-1f")
            )
            .is_err()
        );
        assert!(name("enzimos-api-1f-linux.conf", "enzimos-old-api-1f", None).is_err());
    }

    #[test]
    fn adds_a_date_without_moving_the_existing_bios_default() {
        let original = "default_entry: 4\n/normal\n/+Restore points\n//+older\n/previous\n";
        let entries = "//+newer\n///Linux\n///Linux LTS\n";
        let published = append_bios_date(original, entries).unwrap();
        let menu = boot_entries::menu(&published).unwrap();
        assert_eq!(menu.entries[menu.selected - 1].title, "previous");
        let selected = recovery_boot::replace_default(
            &published,
            "default_entry: ",
            "Restore points/newer/Linux LTS",
        )
        .unwrap();
        let menu = boot_entries::menu(&selected).unwrap();
        assert_eq!(
            menu.entries[menu.selected - 1].title,
            "Restore points/newer/Linux LTS"
        );
    }

    #[test]
    fn removing_a_date_group_twice_changes_nothing_more() {
        let menu = "default_entry: 1\n/normal\n/+Restore points\n//+old\n///Linux\n///Linux LTS\n//+new\n///Linux\n";
        let owned =
            |title: &str| title == "Restore points/old" || title.starts_with("Restore points/old/");
        let once = menu_without(menu, owned).unwrap().unwrap();
        assert!(!once.contains("//+old"));
        assert_eq!(menu_without(&once, owned).unwrap().unwrap(), once);
        let selected = "default_entry: 4\n/normal\n/+Restore points\n//+old\n///Linux\n";
        assert!(menu_without(selected, owned).unwrap().is_none());
    }

    #[test]
    fn installer_files_exclude_owned_publications() {
        let unsigned = boot_entries::fields(
            "title enzimOS\nlinux /vmlinuz-linux\ninitrd /initramfs-linux.img\noptions root=x\n",
            false,
        )
        .unwrap();
        assert_eq!(
            installed_files(&unsigned),
            ["vmlinuz-linux", "initramfs-linux.img"]
        );
        let live = boot_entries::fields(
            "title enzimOS\nlinux /enzimos/live-system/a/vmlinuz-linux\ninitrd /intel-ucode.img\noptions root=x\n",
            false,
        )
        .unwrap();
        assert!(installed_files(&live).is_empty());
        let bios = boot_entries::fields(
            "/enzimOS linux\n    protocol: linux\n    path: boot():/vmlinuz-linux\n    module_path: boot():/initramfs-linux.img\n    cmdline: root=x\n",
            true,
        )
        .unwrap();
        assert_eq!(
            installed_files(&bios),
            ["vmlinuz-linux", "initramfs-linux.img"]
        );
    }

    #[test]
    fn preview_binds_readonly_snapshot_and_disables_shared_mounts() {
        let options = preview_options(
            "root=UUID=example rootflags=subvol=enzimos-root,compress=zstd rw resume=/dev/swap enzimos.tpm-policy=example",
            256,
        )
        .unwrap();
        assert!(options.contains("rootflags=compress=zstd,subvolid=256"));
        assert!(options.contains("enzimos.tpm-policy=example"));
        assert!(options.contains(" ro enzimos.live-preview=1 fstab=no"));
        assert!(!options.contains("resume="));
        assert!(!options.split_whitespace().any(|word| word == "rw"));
    }
}
