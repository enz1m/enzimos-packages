// SPDX-License-Identifier: MIT
//! Installed recovery presents snapshots from the selected read-only filesystem.
use crate::{
    birth_runtime, boot_entries, boot_options,
    boot_volume::Volume,
    media_plan, namespaces, operation, recovery_context,
    recovery_devices::Block,
    recovery_records::text,
    storage,
    storage_runtime::{IndependentGuard, rows},
};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, fs::File, os::fd::AsFd, path::Path, time::Duration};

const BOOT_ESP: &str = "/run/enzimos-recovery-env/esp";
const INSTALLED: &str = "/run/enzimos-installed/root";
const ORIGIN: &str = "/run/enzimos/graphical-recovery-origin.json";
const AUTHORITY: &str = "/etc/pacman.d/gnupg";
const POLICY: &str = "/usr/lib/enzimos-native";
const PROFILE: &str = "rd.systemd.wants=enzimos-recovery-env-root.service";

fn boot_profile(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .filter(|word| *word == PROFILE)
        .count()
        == 1
        && !cmdline.split_whitespace().any(|word| {
            [
                "enzimos.installer-rescue=",
                "enzimos.run=",
                "rootflags=",
                "rdinit=",
            ]
            .iter()
            .any(|key| word.starts_with(key))
        })
}

/// Whether the running boot requested the installed graphical RAM environment.
///
/// # Errors
/// Fails if the kernel command line cannot be observed.
pub fn requested() -> Result<bool> {
    let cmdline = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let cmdline = std::str::from_utf8(&cmdline)
        .map_err(|_| Error("recovery boot options encoding".into()))?;
    Ok(cmdline.split_whitespace().any(|word| word == PROFILE))
}

fn require_profile() -> Result<()> {
    namespaces::initial()?;
    let cmdline = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let cmdline = std::str::from_utf8(&cmdline)
        .map_err(|_| Error("recovery boot options encoding".into()))?;
    let ram = files::directory(Path::new("/"), Some(0))?;
    require(
        boot_profile(cmdline),
        "installed graphical recovery boot entry required",
    )?;
    mount_view("/", &ram, "tmpfs", "/", false)?;
    let usr = files::directory(Path::new("/usr"), Some(0))?;
    mount_view("/usr", &usr, "squashfs", "/", true)?;

    Ok(())
}

fn require_signed_image_options() -> Result<()> {
    if !crate::secure_boot::configured()? {
        return Ok(());
    }
    let cmdline = files::read_kernel(Path::new("/proc/cmdline"), 65536)?;
    let cmdline = std::str::from_utf8(&cmdline)
        .map_err(|_| Error("recovery boot options encoding".into()))?;
    for key in [
        "enzimos.recovery_env.base_sha256=",
        "enzimos.recovery_env.usr_sha256=",
    ] {
        let digests = cmdline
            .split_whitespace()
            .filter_map(|word| word.strip_prefix(key))
            .collect::<Vec<_>>();
        require(
            matches!(digests.as_slice(), [digest] if crate::identity::sha(digest).is_ok()),
            "owner boot policy requires the signed graphical recovery image",
        )?;
    }
    Ok(())
}

struct Attached {
    config: Value,
    root: File,
    top: File,
    control: File,
    volume: Volume,
    binding: Value,
    system_disk: Block,
    boot_disk: Block,
}

fn mount_view(
    path: &str,
    file: &File,
    kind: &str,
    root: &str,
    readonly: bool,
) -> Result<enzimos_platform::mountinfo::Row> {
    let mut found = rows()?.into_iter().filter(|r| r.target == path);
    let row = found
        .next()
        .ok_or_else(|| Error(format!("recovery mount missing at {path}")))?;
    require(
        found.next().is_none()
            && row.id == mount_identity::id(file.as_fd(), false)?
            && row.filesystem == kind
            && row.root == root
            && (!readonly || row.options.split(',').any(|option| option == "ro")),
        &format!("recovery mount binding changed at {path}"),
    )?;
    Ok(row)
}

impl Attached {
    fn observe() -> Result<Self> {
        require_profile()?;

        let config = storage::config()?;
        let filesystem = text(&config, "filesystem_uuid")?;
        let name = text(&config, "root_subvol")?;
        let (root, identity, readonly) =
            birth_runtime::observe(Path::new(INSTALLED), name, filesystem)?;
        mount_view(INSTALLED, &root, "btrfs", &format!("/{name}"), true)?;
        let config_file = files::open_relative(&root, Path::new("etc/enzimos/storage.json"))?;
        require(
            !readonly
                && mount_identity::id(config_file.as_fd(), true)?
                    == mount_identity::id(root.as_fd(), true)?
                && json::decode(
                    &files::read_file(&config_file, 16384, Some(0), true)?,
                    16384,
                )? == config,
            "installed graphical recovery storage changed",
        )?;
        let top = files::directory(Path::new(IndependentGuard::TOP), Some(0))?;
        let top_row = mount_view(IndependentGuard::TOP, &top, "btrfs", "/", true)?;
        require(
            top_row
                .filesystem_options
                .split(',')
                .any(|opt| matches!(opt, "rescue=nologreplay" | "nologreplay" | "norecovery")),
            "graphical recovery inspection requires Btrfs log replay disabled",
        )?;
        let from_top = birth_runtime::observe(
            &Path::new(IndependentGuard::TOP).join(name),
            name,
            filesystem,
        )?;
        require(
            from_top.1 == identity,
            "installed root differs from the retained filesystem",
        )?;

        let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
        require_signed_image_options()?;
        let volume = Volume::observe()?;
        let boot = files::directory(Path::new(BOOT_ESP), Some(0))?;
        let boot_row = mount_view(BOOT_ESP, &boot, "vfat", "/", true)?;
        let esp_row = mount_view("/boot", &volume.directory, "vfat", "/", true)?;
        let device = (boot_row.major, boot_row.minor);
        require(
            device == (esp_row.major, esp_row.minor),
            "mounted ESP differs from recovery boot ESP",
        )?;
        let devices = crate::topology::btrfs_roots(filesystem)?;
        let [system] = devices.as_slice() else {
            return Err(Error(
                "graphical recovery requires one Btrfs block device".into(),
            ));
        };
        let system_disk = Block::by_device(*system)?;
        let boot_disk = Block::by_device(device)?;
        system_disk.owns_mounted_btrfs(filesystem)?;
        system_disk.same_physical_disk(&boot_disk)?;
        let fstab = files::open_relative(&root, Path::new("etc/fstab"))?;
        let fstab = files::read_file(&fstab, 65536, Some(0), true)?;
        require(
            crate::media_rescue::esp_uuid(
                std::str::from_utf8(&fstab)
                    .map_err(|_| Error("installed fstab encoding".into()))?,
            )?
            .eq_ignore_ascii_case(&volume.uuid),
            "installed ESP differs from recovery boot ESP",
        )?;
        let entry = default_entry(&volume)?;
        require(
            boot_options::subvolume_from_options(text(&entry, "options")?)
                .is_ok_and(|value| value == name)
                || crate::live_update::recovery_default(&entry)? == identity,
            "installed recovery root differs from the default boot entry",
        )?;

        let binding = value!({"boot_id":operation::boot_id()?,"storage":config,
            "root":identity,"boot_uuid":volume.uuid,"boot_default":entry});
        Ok(Self {
            config,
            root,
            top,
            control,
            volume,
            binding,
            system_disk,
            boot_disk,
        })
    }

    fn digest(&self, review: &media_plan::Review) -> Result<String> {
        json::fingerprint(
            &value!({"binding":self.binding,"review":review.review_digest()?,
            "dated_points":crate::live_update::recovery_points()?}),
        )
    }

    fn review(&self) -> Result<media_plan::Review> {
        self.volume.recheck()?;
        media_plan::review(&self.config, &self.control, self.top.as_fd())
    }
}

fn default_fields(volume: &Volume) -> Result<BTreeMap<String, String>> {
    let read = |path: &str| -> Result<String> {
        let artifact = volume.artifact(Path::new(path), boot_entries::MAX_TEXT as u64)?;
        let body = files::read_file(&artifact.file, boot_entries::MAX_TEXT, Some(0), true)?;
        artifact.recheck()?;
        String::from_utf8(body).map_err(|_| Error("graphical recovery loader text encoding".into()))
    };
    let name = crate::loader_default::observed_entry(volume)?;
    boot_entries::fields(&read(&format!("loader/entries/{name}"))?, false)
}

fn default_entry(volume: &Volume) -> Result<Value> {
    let entry = default_fields(volume)?;
    crate::signed_entry::verify(&entry)?;
    Ok(value!(entry))
}

/// Root to mount read-only before loading the installed administrators.
///
/// # Errors
/// Refuses outside graphical recovery or if neither a named root nor a pending preview resolves.
pub fn boot_default_root() -> Result<String> {
    operation::root_only()?;
    require_profile()?;
    let volume = Volume::observe()?;
    let esp = files::directory(Path::new(BOOT_ESP), Some(0))?;
    let mounted = mount_view("/boot", &volume.directory, "vfat", "/", true)?;
    let origin = mount_view(BOOT_ESP, &esp, "vfat", "/", true)?;
    require(
        (mounted.major, mounted.minor) == (origin.major, origin.minor),
        "mounted ESP differs from recovery boot ESP",
    )?;
    let fields = default_fields(&volume)?;
    let options = fields
        .get("options")
        .ok_or_else(|| Error("recovery boot default has no kernel options".into()))?;
    let root = match boot_options::subvolume_from_options(options) {
        Ok(name) => name,
        Err(_) => {
            crate::recovery_bootstrap::protect_credentials()?;
            crate::signed_entry::verify(&fields)?;
            let expected = crate::live_update::recovery_default(&value!(fields))?;
            let name = text(&expected, "path")?;
            let top = files::directory(Path::new(IndependentGuard::TOP), Some(0))?;
            mount_view(IndependentGuard::TOP, &top, "btrfs", "/", true)?;
            let root = files::directory_relative(&top, Path::new(name), Some(0))?;
            let (identity, readonly) = crate::subvolume::observe(root.as_fd(), name)?;
            require(
                !readonly && identity == expected,
                "installed root differs from the interrupted update",
            )?;
            name.to_owned()
        }
    };
    volume.recheck()?;
    Ok(root)
}

fn selection_path(source: &Value, filesystem: &str) -> Result<(File, std::path::PathBuf)> {
    let snapshot = &source["snapshot"]["object"];
    let name = text(snapshot, "path")?;
    let path = Path::new(IndependentGuard::TOP).join(name);
    let (file, observed, readonly) = birth_runtime::observe(&path, name, filesystem)?;
    require(
        observed == *snapshot && readonly,
        "recovery snapshot identity changed",
    )?;
    Ok((file, path))
}

fn dated_point(request: &Value) -> Result<Option<Value>> {
    Ok(crate::live_update::recovery_points()?
        .into_iter()
        .find(|row| row["birth"] == request["birth"] && row["generation"] == request["generation"]))
}

/// List root-owned snapshot records or review the exact inventory of a selected point.
///
/// # Errors
/// Fails when the boot, storage, selection or inventory changes.
pub fn inspect(request: Option<&Value>) -> Result<Value> {
    let lock = operation::lock_graphical_recovery()?;
    let attached = Attached::observe()?;
    let review = attached.review()?;
    let digest = attached.digest(&review)?;
    let filesystem = text(&attached.config, "filesystem_uuid")?;
    let mut result = if let Some(request) = request {
        require(
            request["digest"] == digest,
            "Recovery choices changed. Refresh the list.",
        )?;
        if let Some(point) = dated_point(request)? {
            let before = crate::live_update::recovery_point_inventory(text(&point, "birth")?)?;
            value!({"before":before,"now":crate::generation_stage::inventory(&attached.root)?,
                "created_seconds":point["created_seconds"]})
        } else {
            let (source, generation, _) =
                review.selection(text(request, "birth")?, text(request, "generation")?)?;
            let (snapshot, path) = selection_path(source, filesystem)?;
            recovery_context::contents(
                &value!({"material":generation["material"],"generation":generation["generation"]}),
                &path,
                &attached.volume,
            )?;
            let before = crate::generation_stage::inventory(&snapshot)?;
            require(
                json::sha256(before.as_bytes()) == source["inventory_sha256"],
                "Snapshot package inventory changed.",
            )?;
            value!({"before":before,"now":crate::generation_stage::inventory(&attached.root)?,
            "created_seconds":crate::subvolume::creation_time(snapshot.as_fd())?})
        }
    } else {
        let mut choices = review.choices()?;
        for choice in &mut choices {
            let (source, _, _) =
                review.selection(text(choice, "birth")?, text(choice, "generation")?)?;
            let (file, path) = selection_path(source, filesystem)?;
            choice["created_seconds"] = value!(crate::subvolume::creation_time(file.as_fd())?);
            let compatible = matching_policy(&path)?;
            choice["available"] = value!(compatible);
            choice["reason"] = value!(if compatible {
                ""
            } else {
                "This restore point requires a matching recovery runtime."
            });
        }
        choices.extend(crate::live_update::recovery_points()?);
        let hostname = files::open_relative(&attached.root, Path::new("etc/hostname"))?;
        let hostname = files::read_file(&hostname, 4096, Some(0), true)?;
        let hostname = std::str::from_utf8(&hostname)
            .map_err(|_| Error("System name encoding.".into()))?
            .trim();
        require(
            !hostname.is_empty() && !hostname.chars().any(char::is_control),
            "Invalid system name.",
        )?;
        value!({"choices":choices,"offline":true,"images":[],"activations":{},"runs":{},"system":hostname})
    };
    lock.recheck()?;
    let current = Attached::observe()?;
    require(
        current.binding == attached.binding && current.review()? == review,
        "graphical recovery observation changed",
    )?;
    result["digest"] = value!(digest);
    Ok(result)
}

fn matching_policy(snapshot: &Path) -> Result<bool> {
    Ok(crate::native_policy_files::observe(Path::new(POLICY))?
        == crate::native_policy_files::observe(&snapshot.join("usr/lib/enzimos-native"))?)
}

fn policy_sha() -> Result<String> {
    let policy = files::open_relative(
        &files::directory(Path::new(POLICY), Some(0))?,
        Path::new("enzimos-policy"),
    )?;
    enzimos_platform::stream_copy::hash_borrowed(&policy, 128 * 1024 * 1024, Some(0))
        .map(|(_, sha)| sha)
}

pub(crate) fn origin() -> Result<Value> {
    require_profile()?;
    require_signed_image_options()?;
    let record = json::decode(&files::read(Path::new(ORIGIN), 4096, Some(0), true)?, 4096)?;
    crate::recovery_records::media_origin(&record)?;
    require(
        record["schema"] == 2
            && record["boot_id"] == operation::boot_id()?
            && record["kernel"] == namespaces::kernel_release()?
            && record["policy_sha256"] == policy_sha()?,
        "graphical recovery boot origin changed",
    )?;
    Ok(record)
}

fn unmount(path: &str) -> Result<()> {
    operation::query(
        "/usr/bin/umount",
        &["--", path],
        Duration::from_secs(30),
        65536,
        &[0],
    )?;
    Ok(())
}

struct Views {
    config: Value,
    system: Block,
    esp: Block,
    removed: Vec<&'static str>,
    writable: Vec<&'static str>,
}

impl Views {
    fn boot(&self, readonly: bool) -> Result<()> {
        crate::media_rescue::mount_esp(&self.esp, readonly, "/boot")
    }

    fn top(&self, readonly: bool) -> Result<()> {
        crate::media_rescue::mount_block(
            &self.system,
            "btrfs",
            crate::media_rescue::root_options(readonly),
            IndependentGuard::TOP,
        )
    }

    fn open_writable(&mut self) -> Result<()> {
        let home = files::directory(Path::new("/home"), Some(0))?;
        let home_name = text(&self.config, "home_subvol")?;
        let home_row = mount_view("/home", &home, "btrfs", &format!("/{home_name}"), true)?;
        let filesystem = text(&self.config, "filesystem_uuid")?;
        require(
            crate::filesystem::observe(home.as_fd())?["filesystem_uuid"] == filesystem
                && home_row
                    .filesystem_options
                    .split(',')
                    .any(|opt| opt == "ro"),
            "graphical recovery home mount changed",
        )?;
        drop(home);
        // Btrfs log replay is a filesystem-wide option. Fully detach inspection before enabling it.
        for path in [
            "/home",
            INSTALLED,
            operation::CONTROL,
            IndependentGuard::TOP,
            "/boot",
            BOOT_ESP,
        ] {
            unmount(path)?;
            self.removed.push(path);
        }
        self.system.same_physical_disk(&self.esp)?;
        self.top(false)?;
        self.writable.push(IndependentGuard::TOP);
        self.system.owns_mounted_btrfs(filesystem)?;
        self.boot(false)?;
        self.writable.push("/boot");
        for (role, path) in [
            ("control_subvol", operation::CONTROL),
            ("authority_subvol", AUTHORITY),
        ] {
            files::ensure_directory(Path::new(path), 0o700, 0)?;
            let source = format!("{}/{}", IndependentGuard::TOP, text(&self.config, role)?);
            operation::query(
                "/usr/bin/mount",
                &["--bind", &source, path],
                Duration::from_secs(30),
                65536,
                &[0],
            )?;
            self.writable.push(path);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        while let Some(path) = self.writable.last() {
            unmount(path)?;
            self.writable.pop();
        }
        while let Some(path) = self.removed.last().copied() {
            match path {
                "/boot" => self.boot(true)?,
                BOOT_ESP => crate::media_rescue::mount_esp(&self.esp, true, BOOT_ESP)?,
                IndependentGuard::TOP => self.top(true)?,
                path => {
                    let role = match path {
                        INSTALLED => "root_subvol",
                        "/home" => "home_subvol",
                        operation::CONTROL => "control_subvol",
                        _ => return Err(Error("unrecognized recovery mount".into())),
                    };
                    let options = format!(
                        "ro,rescue=nologreplay,nodev,nosuid,noexec,subvol={}",
                        text(&self.config, role)?,
                    );
                    crate::media_rescue::mount_block(&self.system, "btrfs", &options, path)?;
                }
            }
            self.removed.pop();
        }
        Ok(())
    }
}

impl Drop for Views {
    fn drop(&mut self) {
        if !self.writable.is_empty() || !self.removed.is_empty() {
            let _ = self.close();
        }
    }
}

/// Apply an exact graphical recovery selection from the authenticated root helper.
///
/// # Errors
/// Fails when authorization, boot origin, mounts or reviewed records change.
pub fn apply(request: &Value, authorize: &mut dyn FnMut() -> Result<()>) -> Result<Value> {
    let lock = operation::lock_graphical_recovery()?;
    authorize()?;
    let attached = Attached::observe()?;
    let review = attached.review()?;
    require(
        request["digest"] == attached.digest(&review)?,
        "Recovery choices changed. Refresh and review them again.",
    )?;
    let id = text(request, "birth")?;
    let generation = text(request, "generation")?;
    let filesystem = text(&attached.config, "filesystem_uuid")?;
    let dated = dated_point(request)?.is_some();
    if dated {
        crate::live_update::recovery_point_inventory(id)?;
    } else {
        let (source, record, _) = review.selection(id, generation)?;
        let (snapshot, path) = selection_path(source, filesystem)?;
        recovery_context::contents(
            &value!({"material":record["material"],"generation":generation}),
            &path,
            &attached.volume,
        )?;
        require(
            matching_policy(&path)?,
            "Snapshot requires a matching recovery runtime.",
        )?;
        drop(snapshot);
    }
    let expected = review.review_digest()?;
    authorize()?;
    lock.recheck()?;
    require(
        Attached::observe()?.binding == attached.binding
            && attached.review()? == review
            && request["digest"] == attached.digest(&review)?,
        "Graphical recovery installation changed during authorization.",
    )?;
    let boot_origin = value!({"schema":2,"boot_id":operation::boot_id()?,
        "kernel":namespaces::kernel_release()?,"policy_sha256":policy_sha()?,
        "filesystem_uuid":filesystem,"boot_uuid":attached.volume.uuid,"root":attached.binding["root"]});
    crate::recovery_records::media_origin(&boot_origin)?;
    files::atomic(
        Path::new(ORIGIN),
        &json::canonical(&boot_origin)?,
        0o600,
        Some(0),
        false,
    )?;
    let Attached {
        config,
        root,
        top,
        control,
        volume,
        system_disk,
        boot_disk,
        ..
    } = attached;
    drop((root, top, control, volume));
    let mut views = Views {
        config,
        system: system_disk,
        esp: boot_disk,
        removed: Vec::new(),
        writable: Vec::new(),
    };
    let result = (|| {
        views.open_writable()?;
        authorize()?;
        lock.recheck()?;
        if dated {
            return crate::live_update::restore_from_recovery(id, &views.config, &lock, authorize);
        }
        let plan = media_plan::prepare_locked(&views.config, id, generation, &expected, &lock)?;
        let result = media_plan::execute_locked(&plan, &lock, |_, _| authorize())?;
        Ok::<_, Error>(value!({"run":plan["id"],"result":result}))
    })();
    let closed = views.close();
    if let Err(error) = closed {
        eprintln!("Graphical recovery mount cleanup requires review: {error}");
    }
    let mut result = result?;
    result["message"] = if dated {
        value!(
            "The restored system is ready for a trial boot. Restart, then confirm it to make it permanent."
        )
    } else {
        value!("Recovery is complete. Restart to use the restored system.")
    };
    Ok(result)
}
