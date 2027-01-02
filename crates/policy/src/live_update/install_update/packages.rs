// SPDX-License-Identifier: MIT
//! Bring the updated copy to the newest packages before anything starts it.
//!
//! The copy's own programs do the work inside a private view of it. Resolving and
//! downloading may use the network but cannot write to the copy. Installing can
//! write to the copy but has no network. Only the signing step sees the owner key.
use super::{Boot, FLAVORS, Image, MAX_IMAGE, Target, UPDATED_ROOT, initramfs_name, kernel_name};
use crate::{
    authority, authority_build, boot_entries, boot_options, deferred, newer_keys, operation,
    rolling_apply,
    rolling_update::{self, Check},
    secure_artifacts, secure_boot, secure_modules, secure_pcr, signed_entry, subvolume,
    update_resources,
};
use enzimos_platform::{Error, Result, files, json, process, require, stream_copy};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::{fd::AsFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Working files, inside the copy so that they go with it.
const WORK: &str = ".enzimos-update";
/// Where [`fetch`] sees them.
const STAGE: &str = "/run/enzimos-update";
/// Private copy of the signing keys while the owner certificate waits to be confirmed.
const SIGNING: &str = "signing";
const GPG: &str = "/etc/pacman.d/gnupg";
/// The approved keyring while installing. The script of a newer Arch keyring would
/// add to the one at Pacman's place, and fails without a secret key.
const INSTALL_GPG: &str = "/run/rolling-keyring";
const POLICY: &str = "/usr/lib/enzimos-native/enzimos-policy";
const RECOVERY_UNIT: &str = "etc/systemd/system/enzimos-recovery-image.service";
/// Publishing a package with this name turns the update during installation off.
const OFF: &str = "enzimos/enzimos-install-update-off";
/// Free space that stays after downloading and unpacking everything.
const SPARE: u64 = 4096 * super::super::MIB;
/// A download without new data for this long has failed.
const STALLED: Duration = Duration::from_secs(180);
const MAX: usize = 2 * 1024 * 1024;

/// Hooks for a running system: its services, kernel modules, boot partition and
/// firewall. The boot files are built below, and the keyring refresh waits for the
/// first start.
const MASKED_HOOKS: [&str; 11] = [
    "10-linux-modules-post.hook",
    "10-linux-modules-pre.hook",
    "36-systemd-modules-load.hook",
    "60-mkinitcpio-remove.hook",
    "87-enzimos-hardware-driver-kernel.hook",
    "87-enzimos-mesh-restart.hook",
    "90-enzimos-authority.hook",
    "90-enzimos-recovery-env.hook",
    "90-enzimos-remote-firewall.hook",
    "90-mkinitcpio-install.hook",
    "99-enzimos-runtime-check.hook",
];

/// Files the installer wrote that a package upgrade must leave alone.
const SETTINGS: [&str; 14] = [
    "etc/crypttab",
    "etc/crypttab.initramfs",
    "etc/enzimos/storage.json",
    "etc/enzimos/updates.json",
    "etc/fstab",
    "etc/hostname",
    "etc/hosts",
    "etc/locale.conf",
    "etc/locale.gen",
    "etc/localtime",
    "etc/mkinitcpio.conf",
    "etc/pacman.conf",
    "etc/pacman.d/mirrorlist",
    "etc/vconsole.conf",
];

/// What the update is doing, for the installer's progress line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Reading the package lists.
    Checking,
    /// Downloading, with the bytes received and expected.
    Downloading(u64, u64),
    /// Installing the packages.
    Installing,
    /// Building and checking the boot files.
    Finishing,
}

/// Called often. An error stops the update.
pub type Watch<'a> = &'a mut dyn FnMut(Progress) -> Result<()>;

/// How the packages of the copy compare with the repositories.
pub enum Upgrade<T = Boot> {
    /// Everything is up to date already.
    Current,
    /// Updates during installation are turned off by the repository.
    Off,
    /// The copy is upgraded and these files start it.
    Ready(T),
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error("installation update path encoding".into()))
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    fs::copy(from, to)?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Trust the packagers approved by `keyrings` and the enzimOS release key, nobody else.
fn trust(keyrings: &Path, work: &Path) -> Result<()> {
    let built = authority_build::shipped(keyrings, work)?;
    for name in ["pubring.gpg", "trustdb.gpg"] {
        copy_file(&built.directory.join(name), &Path::new(GPG).join(name))?;
    }
    fs::write(
        Path::new(GPG).join("gpg.conf"),
        format!("{}no-auto-check-trustdb\n", authority::CONFIG),
    )?;
    Ok(())
}

/// Resolve the full upgrade and download it. Runs in the private view that
/// [`upgrade`] sets up, where `/` is the copy.
///
/// # Errors
///
/// Fails outside that view, without a network, or when a package or signature is refused.
pub fn fetch() -> Result<Value> {
    operation::root_only()?;
    let stage = Path::new(STAGE);
    files::directory(stage, Some(0))?;
    let private = Path::new("/run/enzimos-trust");
    files::create_directory(private, 0o700, 0)?;
    trust(Path::new(authority_build::KEYRINGS), &private.join("media"))?;
    let mut check = Check::observe()?;
    if check.run(&["-Si", OFF])?.status.success() {
        return Ok(value!({"status":"off"}));
    }
    if let Some(sha) = newer_keys::pending(&check.review)? {
        let keyrings = newer_keys::unpack(&check, sha, stage, private)?;
        trust(&keyrings, &private.join("newest"))?;
        check = Check::observe()?;
    }
    match check.review["status"].as_str() {
        Some("up-to-date") => return Ok(value!({"status":"current"})),
        Some("available") => {}
        _ => {
            return Err(Error(
                "the newest packages do not fit together at the moment".into(),
            ));
        }
    }
    let download = check.review["download_bytes"].as_u64().unwrap_or(0);
    let needed = download
        .saturating_add(check.installed_bytes)
        .saturating_add(SPARE);
    require(
        update_resources::available(&files::directory(stage, Some(0))?)? >= needed,
        "not enough space on the disk for the update",
    )?;
    let inputs = stage.join("inputs");
    fs::copy(&check.configuration, inputs.join("pacman.conf"))?;
    fs::write(inputs.join("review.json"), json::canonical(&check.review)?)?;
    let sync = inputs.join("sync");
    fs::create_dir(&sync)?;
    for entry in fs::read_dir(check.db.join("sync"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(entry.path(), sync.join(entry.file_name()))?;
        }
    }
    let kernels = rolling_apply::download(&check, &stage.join("cache"))?;
    Ok(value!({"status":"ready","kernels":kernels}))
}

fn received(directory: &Path) -> u64 {
    fs::read_dir(directory).map_or(0, |entries| {
        entries
            .flatten()
            .filter_map(|entry| Some((entry.path(), entry.metadata().ok()?)))
            .map(|(path, meta)| {
                if meta.is_dir() {
                    received(&path)
                } else {
                    meta.len()
                }
            })
            .sum()
    })
}

/// Follow a download from outside and stop it when nothing arrives any more.
struct Pace<'a> {
    cache: PathBuf,
    review: PathBuf,
    total: Option<u64>,
    bytes: u64,
    changed: Instant,
    looked: Option<Instant>,
    watch: Watch<'a>,
}

impl Pace<'_> {
    fn look(&mut self) -> Result<()> {
        if self
            .looked
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
        {
            self.looked = Some(Instant::now());
            if self.total.is_none() {
                self.total = fs::read(&self.review)
                    .ok()
                    .and_then(|body| json::decode(&body, MAX).ok())
                    .and_then(|review| review["download_bytes"].as_u64());
            }
            let bytes = received(&self.cache);
            if bytes != self.bytes {
                self.bytes = bytes;
                self.changed = Instant::now();
            }
            require(
                self.changed.elapsed() < STALLED,
                "the download stopped receiving data",
            )?;
        }
        (self.watch)(self.total.map_or(Progress::Checking, |total| {
            Progress::Downloading(self.bytes.min(total), total)
        }))
    }
}

/// The copy and its working files.
#[derive(Clone, Copy)]
enum Publication<'a> {
    Pc(&'a Target<'a>),
    Googlebook,
}
struct Stage<'a> {
    publication: Publication<'a>,
    root: PathBuf,
    work: PathBuf,
    media: &'a Path,
}

impl Stage<'_> {
    fn run(&self, command: &[&str], watch: &mut dyn FnMut() -> Result<()>) -> Result<Vec<u8>> {
        let boot = self.work.join("boot");
        let extra: &[&str] = match self.publication {
            Publication::Pc(_) => &[],
            Publication::Googlebook => &["--bind", utf8(&boot)?, "/run/enzimos-lapis-stage"],
        };
        rolling_apply::run_worker_with_keyring(
            &self.root,
            &self.work.join("cache"),
            &self.work.join("inputs"),
            INSTALL_GPG,
            extra,
            command,
            watch,
        )
    }

    /// Complaints of Pacman about `packages` and all dependencies, one per line.
    /// Some exist on every installation.
    fn complaints(
        &self,
        packages: &[&str],
        watch: &mut dyn FnMut() -> Result<()>,
    ) -> Result<BTreeSet<String>> {
        let keyring = self.work.join("gnupg");
        let mut found = BTreeSet::new();
        for (option, names) in [("-Qkq", packages), ("-Dk", &[])] {
            let output = rolling_apply::run_isolated(
                &self.root,
                &["--unshare-net", "--bind", utf8(&keyring)?, GPG],
                &[&["/usr/bin/pacman", option], names].concat(),
                Duration::from_secs(900),
                watch,
            )?;
            require(
                matches!(output.status.code(), Some(0 | 1)),
                &process::refusal("Pacman check", &output),
            )?;
            for stream in [&output.stdout, &output.stderr] {
                found.extend(
                    String::from_utf8_lossy(stream)
                        .lines()
                        .filter(|line| !line.starts_with("No database errors"))
                        .map(str::to_owned),
                );
            }
        }
        Ok(found)
    }

    fn inventory(&self, watch: &mut dyn FnMut() -> Result<()>) -> Result<String> {
        String::from_utf8(self.run(&["/usr/bin/pacman", "-Q"], watch)?)
            .map_err(|_| Error("package inventory encoding".into()))
    }
}

fn settings(root: &Path) -> Result<BTreeMap<&'static str, Option<String>>> {
    SETTINGS
        .into_iter()
        .map(|name| {
            let path = root.join(name);
            let body = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_symlink() => {
                    Some(fs::read_link(&path)?.to_string_lossy().into_owned())
                }
                Ok(_) => Some(json::sha256(&fs::read(&path)?)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            Ok((name, body))
        })
        .collect()
}

/// The accounts of `root`, one line each. Packages may add some but change none.
fn accounts(root: &Path) -> Result<BTreeSet<String>> {
    let mut lines = BTreeSet::new();
    for name in ["passwd", "shadow"] {
        let body = zeroize::Zeroizing::new(fs::read_to_string(root.join("etc").join(name))?);
        lines.extend(
            body.lines()
                .map(|line| json::sha256(format!("{name}:{line}").as_bytes())),
        );
    }
    Ok(lines)
}

/// Names of the driver modules for `release` that do not come with the kernel.
fn external_modules(root: &Path, release: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for directory in ["updates/dkms", "extramodules"] {
        let path = root.join("usr/lib/modules").join(release).join(directory);
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some((module, _)) = name.split_once(".ko") {
                names.insert(module.to_owned());
            }
        }
    }
    Ok(names)
}

/// Every kernel directory belongs to an installed kernel, and no driver was lost.
fn verify_modules(stage: &Stage<'_>, before: &Value, after: &Value) -> Result<()> {
    let expected = FLAVORS
        .iter()
        .map(|flavor| json::string(&after[*flavor]).map(str::to_owned))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(stage.root.join("usr/lib/modules"))? {
        let entry = entry?;
        if entry.path().join("vmlinuz").exists() {
            found.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    require(
        found == expected,
        "installed kernels differ from their packages",
    )?;
    for flavor in FLAVORS {
        let old = external_modules(stage.media, json::string(&before[flavor])?)?;
        let new = external_modules(&stage.root, json::string(&after[flavor])?)?;
        if let Some(lost) = old.difference(&new).next() {
            return Err(Error(format!(
                "driver {lost} is not available for the new {flavor} kernel"
            )));
        }
    }
    Ok(())
}

/// The recovery image is built on the first start for the kernel its unit names.
fn rename_recovery_kernel(root: &Path, before: &Value, after: &Value) -> Result<()> {
    let old = format!("--kernel {} ", json::string(&before["linux"])?);
    let new = format!("--kernel {} ", json::string(&after["linux"])?);
    let path = root.join(RECOVERY_UNIT);
    let body = String::from_utf8(files::read(&path, 65536, Some(0), true)?)
        .map_err(|_| Error("recovery image unit encoding".into()))?;
    require(
        body.matches(&old).count() == 1,
        "recovery image unit names another kernel",
    )?;
    files::atomic(
        &path,
        body.replace(&old, &new).as_bytes(),
        0o644,
        Some(0),
        true,
    )
}

/// Kernel options of the copy's entry for `flavor`, as [`super::switch`] writes them.
fn options(target: &Target<'_>, flavor: &str) -> Result<String> {
    let entry = super::read_text(target.volume, &format!("{}/{flavor}.conf", super::ENTRIES))?
        .ok_or_else(|| Error("installed boot entry missing".into()))?;
    let fields = boot_entries::fields(&entry, false)?;
    boot_options::root_options(super::text_field(&fields, "options")?, UPDATED_ROOT)
}

/// Whether the owner key may sign although the person confirms its certificate only at the next start:
/// the installer left exactly this certificate on the ESP for that. False: it is confirmed already.
fn pending(confirmed: bool, request: Option<&[u8]>, certificate: &[u8]) -> Result<bool> {
    require(
        confirmed || request == Some(certificate),
        "this installation did not request the certificate of the owner key",
    )?;
    Ok(!confirmed)
}

/// The control folder for the signing step. Until the certificate is confirmed, signing is only
/// possible in the state the installer signs in: the key marked as being installed. That state
/// exists only in a private copy, which goes as soon as the images are signed.
fn signing_control(
    target: &Target<'_>,
    stage: &Stage<'_>,
    control: &Path,
    mode: &str,
    owner: &secure_boot::Material,
) -> Result<PathBuf> {
    if mode != "shim-mok-uki" {
        eprintln!("installation update: signing with the certificate enrolled in the firmware");
        return Ok(control.to_owned());
    }
    let request = files::read_optional(
        &target.boot.join(secure_boot::ENROLLMENT_CERTIFICATE),
        16384,
        Some(0),
        false,
    )?;
    if !pending(
        secure_boot::mok_contains(&owner.der)?,
        request.as_deref(),
        &owner.der,
    )? {
        eprintln!("installation update: signing with the certificate already confirmed in shim");
        return Ok(control.to_owned());
    }
    eprintln!(
        "installation update: signing with the certificate this installation asks to confirm at the next start"
    );
    let private = stage.work.join(SIGNING);
    files::create_directory(&private, 0o700, 0)?;
    let folder = private.join("secure-boot");
    owner.write_new(&folder, 0)?;
    files::atomic(
        &folder.join(secure_boot::MOK_PREPARE),
        b"1\n",
        0o600,
        Some(0),
        false,
    )?;
    // The boot options name the TPM policy key that signs the image's measurements.
    let policy = files::directory_relative(target.control, Path::new("tpm-policy"), Some(0))?;
    secure_pcr::PolicyKey::load(&policy)?.write(&files::create_directory(
        &private.join("tpm-policy"),
        0o700,
        0,
    )?)?;
    Ok(private)
}

/// Build and sign one boot image. Returns its path below the ESP.
fn sign_image(
    target: &Target<'_>,
    stage: &Stage<'_>,
    control: &Path,
    certificate: &str,
    flavor: &str,
    watch: &mut dyn FnMut() -> Result<()>,
) -> Result<String> {
    let boot = stage.work.join("boot");
    let digest = |name: &str| -> Result<String> {
        let file = files::open_relative(&files::directory(&boot, Some(0))?, Path::new(name))?;
        Ok(stream_copy::hash_borrowed(&file, MAX_IMAGE, Some(0))?.1)
    };
    let kernel = digest(&format!("vmlinuz-{flavor}"))?;
    let initrd = digest(&format!("initramfs-{flavor}.img"))?;
    let options = options(target, flavor)?;
    let name = format!(
        "enzimos/secure-boot/{}.efi",
        signed_entry::digest(&kernel, &initrd, &options, certificate)?
    );
    fs::create_dir_all(boot.join("enzimos/secure-boot"))?;
    let output = rolling_apply::run_isolated(
        &stage.root,
        &[
            "--unshare-net",
            "--bind",
            utf8(&boot)?,
            "/boot",
            "--bind",
            utf8(control)?,
            crate::operation::CONTROL,
        ],
        &[
            POLICY,
            "secure-boot",
            "build-uki",
            "--kernel",
            &format!("/boot/vmlinuz-{flavor}"),
            "--initrd",
            &format!("/boot/initramfs-{flavor}.img"),
            "--options",
            &options,
            "--destination",
            &format!("/boot/{name}"),
        ],
        Duration::from_secs(1800),
        watch,
    )?;
    require(
        output.status.success(),
        &format!("signing the boot image failed: {}", answer(&output)),
    )?;
    let body = files::read(&boot.join(&name), MAX_IMAGE as usize, Some(0), true)?;
    secure_artifacts::verify_payload(&body, &kernel, &initrd, &options)?;
    Ok(name)
}

/// Build and sign the boot images of both kernels. Returns their paths below the ESP.
fn sign_images(
    target: &Target<'_>,
    stage: &Stage<'_>,
    control: &Path,
    mode: &str,
    owner: &secure_boot::Material,
    watch: &mut dyn FnMut() -> Result<()>,
) -> Result<BTreeMap<String, String>> {
    let certificate = json::sha256(&owner.pem);
    let signed = signing_control(target, stage, control, mode, owner).and_then(|control| {
        FLAVORS
            .into_iter()
            .map(|flavor| {
                let name = sign_image(target, stage, &control, &certificate, flavor, watch)?;
                Ok((flavor.to_owned(), name))
            })
            .collect()
    });
    files::remove_tree(
        &files::directory(&stage.work, Some(0))?,
        SIGNING.as_ref(),
        65536,
    )?;
    signed
}

/// The policy tool prints its error as JSON on standard output.
fn answer(output: &process::Output) -> String {
    json::decode(&output.stdout, MAX)
        .ok()
        .and_then(|value| value["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| process::refusal("the package tool", output))
}

fn install(
    stage: &Stage<'_>,
    expected: &Value,
    control: &Path,
    watch: Watch<'_>,
) -> Result<Option<Boot>> {
    let mut installing = || watch(Progress::Installing);
    let inputs = stage.work.join("inputs");
    let mut review = json::decode(&fs::read(inputs.join("review.json"))?, MAX)?;
    if let Publication::Googlebook = stage.publication {
        // Fetch verified every cached archive against this review. The board
        // transaction also checks remaining transfer size, which must now be
        // zero. Never authorize another download during the offline commit.
        require(
            review["download_bytes"].is_u64(),
            "missing installation download size",
        )?;
        review["download_bytes"] = value!(0);
        files::atomic(
            &inputs.join("review.json"),
            &json::canonical(&review)?,
            0o644,
            Some(0),
            true,
        )?;
    }
    let before = stage.inventory(&mut installing)?;
    require(
        json::sha256(before.trim().as_bytes()) == review["inventory_sha256"],
        "the installed packages changed after the check",
    )?;
    let changed = review["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| json::string(&row["name"]))
        .collect::<Result<Vec<_>>>()?;
    let known = stage.complaints(&changed, &mut installing)?;
    let cache = stage.work.join("cache");
    let old = rolling_apply::observe_kernels(&stage.root, &cache, &inputs, &mut installing)?;
    let settings_before = settings(&stage.root)?;
    let accounts_before = accounts(&stage.root)?;
    for hook in MASKED_HOOKS {
        std::os::unix::fs::symlink("/dev/null", inputs.join(hook))?;
    }
    rolling_apply::copy_sync(&inputs.join("sync"), &review, &stage.root)?;
    stage.run(
        &[
            rolling_update::TRANSACTION,
            "commit",
            "/run/rolling-inputs/pacman.conf",
            "/var/lib/pacman",
            INSTALL_GPG,
            "/run/rolling-cache",
            "/run/rolling-inputs/review.json",
        ],
        &mut installing,
    )?;

    let mut finishing = || watch(Progress::Finishing);
    let after = stage.inventory(&mut finishing)?;
    rolling_apply::verify_installed(before.trim(), after.trim(), &review)?;
    let kernels = rolling_apply::observe_kernels(&stage.root, &cache, &inputs, &mut finishing)?;
    require(
        kernels == *expected,
        "installed kernels differ from the downloaded packages",
    )?;
    // Its package hook reports errors but lets the transaction pass.
    stage.run(&[POLICY, "desktop", "setup", "--root", "/"], &mut finishing)?;
    verify_modules(stage, &old, &kernels)?;
    match stage.publication {
        Publication::Pc(_) => {
            rename_recovery_kernel(&stage.root, &old, &kernels)?;
            // Building the recovery environment on the first start needs all of these.
            stage.run(
        &[
            "/usr/bin/python",
            "-c",
            "import runpy; list(runpy.run_path('/usr/lib/enzimos/recovery-env/build-from-system.py')['recovery_packages']())",
        ],
        &mut finishing,
    )?;
        }
        Publication::Googlebook => {
            stage.run(
                &["/usr/lib/enzimos-lapis/republisher/stage.py", "post"],
                &mut finishing,
            )?;
        }
    }
    if let Some(new) = stage
        .complaints(&changed, &mut finishing)?
        .difference(&known)
        .next()
    {
        return Err(Error(format!("package check after the update: {new}")));
    }
    let settings_after = settings(&stage.root)?;
    if let Some((name, _)) = settings_before
        .iter()
        .find(|(name, body)| settings_after.get(*name) != Some(*body))
    {
        return Err(Error(format!("the update changed /{name}")));
    }
    require(
        accounts_before.is_subset(&accounts(&stage.root)?),
        "the update changed an account",
    )?;

    let target = match stage.publication {
        Publication::Googlebook => return Ok(None),
        Publication::Pc(target) => target,
    };
    let owner = secure_boot::mode_at(target.control, 0)?
        .map(|mode| {
            secure_boot::Material::load(&control.join("secure-boot"), 0).map(|owner| (mode, owner))
        })
        .transpose()?;
    if let Some((_, owner)) = &owner {
        let root = files::directory(&stage.root, Some(0))?;
        secure_modules::sign_live(&root, &kernels, owner, &mut finishing)?;
    }
    let boot = stage.work.join("boot");
    rolling_apply::stage_boot(
        &stage.root,
        &boot,
        &cache,
        &inputs,
        &kernels,
        &mut finishing,
    )?;
    let signed = match &owner {
        Some((mode, owner)) => sign_images(target, stage, control, mode, owner, &mut finishing)?,
        None => BTreeMap::new(),
    };
    let directory = files::directory(&boot, Some(0))?;
    let mut images = Vec::new();
    for flavor in FLAVORS {
        for (staged, name) in [
            (format!("vmlinuz-{flavor}"), kernel_name(flavor)),
            (format!("initramfs-{flavor}.img"), initramfs_name(flavor)),
        ] {
            images.push(Image {
                name,
                file: files::open_relative(&directory, Path::new(&staged))?,
            });
        }
    }
    for name in signed.values() {
        images.push(Image {
            name: name.clone(),
            file: files::open_beneath(&directory, Path::new(name))?,
        });
    }
    Ok(Some(Boot { images, signed }))
}

/// Upgrade the copy that [`super::prepare`] made of the root `media`, and build its boot files.
///
/// # Errors
///
/// Fails when the packages cannot be resolved, downloaded, verified or installed, when a
/// check of the result fails, or when `watch` stops it. The caller then calls [`super::discard`].
pub fn upgrade(target: &Target<'_>, media: &str, watch: Watch<'_>) -> Result<Upgrade> {
    match transaction(
        Publication::Pc(target),
        target.top,
        media,
        UPDATED_ROOT,
        watch,
    )? {
        Upgrade::Current => Ok(Upgrade::Current),
        Upgrade::Off => Ok(Upgrade::Off),
        Upgrade::Ready(boot) => Ok(Upgrade::Ready(
            boot.ok_or_else(|| Error("missing PC boot images".into()))?,
        )),
    }
}

/// Upgrade a fresh Googlebook snapshot. The caller publishes its staged boot set only on success.
///
/// # Errors
/// Rejects an unbound snapshot or any failure of the shared installation checks.
pub fn upgrade_googlebook(
    top: &Path,
    media: &str,
    name: &str,
    watch: Watch<'_>,
) -> Result<Upgrade<()>> {
    let id = name.strip_prefix("enzimos-lapis-").unwrap_or_default();
    require(
        id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()) && media == "enzimos-root",
        "invalid installation generation",
    )?;
    let root = top.join(name);
    let copy = files::directory(&root, Some(0))?;
    let config = json::decode(
        &files::read(&root.join("etc/enzimos/storage.json"), MAX, Some(0), true)?,
        MAX,
    )?;
    require(config["root_subvol"] == media, "unexpected installed root")?;
    crate::fallback::normalize(&root, name, &config, &copy)?;
    match transaction(Publication::Googlebook, top, media, name, watch)? {
        Upgrade::Current => Ok(Upgrade::Current),
        Upgrade::Off => Ok(Upgrade::Off),
        Upgrade::Ready(_) => Ok(Upgrade::Ready(())),
    }
}

fn transaction(
    publication: Publication<'_>,
    top: &Path,
    media: &str,
    name: &str,
    watch: Watch<'_>,
) -> Result<Upgrade<Option<Boot>>> {
    let root = top.join(name);
    let work = root.join(WORK);
    files::create_directory(&work, 0o755, 0)?;
    for (name, mode) in [
        ("boot", 0o755),
        ("cache", 0o755),
        ("gnupg", 0o700),
        ("inputs", 0o755),
    ] {
        files::create_directory(&work.join(name), mode, 0)?;
    }
    let media = top.join(media);
    let stage = Stage {
        publication,
        root,
        work,
        media: &media,
    };
    let configuration = json::decode(
        &files::read(
            &stage.root.join("etc/enzimos/storage.json"),
            MAX,
            Some(0),
            true,
        )?,
        MAX,
    )?;
    let control = top.join(json::string(&configuration["control_subvol"])?);
    let resolver = rolling_apply::resolver()?;
    let mut binds = resolver.each_ref().map(String::as_str).to_vec();
    let gnupg = stage.work.join("gnupg");
    binds.extend([
        "--bind",
        utf8(&stage.work)?,
        STAGE,
        "--bind",
        utf8(&gnupg)?,
        GPG,
    ]);
    // The installed board policy records a fresh runtime integrity check on
    // every new root. Its report is local to this read-only package check.
    match publication {
        Publication::Pc(_) => {}
        Publication::Googlebook => binds.extend(["--tmpfs", "/var/lib/enzimos-runtime-check"]),
    }
    binds.extend(["--remount-ro", "/"]);
    let mut pace = Pace {
        cache: stage.work.join("cache"),
        review: stage.work.join("inputs/review.json"),
        total: None,
        bytes: 0,
        changed: Instant::now(),
        looked: None,
        watch,
    };
    let output = rolling_apply::run_isolated(
        &stage.root,
        &binds,
        &[POLICY, "install-update", "fetch"],
        Duration::from_secs(3600),
        &mut || pace.look(),
    )?;
    let watch = pace.watch;
    if !output.status.success() {
        return Err(Error(answer(&output)));
    }
    let answer = json::decode(&output.stdout, MAX)?;
    match answer["status"].as_str() {
        Some("ready") => {}
        Some("current") => return Ok(Upgrade::Current),
        Some("off") => return Ok(Upgrade::Off),
        _ => return Err(Error("unknown answer from the package check".into())),
    }
    if let Publication::Googlebook = publication {
        use std::os::unix::fs::MetadataExt;
        let boot = stage.work.join("boot");
        fs::set_permissions(&boot, fs::Permissions::from_mode(0o700))?;
        let source = media.metadata()?.dev();
        let device = stage.root.metadata()?.dev();
        require(source != device, "expected detached installation")?;
        files::atomic(
            &boot.join("request.json"),
            &json::canonical(
                &value!({"root":name,"root_device":device,"live_device":source,"install":true}),
            )?,
            0o600,
            Some(0),
            false,
        )?;
    }
    let boot = install(&stage, &answer["kernels"], &control, watch)?;
    let directory = files::directory(&stage.work, Some(0))?;
    for name in ["cache", "gnupg", "inputs"] {
        files::remove_tree(&directory, name.as_ref(), 65536)?;
    }
    let mounted = files::directory(&stage.root.join("boot"), Some(0))?;
    for name in files::directory_names(&mounted, 4096)? {
        files::remove_tree(&mounted, &name, 65536)?;
    }
    match publication {
        Publication::Pc(target) => owe_keyring_refresh(target.control)?,
        Publication::Googlebook => owe_keyring_refresh(&files::directory(&control, Some(0))?)?,
    }
    subvolume::sync(files::directory(top, Some(0))?.as_fd())?;
    Ok(Upgrade::Ready(boot))
}

/// Refresh the running trust list on the next start, as after every keyring package.
fn owe_keyring_refresh(control: &File) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("the clock of this computer is wrong".into()))?;
    let owed = deferred::next(None, "authority", &operation::boot_id()?, now.as_secs())?;
    let mut body = json::canonical(&owed)?;
    body.push(b'\n');
    let directory = files::ensure_directory_relative(control, Path::new("deferred"), 0o700, 0)?;
    files::atomic_relative(
        &directory,
        Path::new("authority.json"),
        &body,
        0o600,
        Some(0),
        true,
        4096,
    )
}

/// Both versions share one log folder, which the copy's own programs could not see.
/// Its lines count once the copy is kept.
pub(super) fn move_log(top: &Path) -> Result<()> {
    let root = top.join(UPDATED_ROOT);
    let written = root.join("var/log/pacman.log");
    let body = match fs::read(&written) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        body => body?,
    };
    let configuration = json::decode(
        &files::read(
            &root.join("etc/enzimos/storage.json"),
            1024 * 1024,
            Some(0),
            true,
        )?,
        1024 * 1024,
    )?;
    if let Some(shared) = configuration["data_subvols"]["/var/log"].as_str() {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(top.join(shared).join("pacman.log"))?
            .write_all(&body)?;
        fs::remove_file(written)?;
    }
    Ok(())
}

/// Remove the working files once the boot files are on the ESP.
pub(super) fn clean(root: &File) -> Result<()> {
    files::remove_tree(root, WORK.as_ref(), 65536)?;
    subvolume::sync(root.as_fd())
}

#[cfg(test)]
mod tests {
    use super::pending;

    #[test]
    fn unconfirmed_key_signs_only_for_this_installations_own_request() {
        assert!(!pending(true, None, b"own").unwrap());
        assert!(pending(false, Some(b"own"), b"own").unwrap());
        assert!(pending(false, Some(b"other"), b"own").is_err());
        assert!(pending(false, None, b"own").is_err());
    }
}
