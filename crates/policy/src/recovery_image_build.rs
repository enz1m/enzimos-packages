// SPDX-License-Identifier: MIT
//! Build a new native image, measure the base, then publish through durable intent.
use crate::{
    identity, initramfs, native_policy_files, operation, recovery_build_source::Source,
    recovery_image as images, recovery_image_publish, transition_idle::Snapshot,
};
use enzimos_platform::{Error, Result, files, json, process, require, stream_copy};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Cursor,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt},
    },
    path::Path,
    time::Duration,
};
pub(crate) const CONFIG: &str = "/usr/lib/enzimos-native/recovery-image-mkinitcpio.conf";
pub(crate) const HOOK: &str = "/usr/lib/initcpio/install/enzimos-recovery-image";
pub(crate) const DESCRIPTOR: &str = "usr/lib/enzimos-native/recovery-image.json";
const TOOLS: &[&str] = &[
    "cryptsetup",
    "blkid",
    "findmnt",
    "mount",
    "umount",
    "lsblk",
    "modprobe",
    "kmod",
    "btrfs",
    "pacman",
    "sbsign",
    "sbverify",
    "objcopy",
];
const PCR_SIGNING_FILES: &[&str] = &[
    "usr/lib/systemd/systemd-measure",
    "usr/lib/libtss2-esys.so.0",
    "usr/lib/libtss2-mu.so.0",
    "usr/lib/libtss2-rc.so.0",
    "usr/lib/libtss2-sys.so.1",
    "usr/lib/libtss2-tcti-device.so.0",
];
fn check_base(
    base: &[u8],
    release: &str,
    policy: &Value,
    builtin: &[u8],
    marker: &[u8],
) -> Result<usize> {
    let wanted = enzimos_platform::json::object(policy)?
        .keys()
        .map(|name| format!("usr/lib/enzimos-native/{name}"))
        .chain(["init", "etc/initrd-release"].map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let seen = initramfs::inventory(base, &wanted)?;
    require(
        !seen.contains_key(DESCRIPTOR),
        "base image already contains descriptor; no adoption",
    )?;
    for (name, sha) in enzimos_platform::json::object(policy)? {
        let member = seen
            .get(&format!("usr/lib/enzimos-native/{name}"))
            .ok_or_else(|| Error("image policy member missing".into()))?;
        require(
            member.mode & libc::S_IFMT == libc::S_IFREG
                && member.mode & 0o022 == 0
                && member.sha.as_deref() == sha.as_str(),
            "image native policy bytes differ",
        )?;
        if name.starts_with("enzimos-") {
            require(
                member.mode & 0o111 != 0,
                "image native executable mode missing",
            )?;
        }
    }
    let init = seen
        .get("init")
        .ok_or_else(|| Error("native default image init missing".into()))?;
    require(
        init.mode & libc::S_IFMT == libc::S_IFREG
            && init.mode & 0o111 != 0
            && init.sha.as_deref() == policy["enzimos-recovery-image-init"].as_str(),
        "image default init differs from refusing native init",
    )?;
    let release_marker = seen
        .get("etc/initrd-release")
        .ok_or_else(|| Error("independent release marker missing from built image".into()))?;
    require(
        !marker.is_empty()
            && release_marker.mode & libc::S_IFMT == libc::S_IFREG
            && release_marker.mode & 0o022 == 0
            && release_marker.sha.as_deref() == Some(json::sha256(marker).as_str()),
        "independent release marker differs from original OS identity",
    )?;
    for tool in TOOLS {
        let name = format!("usr/bin/{tool}");
        require(
            seen.contains_key(&name),
            "image fixed coordinator tool missing",
        )?;
    }
    for name in PCR_SIGNING_FILES {
        require(
            seen.get(*name).is_some_and(|member| {
                member.mode & libc::S_IFMT == libc::S_IFREG
                    && member.mode & 0o022 == 0
                    && member.mode & 0o111 != 0
            }),
            &format!("image PCR signing executable missing or unsafe: {name}"),
        )?;
    }
    let builtin = std::str::from_utf8(builtin)
        .map_err(|_| Error("built-in kernel module encoding".into()))?;
    for module in ["dm-crypt", "btrfs", "vfat"] {
        let matches = |name: &str| {
            name.rsplit('/').next().is_some_and(|file| {
                file == format!("{module}.ko")
                    || file
                        .strip_prefix(&format!("{module}.ko."))
                        .is_some_and(|s| matches!(s, "xz" | "zst" | "gz"))
            })
        };
        let prefix = format!("usr/lib/modules/{release}/");
        require(
            seen.keys()
                .any(|name| name.starts_with(&prefix) && matches(name))
                || builtin.split_whitespace().any(matches),
            "image storage kernel module missing",
        )?;
    }
    Ok(seen.len())
}
/// Image payloads use the retained, verified streaming publisher. Metadata
/// atomic writers keep their separate 32 MiB cap; this role admits only the two
/// fixed image members within the existing 192 MiB image contract.
pub(crate) fn stage_artifact(parent: &File, name: &str, body: &[u8], owner: u32) -> Result<File> {
    require(
        matches!(name, "kernel" | "initrd.img")
            && !body.is_empty()
            && body.len() <= images::MAX_IMAGE as usize
            && parent.metadata()?.mode() & 0o7777 == 0o700,
        "private fixed image artifact staging bounds",
    )?;
    stream_copy::verified_reader(
        &mut Cursor::new(body),
        parent,
        name,
        body.len() as u64,
        &json::sha256(body),
        0o600,
        owner,
        false,
    )
}
struct FirstBootClaim<'a> {
    parent: &'a File,
    pending: File,
    original: files::FileIdentity,
}
impl<'a> FirstBootClaim<'a> {
    fn observe(parent: &'a File) -> Result<Self> {
        let pending = files::open_relative(parent, Path::new("recovery-image-pending"))?;
        require(
            pending.metadata()?.mode() & 0o7777 == 0o600
                && files::read_file(&pending, 1, Some(0), true)?.is_empty(),
            "original empty first-boot pending flag required",
        )?;
        let original = files::identity(&pending.metadata()?);
        Ok(Self {
            parent,
            pending,
            original,
        })
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (unlinkat).")]
    fn finish(self) -> Result<()> {
        let named = files::open_relative(self.parent, Path::new("recovery-image-pending"))?;
        require(
            files::identity(&named.metadata()?) == self.original
                && files::identity(&self.pending.metadata()?) == self.original,
            "first-boot pending flag changed; attempt retained",
        )?;
        require(
            // SAFETY: The name is a NUL-terminated literal and `self.parent` keeps the descriptor
            // open.
            unsafe {
                libc::unlinkat(
                    self.parent.as_raw_fd(),
                    c"recovery-image-pending".as_ptr(),
                    0,
                )
            } == 0,
            "first-boot pending flag removal uncertain; no replay",
        )?;
        self.parent.sync_all()?;
        require(
            self.pending.metadata()?.nlink() == 0,
            "first-boot original pending flag remained linked",
        )
    }
}
fn claim_first_boot<'a>(parent: &'a File, body: &[u8]) -> Result<FirstBootClaim<'a>> {
    let claim = FirstBootClaim::observe(parent)?;
    files::atomic_relative(
        parent,
        Path::new("recovery-image-attempted"),
        body,
        0o600,
        Some(0),
        false,
        128 * 1024,
    )?;
    let named = files::open_relative(parent, Path::new("recovery-image-pending"))?;
    require(
        files::identity(&named.metadata()?) == claim.original
            && files::identity(&claim.pending.metadata()?) == claim.original,
        "first-boot pending flag changed after claim; no replay",
    )?;
    Ok(claim)
}

pub(crate) fn interrupted_attempt(parent: &File) -> Result<Option<Value>> {
    if files::optional_relative(parent, Path::new("recovery-image-pending"))?.is_none() {
        return Ok(None);
    }
    attempt_record(parent)
}

fn attempt_record(parent: &File) -> Result<Option<Value>> {
    let Some(file) = files::optional_relative(parent, Path::new("recovery-image-attempted"))?
    else {
        return Ok(None);
    };
    let attempt = json::decode(
        &files::read_file(&file, 128 * 1024, Some(0), true)?,
        128 * 1024,
    )?;
    json::fields(&attempt, "schema boot kernel options automatic_replay")?;
    require(
        attempt["schema"] == 1 && attempt["automatic_replay"] == false,
        "invalid first-boot recovery attempt",
    )?;
    Ok(Some(attempt))
}

pub(crate) fn retry_matches(attempt: &Value, id: &str, record: &Value) -> Result<bool> {
    let options = crate::recovery_records::text(attempt, "options")?;
    Ok(
        matches!(record["phase"].as_str(), Some("artifacts" | "ready"))
            && record["created_boot"] == attempt["boot"]
            && record["inputs"]["identity"]["kernel_release"] == attempt["kernel"]
            && record["options"] == format!("{} enzimos.recovery={id}", options.trim()),
    )
}

struct Retry {
    id: String,
    journal_sha256: String,
    record: Value,
    attempt: Value,
}
impl Retry {
    fn observe(guard: &crate::storage_runtime::Guard) -> Result<Self> {
        let attempt = interrupted_attempt(guard.control())?
            .ok_or_else(|| Error("interrupted first-boot recovery attempt required".into()))?;
        use crate::recovery_journal::{Journal, Kind};
        let images = Journal::open(Kind::Images, false)?;
        let publications = Journal::open(Kind::Publications, false)?;
        let mut candidate = None;
        for (id, record) in &images.records {
            if retry_matches(&attempt, id, record)? {
                require(candidate.is_none(), "multiple interrupted recovery images")?;
                let journal = publications
                    .records
                    .get(id)
                    .ok_or_else(|| Error("original recovery publication missing".into()))?;
                crate::recovery_publication::expected_record(journal, record)?;
                candidate = Some(Self {
                    id: id.clone(),
                    record: record.clone(),
                    journal_sha256: crate::recovery_records::text(journal, "journal_sha256")?
                        .to_owned(),
                    attempt: attempt.clone(),
                });
            }
        }
        guard.recheck()?;
        images.unchanged()?;
        publications.unchanged()?;
        candidate.ok_or_else(|| Error("no verified recovery artifacts to retry".into()))
    }
    fn review(&self) -> Result<Value> {
        Ok(value!({
            "id":self.id,
            "journal_sha256":self.journal_sha256,
            "attempt_sha256":json::fingerprint(&self.attempt)?,
            "phase":self.record["phase"],
        }))
    }
}

/// Read the interrupted first-boot attempt and its publication checkpoint.
///
/// # Errors
///
/// Fails if the operation is busy or no matching checkpoint can be reviewed.
pub fn retry_observation() -> Result<Value> {
    let lock = operation::lock()?;
    let guard = crate::storage_runtime::Guard::observe()?;
    let review = Retry::observe(&guard)?.review()?;
    lock.recheck()?;
    Ok(review)
}

/// Continue an authorized attempt from its verified artifacts.
///
/// # Errors
///
/// Fails if the reviewed state changed or if signing or publication fails.
pub fn retry_preparation(
    expected: &Value,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    authorize()?;
    let lock = operation::lock()?;
    let guard = crate::storage_runtime::Guard::observe()?;
    let retry = Retry::observe(&guard)?;
    require(
        retry.review()? == *expected,
        "first-boot recovery review changed",
    )?;
    let claim = FirstBootClaim::observe(guard.control())?;
    let mut check = || {
        authorize()?;
        guard.recheck()?;
        lock.recheck()?;
        require(
            interrupted_attempt(guard.control())?.as_ref() == Some(&retry.attempt),
            "first-boot recovery attempt changed",
        )
    };
    crate::recovery_publication_runtime::retry_first_boot(
        &retry.id,
        &retry.journal_sha256,
        &lock,
        &mut check,
    )?;
    check()?;
    recovery_image_publish::archive_retried_input(&retry.id, &retry.record["inputs"])?;
    check()?;
    claim.finish()?;
    Ok(value!({"status":"recovery-preparation-completed"}))
}

const TRIES: &str = "recovery-image-tries";
const MAX_TRIES: usize = 3;

/// Count this start. An unreadable count is treated as the last try.
fn count_try(parent: &File, owner: u32) -> Result<usize> {
    let tries = match files::optional_relative(parent, Path::new(TRIES))? {
        None => 1,
        Some(file) => files::read_file(&file, 16, Some(owner), true)
            .ok()
            .and_then(|body| {
                std::str::from_utf8(&body)
                    .ok()?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
            .map_or(MAX_TRIES, |tries| tries.saturating_add(1)),
    };
    files::atomic_relative(
        parent,
        Path::new(TRIES),
        tries.to_string().as_bytes(),
        0o600,
        Some(owner),
        true,
        16,
    )?;
    Ok(tries)
}

/// Someone may be using Pacman while the first start still prepares recovery.
fn wait_for_pacman(timeout: Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    while std::fs::symlink_metadata("/var/lib/pacman/db.lck").is_ok() {
        require(
            std::time::Instant::now() < deadline,
            "package transaction prevents image build",
        )?;
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

/// Files that failed tries left behind.
fn remove_failed_builds() -> Result<()> {
    let path = Path::new("/var/lib/enzimos/recovery-build");
    if path.is_dir() {
        let parent = files::directory(path, Some(0))?;
        for name in files::directory_names(&parent, 64)? {
            if name.to_string_lossy().starts_with("build-") {
                files::remove_tree(&parent, &name, 100_000)?;
            }
        }
    }
    Ok(())
}

/// Build the first recovery image. A start that fails before anything is published is
/// repeated by the next one, up to [`MAX_TRIES`]. Publishing itself is never repeated
/// automatically: the retained attempt lets Settings offer that, or say that it failed.
///
/// # Errors
///
/// Fails when the first-boot image cannot be built.
pub fn first_boot_locked(release: &str, options: &str, lock: &files::Lock) -> Result<Value> {
    operation::root_only()?;
    identity::safe_id(release)?;
    let guard = crate::storage_runtime::Guard::observe()?;
    let parent = guard.control();
    // An update since the installation may have replaced the kernel it named.
    let running = crate::namespaces::kernel_release()?;
    let release = if Path::new("/usr/lib/modules").join(release).is_dir() {
        release
    } else {
        &running
    };
    let body = json::canonical(&value!({"schema":1,"boot":operation::boot_id()?,
        "kernel":release,"options":options,"automatic_replay":false}))?;
    let mut claim = None;
    if count_try(parent, 0)? >= MAX_TRIES {
        claim = Some(claim_first_boot(parent, &body)?);
    }
    wait_for_pacman(Duration::from_secs(300))?;
    remove_failed_builds()?;
    let result = build(release, options, Some(lock), &mut || {
        if claim.is_none() {
            claim = Some(claim_first_boot(parent, &body)?);
        }
        Ok(())
    })?;
    // Successful publication deliberately extends the image journal. Keep the
    // original mounted control identity, then observe the completed idle state.
    guard.recheck()?;
    Snapshot::online()?.guard.recheck()?;
    lock.recheck()?;
    claim
        .ok_or_else(|| Error("first-boot recovery attempt missing".into()))?
        .finish()?;
    files::remove_tree(parent, TRIES.as_ref(), 1)?;
    Ok(result)
}
/// Build a recovery image for `release` with `options` while `lock` is held.
///
/// # Errors
///
/// Fails when a package transaction is running, inputs are stale, or the build fails.
pub fn build_locked(release: &str, options: &str, lock: &files::Lock) -> Result<Value> {
    build(release, options, Some(lock), &mut || Ok(()))
}

/// Replace a lost installer image without replaying an interrupted publication.
///
/// # Errors
///
/// Defers to a later boot on contention, changed inputs or incomplete journals.
pub fn repair() -> Result<Value> {
    use crate::recovery_journal::{Journal, Kind};

    operation::root_only()?;
    crate::namespaces::initial()?;
    drop(operation::lock()?);
    crate::live_update::install_update::publishable()?;
    let idle = Snapshot::online()?;
    let parent = idle.guard.control();
    if files::optional_relative(parent, Path::new("recovery-image-pending"))?.is_some() {
        return Ok(value!({"status":"first-boot-pending"}));
    }
    let Some(attempt) = attempt_record(parent)? else {
        return Ok(value!({"status":"no-installer-image"}));
    };
    let journal = Journal::open(Kind::Images, false)?;
    if journal
        .records
        .values()
        .any(|row| images::verify_published(row).is_ok())
    {
        return Ok(value!({"status":"recovery-image-available"}));
    }
    let options = crate::recovery_records::text(&attempt, "options")?;
    let release = crate::namespaces::kernel_release()?;
    idle.recheck()?;
    build(&release, options, None, &mut || {
        crate::live_update::install_update::publishable()?;
        idle.recheck()
    })
}

#[allow(unsafe_code, reason = "Linux syscall ABI (fstatvfs).")]
fn build(
    release: &str,
    options: &str,
    lock: Option<&files::Lock>,
    begin: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    identity::safe_id(release)?;
    let idle = Snapshot::online()?;
    require(
        matches!(std::fs::symlink_metadata("/var/lib/pacman/db.lck"),Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "package transaction prevents image build",
    )?;
    require(
        matches!(std::fs::symlink_metadata(recovery_image_publish::INPUT),Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "stale image input requires review; no replacement",
    )?;
    let policy = native_policy_files::observe(Path::new("/usr/lib/enzimos-native"))?;
    let config = Source::observe(Path::new(CONFIG), 65536)?;
    let hook = Source::observe(Path::new(HOOK), 65536)?;
    let marker = Source::observe(Path::new("/usr/share/enzimos/os-release"), 8192)?;
    let module_path = Path::new("/usr/lib/modules").join(release);
    let modules = files::directory(&module_path, Some(0))?;
    let modules_before = files::identity(&modules.metadata()?);
    let module_mount =
        enzimos_platform::mount_identity::id(std::os::fd::AsFd::as_fd(&modules), true)?;
    let kernel_source = Source::observe(&module_path.join("vmlinuz"), images::MAX_IMAGE as usize)?;
    let kernel = &kernel_source.body;
    require(!kernel.is_empty(), "installed recovery kernel empty")?;
    let builtin = match std::fs::symlink_metadata(module_path.join("modules.builtin")) {
        Ok(_) => Some(Source::observe(
            &module_path.join("modules.builtin"),
            4 * 1024 * 1024,
        )?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    files::ensure_directory(Path::new(operation::STATE), 0o700, 0)?;
    let parent = files::ensure_directory(Path::new("/var/lib/enzimos/recovery-build"), 0o700, 0)?;
    // SAFETY: `libc::statvfs` is a plain C struct, for which all-zero bytes are a valid value.
    let mut info: libc::statvfs = unsafe { std::mem::zeroed() };
    require(
        // SAFETY: `info` is a writable `libc::statvfs` and `parent` keeps the descriptor open.
        unsafe { libc::fstatvfs(parent.as_raw_fd(), &mut info) } == 0
            && (info.f_bavail as u64)
                .checked_mul(info.f_frsize as u64)
                .is_some_and(|n| n >= 1024 * 1024 * 1024),
        "image build headroom",
    )?;
    let scratch;
    let parent_path = Path::new("/var/lib/enzimos/recovery-build");
    let work = if lock.is_none() {
        scratch = tempfile::Builder::new()
            .prefix("repair-")
            .tempdir_in(parent_path)?;
        scratch.path().to_path_buf()
    } else {
        let path = parent_path.join(format!("build-{}", files::random_hex(16)?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        path
    };
    files::ensure_directory(&work, 0o700, 0)?;
    let destination = work.join("base.img");
    idle.recheck()?;
    let result = process::run(
        "/usr/bin/mkinitcpio",
        &[
            "-c",
            CONFIG,
            "-k",
            release,
            "-t",
            work.to_str()
                .ok_or_else(|| enzimos_platform::Error("path encoding".into()))?,
            "-g",
            destination
                .to_str()
                .ok_or_else(|| enzimos_platform::Error("path encoding".into()))?,
        ],
        &[],
        Duration::from_secs(900),
        2 * 1024 * 1024,
    )?;
    require(
        result.status.success(),
        "native recovery mkinitcpio failed; build retained for review",
    )?;
    let base = files::read(&destination, images::MAX_IMAGE as usize, Some(0), true)?;
    let members = check_base(
        &base,
        release,
        &policy,
        builtin.as_ref().map_or(&[][..], |b| b.body.as_slice()),
        &marker.body,
    )?;
    let descriptor = value!({"schema":2,"kernel_release":release,"kernel_sha256":json::sha256(kernel),
        "base_initrd_sha256":json::sha256(&base),"policy_files":policy});
    images::descriptor(&descriptor)?;
    let id = images::image_id(&descriptor)?;
    let mut descriptor_bytes = json::canonical(&descriptor)?;
    descriptor_bytes.push(b'\n');
    let initrd = initramfs::append(&base, DESCRIPTOR, &descriptor_bytes, 0o100644)?;
    let supplied = value!({"schema":1,"identity":descriptor,"files":{
        "kernel":{"bytes":kernel.len(),"sha256":json::sha256(kernel)},
        "initrd.img":{"bytes":initrd.len(),"sha256":json::sha256(&initrd)}}});
    images::manifest(&supplied)?;
    idle.recheck()?;
    require(
        native_policy_files::observe(Path::new("/usr/lib/enzimos-native"))? == policy,
        "installed inputs changed during recovery build",
    )?;
    config.recheck()?;
    hook.recheck()?;
    marker.recheck()?;
    kernel_source.recheck()?;
    if let Some(builtin) = &builtin {
        builtin.recheck()?;
    } else {
        require(
            matches!(std::fs::symlink_metadata(module_path.join("modules.builtin")),Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "built-in kernel module list appeared during build",
        )?;
    }
    let named_modules = files::directory(&module_path, Some(0))?;
    require(
        files::identity(&named_modules.metadata()?) == modules_before
            && files::identity(&modules.metadata()?) == modules_before
            && enzimos_platform::mount_identity::id(
                std::os::fd::AsFd::as_fd(&named_modules),
                true,
            )? == module_mount,
        "installed kernel module directory changed during build",
    )?;
    // A background build owns only its private directory. Yield to updates
    // before creating any shared publisher input.
    let acquired;
    let lock = if let Some(lock) = lock {
        lock
    } else {
        acquired = operation::lock()?;
        idle.recheck()?;
        begin()?;
        &acquired
    };
    files::ensure_directory(Path::new("/run/enzimos"), 0o700, 0)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(recovery_image_publish::INPUT)?;
    let input_parent = files::ensure_directory(Path::new(recovery_image_publish::INPUT), 0o700, 0)?;
    let mut staged = Vec::new();
    for (name, bytes) in [
        ("kernel", kernel.as_slice()),
        ("initrd.img", initrd.as_slice()),
    ] {
        idle.recheck()?;
        let file = stage_artifact(&input_parent, name, bytes, 0)?;
        let epoch = files::identity(&file.metadata()?);
        staged.push((name, file, epoch));
        idle.recheck()?;
    }
    let mut manifest_bytes = json::canonical(&supplied)?;
    manifest_bytes.push(b'\n');
    files::atomic(
        &Path::new(recovery_image_publish::INPUT).join("manifest.json"),
        &manifest_bytes,
        0o600,
        Some(0),
        false,
    )?;
    for (name, file, epoch) in &staged {
        require(
            files::identity(&file.metadata()?) == *epoch
                && files::identity(
                    &files::open_relative(&input_parent, Path::new(name))?.metadata()?,
                ) == *epoch,
            "original staged image artifact changed",
        )?;
    }
    let published = recovery_image_publish::publish(options, lock, begin)?;
    for (name, file, epoch) in &staged {
        require(
            files::identity(&file.metadata()?) == *epoch
                && files::identity(
                    &files::open_relative(&input_parent, Path::new(name))?.metadata()?,
                ) == *epoch,
            "original staged image artifact changed",
        )?;
    }

    require(
        published["id"] == id,
        "published native recovery identity differs from build",
    )?;
    // Completed inputs are archived by the publisher. Failed fixed input and
    // persistent build artifacts remain for explicit guarded inspection/cleanup.
    Ok(
        value!({"status":"recovery-image-built-and-published","id":id,"kernel_release":release,"phase":published["phase"],
        "members":members,"policy_files_checked":enzimos_platform::json::object(&policy)?.len(),"default_init":"refuse-and-power-off",
        "base_initrd_sha256":descriptor["base_initrd_sha256"],"initrd_bytes":initrd.len(),
        "general_recovery_environment":false,"byte_reproducible":false,"firmware_trust":false,"selection_changed":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_boot_tries_are_limited_even_with_a_damaged_count() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let owner = enzimos_platform::process_identity::effective_uid();
        let parent = files::directory(dir.path(), Some(owner)).unwrap();
        for expected in 1..=MAX_TRIES {
            assert_eq!(count_try(&parent, owner).unwrap(), expected);
        }
        std::fs::write(dir.path().join(TRIES), "?").unwrap();
        assert_eq!(count_try(&parent, owner).unwrap(), MAX_TRIES);
    }
}
