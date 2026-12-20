// SPDX-License-Identifier: MIT
//! Continue a verified recovery publication from retained artifacts.
use crate::{
    boot_entries,
    boot_volume::{Artifact, Volume},
    native_policy_files, operation, recovery_image,
    recovery_journal::{Journal, Kind},
    recovery_publication::{self, State},
    recovery_records, signed_entry,
    transition_idle::Snapshot,
};
use enzimos_platform::{
    Error, Result, files, mount_identity,
    publication::{Committed, Prepared},
    require,
};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};
struct Directory {
    file: File,
    relative: String,
    shape: (u64, u64, u32, u32, u32),
    flags: i32,
    names: BTreeSet<String>,
}
fn names(file: &File) -> Result<BTreeSet<String>> {
    files::directory_names(file, 1024)?
        .into_iter()
        .map(|n| {
            n.into_string()
                .map_err(|_| Error("loader directory name encoding".into()))
        })
        .collect()
}
fn shape(file: &File) -> Result<(u64, u64, u32, u32, u32)> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0,
        "protected original loader parent required",
    )?;
    Ok((m.dev(), m.ino(), m.mode(), m.uid(), m.gid()))
}
impl Directory {
    fn observe(volume: &Volume, relative: &str) -> Result<Self> {
        let file = volume.directory(Path::new(relative))?;
        Ok(Self {
            shape: shape(&file)?,
            flags: enzimos_platform::files::status_flags(&file),
            names: names(&file)?,
            file,
            relative: relative.into(),
        })
    }
    fn recheck(&self, volume: &Volume, pending: Option<&str>) -> Result<()> {
        let named = volume.directory(Path::new(&self.relative))?;
        let mut expected = self.names.clone();
        if let Some(p) = pending {
            require(
                expected.insert(p.into()),
                "pending loader name already present",
            )?;
        }
        require(
            shape(&self.file)? == self.shape
                && shape(&named)? == self.shape
                && enzimos_platform::files::status_flags(&self.file) == self.flags
                && mount_identity::id(self.file.as_fd(), true)? == volume.unique
                && mount_identity::id(named.as_fd(), true)? == volume.unique
                && names(&self.file)? == expected
                && names(&named)? == expected,
            "original loader parent or membership changed",
        )
    }
    fn advance_new(&mut self, volume: &Volume, leaf: &str, producer: &Committed) -> Result<()> {
        producer.require_destination(&self.file, Path::new(leaf))?;
        require(
            self.names.insert(leaf.into()),
            "loader member was not originally absent",
        )?;
        self.recheck(volume, None)
    }
}
struct Admission {
    id: String,
    journal: Journal,
    images: Journal,
    idle: Snapshot,
    runtime: native_policy_files::Original,
    artifacts: recovery_image::Artifacts,
    volume: Volume,
    defaults: Artifact,
    entry: Option<Artifact>,
    published_entry: Option<Committed>,
    entry_directory: Directory,
    signature: Option<signed_entry::Verification>,
    record: Value,
    intent: Value,
    uefi: String,
    signing_pending: bool,
    entry_name: String,
    uefi_state: State,
}
fn body(artifact: &Artifact) -> Result<String> {
    String::from_utf8(files::read_file(
        &artifact.file,
        boot_entries::MAX_TEXT,
        Some(0),
        true,
    )?)
    .map_err(|_| Error("loader text encoding".into()))
}
impl Admission {
    fn observe(id: &str, lock: &files::Lock, retry_signing: bool) -> Result<Self> {
        operation::root_only()?;
        crate::namespaces::initial()?;
        recovery_image::identifier(id)?;
        lock.recheck()?;
        let journal = Journal::open(Kind::Publications, false)?;
        let intent = journal
            .records
            .get(id)
            .cloned()
            .ok_or_else(|| Error("original publication intent missing".into()))?;
        recovery_publication::validate(&intent, id)?;
        let images = Journal::open(Kind::Images, false)?;
        let record = images
            .records
            .get(id)
            .cloned()
            .ok_or_else(|| Error("original image checkpoint missing".into()))?;
        recovery_publication::expected_record(&intent, &record)?;
        let idle = Snapshot::publication_continuation(&journal, id)?;
        let runtime = native_policy_files::Original::retain()?;
        require(
            runtime.hashes()? == &record["inputs"]["identity"]["policy_files"],
            "original image policy differs from installed runtime",
        )?;
        let artifacts = recovery_image::retain_artifacts(&record)?;
        let volume = Volume::observe()?;
        require(
            volume.uuid == record["boot_uuid"],
            "publication boot filesystem differs",
        )?;
        let defaults = volume.artifact(
            Path::new("loader/loader.conf"),
            boot_entries::MAX_TEXT as u64,
        )?;
        require(
            body(&defaults)? == intent["default_before"],
            "selected default changed since intent",
        )?;
        let (entry_name, _) = recovery_image::entry_names(id)?;
        let plain = recovery_image::entry_text(id, recovery_records::text(&record, "options")?)?;
        let entry_directory = Directory::observe(&volume, "loader/entries")?;
        require(
            !entry_directory
                .names
                .contains(&format!("{entry_name}.partial"))
                && !entry_directory.names.contains(&format!("{entry_name}.new")),
            "interrupted loader publication requires review",
        )?;
        let entry = if entry_directory.names.contains(&entry_name) {
            Some(volume.artifact(
                Path::new(&format!("loader/entries/{entry_name}")),
                boot_entries::MAX_TEXT as u64,
            )?)
        } else {
            None
        };
        let signing_pending = retry_signing && entry.is_none() && crate::secure_boot::configured()?;
        let (uefi, signature) = if signing_pending {
            (signed_entry::recovery_retry_entry(&plain)?, None)
        } else {
            let uefi = signed_entry::render_existing(&plain)?;
            let signature = signed_entry::retain(&boot_entries::fields(&uefi, false)?)?;
            (uefi, signature)
        };
        let actual = entry.as_ref().map(body).transpose()?;
        let uefi_state =
            recovery_publication::classify(&value!(actual), &Value::Null, &value!(uefi))?;
        require(
            record["phase"] != "ready" || uefi_state == State::After,
            "ready publication binding drift",
        )?;
        let this = Self {
            id: id.into(),
            journal,
            images,
            idle,
            runtime,
            artifacts,
            volume,
            defaults,
            entry,
            published_entry: None,
            entry_directory,
            signature,
            record,
            intent,
            uefi,
            signing_pending,
            entry_name,
            uefi_state,
        };
        this.recheck(lock, None)?;
        Ok(this)
    }
    fn recheck(&self, lock: &files::Lock, entry_pending: Option<&str>) -> Result<()> {
        operation::root_only()?;
        crate::namespaces::initial()?;
        lock.recheck()?;
        self.idle.recheck()?;
        self.journal.unchanged()?;
        self.images.unchanged()?;
        self.runtime.recheck()?;
        self.artifacts.recheck()?;
        self.volume.recheck()?;
        self.defaults.recheck()?;
        if let Some(a) = &self.entry {
            a.recheck()?;
        }
        if let Some(a) = &self.published_entry {
            a.recheck()?;
        }
        if let Some(a) = &self.signature {
            a.recheck()?;
        }
        self.entry_directory.recheck(&self.volume, entry_pending)?;
        lock.recheck()
    }
    fn review(&self) -> Value {
        value!({"id":self.id,"journal_sha256":self.intent["journal_sha256"],"phase":self.record["phase"],"metadata_states":{"uefi":if self.uefi_state==State::Before{"before"}else{"after"}},"resume_available":self.record["phase"]=="artifacts","artifact_replay_available":false,"selection_changes":false,"retirement_enabled":false})
    }
    fn execute(
        mut self,
        digest: &str,
        lock: &files::Lock,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Value> {
        crate::identity::sha(digest)?;
        require(
            self.intent["journal_sha256"] == digest,
            "stale publication journal digest",
        )?;
        self.recheck(lock, None)?;
        if self.record["phase"] == "ready" {
            return Ok(
                value!({"id":self.id,"status":"already-ready","retirement_enabled":false,"selection_changed":false}),
            );
        }
        if self.signing_pending {
            let plain = recovery_image::entry_text(
                &self.id,
                recovery_records::text(&self.record, "options")?,
            )?;
            let mut check = || {
                authorize()?;
                self.recheck(lock, None)
            };
            let signed = signed_entry::retry_recovery_signing(&plain, lock, &mut check)?;
            require(
                signed.text(&mut check)? == self.uefi,
                "signed recovery entry changed",
            )?;
            self.signature = signed_entry::retain(&boot_entries::fields(&self.uefi, false)?)?;
            self.recheck(lock, None)?;
        }
        if self.uefi_state == State::Before {
            authorize()?;
            self.volume.writable()?;
            let path = self
                .volume
                .path(Path::new(&format!("loader/entries/{}", self.entry_name)))?;
            let prepared = Prepared::write(&path, self.uefi.as_bytes(), 0)?;
            prepared
                .require_new_destination(&self.entry_directory.file, Path::new(&self.entry_name))?;
            let pending = prepared
                .pending_name(&self.entry_directory.file, Path::new(&self.entry_name))?
                .to_owned();
            self.recheck(lock, Some(&pending))?;
            self.volume.writable()?;
            let committed = prepared.commit_retained(false)?;
            self.entry_directory
                .advance_new(&self.volume, &self.entry_name, &committed)?;
            self.published_entry = Some(committed);
            self.uefi_state = State::After;
            self.recheck(lock, None)?;
        }
        let published = recovery_image::Published::observe(&self.record)?;
        published.recheck()?;
        self.recheck(lock, None)?;
        authorize()?;
        let mut next = self.record.clone();
        next["phase"] = value!("ready");
        self.images
            .save(&self.id, next.clone(), Some(&self.record), lock)?;
        self.idle
            .publication_checkpoint(&self.id, Some(&next), None)?;
        self.record = next;
        self.recheck(lock, None)?;
        published.recheck()?;
        Ok(
            value!({"id":self.id,"status":"publication-resumed","artifact_bytes_replayed":false,"packages_replayed":false,"selection_changed":false,"retirement_enabled":false}),
        )
    }
}
/// Review continuation of publication `id` while `lock` is held.
///
/// # Errors
///
/// Fails when the journal is missing or invalid.
pub fn review_locked(id: &str, lock: &files::Lock) -> Result<Value> {
    let original = Admission::observe(id, lock, false)?;
    let data = original.review();
    original.recheck(lock, None)?;
    Ok(data)
}
/// Resume publication `id` reviewed as `digest`.
///
/// # Errors
///
/// Fails when the review changed or a step fails.
pub fn resume_locked(id: &str, digest: &str, lock: &files::Lock) -> Result<Value> {
    Admission::observe(id, lock, false)?.execute(digest, lock, &mut || lock.recheck())
}

pub(crate) fn retry_first_boot(
    id: &str,
    digest: &str,
    lock: &files::Lock,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    Admission::observe(id, lock, true)?.execute(digest, lock, authorize)
}
