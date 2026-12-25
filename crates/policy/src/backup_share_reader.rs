// SPDX-License-Identifier: MIT
//! Reads the backups on the NAS share or paired server of a setup without a
//! drive: their list, and one selected home file or folder.
use super::{Image, Runtime, remote_share};
use crate::{
    backup_remote_inputs::Inputs, backup_selective_export::Origin, backup_selective_request::Kind,
    storage_runtime::Guard,
};
use enzimos_platform::{
    Error, Result, files, json,
    local_restic::{SelectedFile, SelectiveTask},
    remote_restic::{self, Task},
    require,
};
use serde_json::{Value, json as value};
use std::{
    fs::File,
    os::unix::process::ExitStatusExt,
    time::{Duration, Instant},
};

/// Just past the minute a list request waits, so the caller answers first.
const LIST_TIMEOUT: Duration = Duration::from_secs(70);

enum Query<'a> {
    Repository(Task),
    Selected(&'a SelectedFile, SelectiveTask),
}
/// Keep only the public code of a share failure; the detail goes to the journal.
fn public(error: Error) -> Error {
    match remote_share::code(&error) {
        Some(code) => {
            eprintln!(
                "enzimos-backup: share read failed: {}",
                crate::diagnostic::bounded(&error.0)
            );
            Error(code.into())
        }
        None => error,
    }
}
/// A fresh runtime whose directories go away with it.
struct Temporary(Runtime);
impl Drop for Temporary {
    fn drop(&mut self) {
        if std::fs::remove_dir(&self.0.path).is_ok()
            && let Some(job) = self.0.path.parent()
        {
            let _ = std::fs::remove_dir(job);
        }
    }
}
struct Share<'g> {
    guard: &'g Guard,
    inputs: Inputs,
    pin: Value,
}
impl<'g> Share<'g> {
    fn open(guard: &'g Guard) -> Result<Self> {
        let unready = |error: Error| Error(format!("remote-share-not-configured: {}", error.0));
        let inputs = Inputs::observe(guard).map_err(|error| {
            if remote_share::code(&error).is_some() {
                error
            } else {
                unready(error)
            }
        })?;
        let pin = crate::backup_share_destination::pin(guard).map_err(unready)?;
        Ok(Self { guard, inputs, pin })
    }
    fn recheck(&self) -> Result<()> {
        self.inputs.recheck(self.guard)?;
        require(
            crate::backup_share_destination::pin(self.guard)? == self.pin,
            "share repository pin changed",
        )
    }
    /// Run queries in one attachment, after the repository proved to be the
    /// pinned one.
    fn read<T>(
        &self,
        authorize: &mut dyn FnMut() -> Result<()>,
        work: impl FnOnce(&mut dyn FnMut(&Query<'_>) -> Result<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        let mut boundary = || {
            authorize()?;
            self.recheck()
        };
        let temporary = Temporary(Runtime::create(&files::random_hex(16)?, &mut boundary)?);
        let runtime = &temporary.0;
        let descriptors = self.inputs.descriptors(self.guard)?;
        let credential = File::from(descriptors[1].try_clone_to_owned()?);
        let password = File::from(descriptors[2].try_clone_to_owned()?);
        let (attachment, endpoint) =
            remote_share(self.inputs.configuration(self.guard)?, &password)?;
        let mut run = |query: &Query<'_>| {
            let image = runtime.image.descriptor()?;
            let output = match query {
                Query::Repository(task) => remote_restic::rotation_read(
                    &attachment,
                    &endpoint,
                    *task,
                    &"0".repeat(64),
                    image,
                    &credential,
                    &runtime.scratch,
                    &mut boundary,
                )?,
                Query::Selected(selection, task) => remote_restic::selective(
                    &attachment,
                    &endpoint,
                    selection,
                    *task,
                    image,
                    &credential,
                    &runtime.scratch,
                    &mut boundary,
                )?,
            };
            runtime.empty()?;
            if output.status.code() == Some(0) {
                return Ok(output.stdout);
            }
            Err(remote_share::probe_failure(&remote_share::probe(
                output.status.code(),
                output.status.signal(),
                &output.stdout,
                &output.stderr,
            )))
        };
        let identity = run(&Query::Repository(Task::RemoteIdentity))?;
        crate::backup_remote_observation::identity_data(Some(0), &identity, &self.pin)
            .map_err(|error| Error(format!("remote-repository-foreign: {}", error.0)))?;
        work(&mut run)
    }
}
/// The backups on the share, newest first.
///
/// # Errors
///
/// A public `remote-share-*` or `remote-repository-*` code when the share
/// could not be read.
pub fn points(guard: &Guard) -> Result<Value> {
    let started = Instant::now();
    let list = || {
        let share = Share::open(guard)?;
        let mut rows = share.read(
            &mut || {
                require(
                    started.elapsed() < LIST_TIMEOUT,
                    "remote-share-unreachable: the backup list took too long",
                )
            },
            |run| {
                crate::backup_points::rows(
                    Some(0),
                    &run(&Query::Repository(Task::RemoteInventory))?,
                )
            },
        )?;
        for row in rows.as_array_mut().into_iter().flatten() {
            row["where"] = value!("remote");
        }
        Ok(rows)
    };
    list().map_err(public)
}
/// One selected file or folder in the share repository, with its reviewed inputs.
pub struct Selected<'g, 'l> {
    share: Share<'g>,
    lock: &'l files::Lock,
    image: Image,
    kind: Kind,
    original: Value,
}
impl<'g, 'l> Selected<'g, 'l> {
    /// Retain the share inputs one restore reads.
    ///
    /// # Errors
    ///
    /// Fails when the share is not set up or the selection is invalid.
    pub fn observe(
        guard: &'g Guard,
        lock: &'l files::Lock,
        selection: &Value,
        tree: bool,
    ) -> Result<Self> {
        crate::operation::root_only()?;
        crate::namespaces::initial()?;
        crate::backup_selective_request::selection(selection)?;
        // Best effort under the held lock: the registry's own bounds decide.
        let _ = crate::restore_history::retire_exports(guard, lock);
        let share = Share::open(guard).map_err(public)?;
        let image = Image::open()?;
        let original = value!({"selection":selection,"boot_id":crate::operation::boot_id()?,
            "destination":{"share":share.pin},"inputs":share.inputs.binding(guard)?,
            "restic":image.evidence()?});
        Ok(Self {
            share,
            lock,
            image,
            kind: if tree { Kind::Tree } else { Kind::File },
            original,
        })
    }
    fn recheck(&self, authorize: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        authorize()?;
        self.lock.recheck()?;
        self.share.recheck()?;
        require(
            self.image.evidence()? == self.original["restic"],
            "original share restore image changed",
        )
    }
    fn query<T>(
        &self,
        authorize: &mut dyn FnMut() -> Result<()>,
        work: impl FnOnce(&mut dyn FnMut(SelectiveTask) -> Result<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        let selection = SelectedFile::new(
            json::string(&self.original["selection"]["snapshot"])?,
            json::string(&self.original["selection"]["path"])?,
        )?;
        self.share
            .read(&mut || self.recheck(authorize), |run| {
                work(&mut |task| run(&Query::Selected(&selection, task)))
            })
            .map_err(public)
    }
    /// Review document; a folder is listed, nothing is exported.
    ///
    /// # Errors
    ///
    /// Fails when an input changed, or the folder can't be read or restored.
    pub fn measure(&self, authorize: &mut dyn FnMut() -> Result<()>) -> Result<Value> {
        self.recheck(authorize)?;
        let selection = &self.original["selection"];
        let snapshot = json::string(&selection["snapshot"])?;
        crate::backup_selective_export::preflight(
            self.share.guard,
            json::string(&selection["id"])?,
        )?;
        let mut review = value!({"schema":1,"operation":self.kind.operation(),"selection":selection,
            "boot_id":self.original["boot_id"],"export_exists":false,
            "context_sha256":json::fingerprint(&self.original)?});
        if self.kind == Kind::Tree {
            review["tree"] = self.query(authorize, |run| {
                crate::backup_selective_result::snapshot_scope(
                    Some(0),
                    &run(SelectiveTask::Snapshot)?,
                    snapshot,
                )?;
                Ok(crate::backup_tree_result::metadata(
                    Some(0),
                    &run(SelectiveTask::TreeListing)?,
                    snapshot,
                    json::string(&selection["path"])?,
                )?
                .details)
            })?;
        }
        Ok(review)
    }
    /// Read the selection. `reviewed` is the folder listing of [`Self::measure`].
    ///
    /// # Errors
    ///
    /// Fails when the share can't be read or the folder differs from its review.
    pub fn fetch(
        &self,
        reviewed: Option<&Value>,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Fetched> {
        let selection = &self.original["selection"];
        let (details, data) = self.query(authorize, |run| {
            super::selected_bytes(
                run,
                json::string(&selection["snapshot"])?,
                json::string(&selection["path"])?,
                self.kind,
            )
        })?;
        require(
            reviewed.is_none_or(|tree| {
                details["node_sha256"] == tree["node_sha256"]
                    && details["entries"] == tree["entries"]
                    && details["content_bytes"] == tree["size"]
            }),
            "share folder differs from its review",
        )?;
        Ok(Fetched {
            header: value!({"snapshot":selection["snapshot"],"file":details,
                "content_sha256":json::sha256(&data)}),
            data,
        })
    }
}
impl<'g> Origin<'g> for Selected<'g, '_> {
    fn guard(&self) -> &'g Guard {
        self.share.guard
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn evidence(&self, authorize: &mut dyn FnMut() -> Result<()>) -> Result<&Value> {
        self.recheck(authorize)?;
        Ok(&self.original)
    }
}
/// What was read, in memory until it is published.
pub struct Fetched {
    header: Value,
    data: Vec<u8>,
}
impl crate::backup_selective_export::Reading<Selected<'_, '_>> for Fetched {
    fn require_origin(
        &self,
        origin: &Selected<'_, '_>,
        authorize: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        origin.recheck(authorize)?;
        require(
            self.header["snapshot"] == origin.original["selection"]["snapshot"]
                && self.header["file"]["path"] == origin.original["selection"]["path"],
            "share bytes belong to another selection",
        )
    }
    fn data(&self) -> Result<(Value, Vec<u8>)> {
        Ok((self.header.clone(), self.data.clone()))
    }
}
