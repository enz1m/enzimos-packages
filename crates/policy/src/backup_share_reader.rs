// SPDX-License-Identifier: MIT
//! Reads the backups on the NAS share or paired server of a setup without a
//! drive: their list, and one selected home file or folder.
use super::{Runtime, remote_share};
use crate::{backup_remote_inputs::Inputs, storage_runtime::Guard};
use enzimos_platform::{
    Error, Result, files,
    local_restic::{SelectedFile, SelectiveTask},
    process::{self, Stdout},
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

type Read<'a> = dyn FnMut(&Query<'_>, Option<Stdout<'_>>) -> Result<Vec<u8>> + 'a;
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
        work: impl FnOnce(&mut Read<'_>) -> Result<T>,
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
        let mut run = |query: &Query<'_>, stdout: Option<Stdout<'_>>| {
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
                    stdout,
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
        let identity = run(&Query::Repository(Task::RemoteIdentity), None)?;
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
                    &run(&Query::Repository(Task::RemoteInventory), None)?,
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
/// Read one selected item from the share; see [`crate::restore_source::read`].
pub(crate) fn selected<T>(
    guard: &Guard,
    selection: &SelectedFile,
    tick: &dyn Fn() -> Result<()>,
    body: impl FnOnce(&mut crate::restore_source::Query<'_>) -> Result<T>,
) -> Result<T> {
    Share::open(guard)
        .and_then(|share| {
            share.read(&mut || tick(), |run| {
                body(&mut |task, stdout| {
                    run(&Query::Selected(selection, task), Some(stdout)).map(drop)
                })
            })
        })
        .map_err(|error| {
            if process::timed_out(&error) || error.0 == crate::restore_source::STOPPED {
                Error(format!("remote-share-unreachable: {}", error.0))
            } else {
                error
            }
        })
        .map_err(public)
}
