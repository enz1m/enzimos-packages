// SPDX-License-Identifier: MIT
//! Reads the backups on the NAS share or paired server of a setup without a
//! drive: their list, and one selected home file or folder.
use super::{Runtime, remote_share};
use crate::{backup_remote_inputs::Inputs, storage_runtime::Guard};
use enzimos_platform::secret::Retained;
use enzimos_platform::{
    Error, Result, files, json,
    local_restic::{SelectedFile, SelectiveTask},
    process::{self, Stdout},
    remote_restic::{self, Task},
    require,
};
use serde_json::{Value, json as value};
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    os::unix::process::ExitStatusExt,
    sync::{Arc, Mutex},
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
        read_repository(
            runtime,
            &attachment,
            &endpoint,
            &credential,
            &mut boundary,
            Some(&self.pin),
            |run, _| work(run),
        )
    }
}

fn read_repository<T>(
    runtime: &Runtime,
    attachment: &Arc<enzimos_platform::remote_mount_child::Prepared>,
    endpoint: &remote_restic::Endpoint,
    credential: &File,
    boundary: &mut dyn FnMut() -> Result<()>,
    pin: Option<&Value>,
    work: impl FnOnce(&mut Read<'_>, &str) -> Result<T>,
) -> Result<T> {
    let mut run = |query: &Query<'_>, stdout: Option<Stdout<'_>>| {
        let image = runtime.image.descriptor()?;
        let output = match query {
            Query::Repository(task) => remote_restic::rotation_read(
                attachment,
                endpoint,
                *task,
                &"0".repeat(64),
                image,
                credential,
                &runtime.scratch,
                boundary,
            )?,
            Query::Selected(selection, task) => remote_restic::selective(
                attachment,
                endpoint,
                selection,
                *task,
                image,
                credential,
                &runtime.scratch,
                stdout,
                boundary,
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
    if let Some(pin) = pin {
        crate::backup_remote_observation::identity_data(Some(0), &identity, pin)
            .map_err(|error| Error(format!("remote-repository-foreign: {}", error.0)))?;
    }
    let data = json::decode(&identity, crate::backup_remote_points::LIMIT)?;
    let id = json::string(&data["id"])?;
    crate::identity::sha(id)?;
    require(
        matches!(data["version"].as_u64(), Some(1 | 2)),
        "remote-repository-foreign",
    )?;
    work(&mut run, id)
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

// An older source must never become the scheduler's destination. Only the
// requesting user can reuse this short-lived selection across plan and submit.
struct Earlier {
    configuration: Value,
    identity: Retained,
    repository: String,
    uid: u32,
    token: String,
    opened: Instant,
}
const LIFETIME: Duration = Duration::from_secs(900);
static SOURCES: Mutex<Vec<Arc<Earlier>>> = Mutex::new(Vec::new());

/// Keep the in-memory restore source available while the user chooses
/// a file. Expiration drops the sealed descriptor even on a busy service.
pub fn source_lifetime() -> Option<Duration> {
    let mut sources = SOURCES.lock().ok()?;
    sources.retain(|entry| entry.opened.elapsed() < LIFETIME);
    sources
        .iter()
        .map(|entry| LIFETIME.saturating_sub(entry.opened.elapsed()))
        .min()
}

fn earlier_read<T>(
    guard: &Guard,
    configuration: &Value,
    identity: &Retained,
    authorize: &mut dyn FnMut() -> Result<()>,
    work: impl FnOnce(&mut Read<'_>, &str) -> Result<T>,
) -> Result<T> {
    let mut boundary = || {
        authorize()?;
        guard.recheck()?;
        identity.recheck()
    };
    let temporary = Temporary(Runtime::create(&files::random_hex(16)?, &mut boundary)?);
    let mut credential = File::open(crate::backup_configuration::PASSWORD)?;
    let m = credential.metadata()?;
    require(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.mode() & 0o077 == 0
            && (1..=4096).contains(&m.len()),
        "remote-repository-password-required",
    )?;
    // The remote reader cannot open the local password path. Give it
    // a private copy on the validated runtime tmpfs for this read only.
    let mut password = tempfile::NamedTempFile::new_in("/run/enzimos")?;
    std::io::copy(&mut credential, password.as_file_mut())?;
    let credential = File::open(password.path())?;
    // Keep the pairing identity outside the reader's AppArmor allowance.
    let key = tempfile::NamedTempFile::new_in("/run")?;
    require(
        key.as_file().metadata()?.dev() == credential.metadata()?.dev(),
        "private backup runtime required",
    )?;
    identity.copy_into_new(key.as_file())?;
    let (attachment, endpoint) = remote_share(configuration, &File::open(key.path())?)?;
    read_repository(
        &temporary.0,
        &attachment,
        &endpoint,
        &credential,
        &mut boundary,
        None,
        work,
    )
}

/// Lists an earlier server repository without setting up a destination.
///
/// # Errors
/// Refuses missing credentials, a failed identity check or an unreadable inventory.
pub fn older_points(
    guard: &Guard,
    lock: &files::Lock,
    source: &Value,
    identity: &Retained,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    let configuration = remote_share::selection(source)?;
    require(
        crate::backup_remote_endpoint::server(&configuration)
            && remote_share::local_backup_configured(),
        "remote-share-invalid",
    )?;
    let uid = identity
        .fd()?
        .try_clone_to_owned()
        .map(File::from)?
        .metadata()?
        .uid();
    let identity = enzimos_platform::secret::retain(identity.fd()?, uid)?;
    let (repository, mut rows) = earlier_read(
        guard,
        &configuration,
        &identity,
        &mut || {
            authorize()?;
            lock.recheck()
        },
        |run, id| {
            let rows = crate::backup_points::rows(
                Some(0),
                &run(&Query::Repository(Task::RemoteInventory), None)?,
            )?;
            Ok((id.to_owned(), rows))
        },
    )
    .map_err(public)?;
    for row in rows.as_array_mut().into_iter().flatten() {
        row["where"] = value!("remote");
    }
    let token = files::random_hex(32)?;
    let mut sources = SOURCES.lock().map_err(|_| Error("service-busy".into()))?;
    sources.retain(|entry| entry.uid != uid && entry.opened.elapsed() < LIFETIME);
    require(sources.len() < 32, "service-busy")?;
    sources.push(Arc::new(Earlier {
        configuration,
        identity,
        repository,
        uid,
        token: token.clone(),
        opened: Instant::now(),
    }));
    Ok(value!({"schema":1,"source":token,"points":rows}))
}

pub(crate) fn older_selected<T>(
    guard: &Guard,
    uid: u32,
    token: &str,
    selection: &SelectedFile,
    tick: &dyn Fn() -> Result<()>,
    body: impl FnOnce(&mut crate::restore_source::Query<'_>) -> Result<T>,
) -> Result<T> {
    let source = SOURCES
        .lock()
        .map_err(|_| Error("service-busy".into()))?
        .iter()
        .find(|entry| entry.uid == uid && entry.token == token && entry.opened.elapsed() < LIFETIME)
        .cloned()
        .ok_or_else(|| Error("remote-share-not-configured".into()))?;
    earlier_read(
        guard,
        &source.configuration,
        &source.identity,
        &mut || tick(),
        |run, id| {
            require(id == source.repository, "remote-repository-foreign")?;
            body(&mut |task, stdout| run(&Query::Selected(selection, task), Some(stdout)).map(drop))
        },
    )
    .map_err(public)
}
