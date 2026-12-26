// SPDX-License-Identifier: MIT
//! Reads one backed-up item from the backup drive, or without one from the
//! NAS share or the paired server.
use crate::{
    backup_configuration::Configuration,
    backup_credential::Credential,
    backup_destination::Destination,
    backup_destination_attach as attach,
    backup_repository_header::Header,
    backup_restic_runtime::{Image, share_reader},
    storage_runtime::Guard,
    topology,
};
use enzimos_platform::{
    Error, Result, files, json,
    local_restic::{self, SelectedFile, SelectiveTask},
    process::{self, Stdout},
    require,
};
use std::{
    cell::Cell,
    fs::File,
    path::Path,
    time::{Duration, Instant},
};

/// The backup drive is there, but nothing arrives from it any more.
pub(crate) const STOPPED: &str = "restore-source-stopped";
/// Restic could not read the item from the drive.
pub(crate) const UNREADABLE: &str = "restore-source-unreadable";
const DRIVE_CHECK: Duration = Duration::from_secs(2);

/// One query about the item; `Ok` only when restic succeeded.
pub(crate) type Query<'a> = dyn FnMut(SelectiveTask, Stdout<'_>) -> Result<()> + 'a;

/// Run `body` with the backup attached. `tick` runs about five times a second
/// while restic works, and ends it with its error.
pub(crate) fn read<T>(
    guard: &Guard,
    lock: &files::Lock,
    earlier: Option<(u32, &str)>,
    selection: &SelectedFile,
    tick: &dyn Fn() -> Result<()>,
    body: impl FnOnce(&mut Query<'_>) -> Result<T>,
) -> Result<T> {
    if let Some((uid, token)) = earlier {
        return share_reader::older_selected(
            guard,
            uid,
            token,
            selection,
            &|| {
                lock.recheck()?;
                tick()
            },
            body,
        );
    }
    if crate::backup_destination_attach::from_share()? {
        return share_reader::selected(guard, selection, tick, body);
    }
    let mut outcome = None;
    let reading = Cell::new(true);
    let attached = attach::with_destination(
        guard,
        lock,
        &|| {
            // Detaching the drive isn't stopped.
            if reading.get() {
                tick()?;
            }
            guard.recheck()?;
            lock.recheck()
        },
        || {
            outcome = Some(drive(guard, selection, tick, body));
            reading.set(false);
            Ok(())
        },
    );
    match (outcome, attached) {
        // The item's own result counts, not a drive that didn't detach cleanly.
        (Some(outcome), attached) => {
            if let Err(error) = attached {
                eprintln!(
                    "enzimos-backup: backup drive after a restore: {}",
                    crate::diagnostic::bounded(&error.0)
                );
            }
            outcome
        }
        (None, Err(error)) => Err(error),
        (None, Ok(())) => Err(Error("restore source unavailable".into())),
    }
}
fn drive<T>(
    guard: &Guard,
    selection: &SelectedFile,
    tick: &dyn Fn() -> Result<()>,
    body: impl FnOnce(&mut Query<'_>) -> Result<T>,
) -> Result<T> {
    let configuration = Configuration::open()?;
    let uuid = json::string(&configuration.value()["destination_uuid"])?;
    let devices = topology::mounted_btrfs(uuid)?;
    let present = || {
        require(
            topology::mounted_btrfs(uuid).is_ok_and(|now| now == devices),
            attach::ABSENT,
        )
    };
    let destination = Destination::open(&configuration, guard)?;
    let repository = File::from(destination.repository_descriptor()?.try_clone_to_owned()?);
    let header = Header::observe(&repository)?;
    let credential = Credential::open()?;
    let binding = credential.binding(guard)?;
    let password = File::from(credential.descriptor()?.try_clone_to_owned()?);
    let image = Image::open()?;
    let scratch = files::directory(Path::new("/run/enzimos"), Some(0))?;
    let checked = Cell::new(Instant::now());
    let mut boundary = || {
        tick()?;
        if checked.get().elapsed() < DRIVE_CHECK {
            return Ok(());
        }
        checked.set(Instant::now());
        present()?;
        guard.recheck()?;
        require(
            credential.binding(guard)? == binding,
            "original backup credential changed",
        )
    };
    let mut query = |task: SelectiveTask, stdout: Stdout<'_>| {
        header.recheck(&repository)?;
        let output = local_restic::selective(
            selection,
            task,
            image.descriptor()?,
            &repository,
            &password,
            &scratch,
            Some(stdout),
            &mut boundary,
        );
        match output {
            Ok(output) if output.status.code() == Some(0) => Ok(()),
            // A drive that is gone explains every other failure.
            Ok(output) => {
                present()?;
                Err(Error(format!("{UNREADABLE}: restic {}", output.status)))
            }
            Err(error) => {
                present()?;
                Err(if process::timed_out(&error) {
                    Error(STOPPED.into())
                } else {
                    error
                })
            }
        }
    };
    body(&mut query)
}
