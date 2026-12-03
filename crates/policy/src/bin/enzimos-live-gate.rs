// SPDX-License-Identifier: MIT
//! Fixed entrance for the managed libalpm adapter and local status.
use enzimos_platform::{Error, Result, json};
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let status = match args.as_slice() {
        [action] if action == "reconcile" => enzimos_policy::live_update::reconcile()?,
        [action] if action == "status" => enzimos_policy::live_update::status()?,
        [action] if action == "settings" => enzimos_policy::live_update::settings_view()?,
        [action] if action == "prune-restore-points" => {
            enzimos_policy::live_update::prune_restore_points()?
        }
        [action] if action == "protect" => return enzimos_policy::live_update::protect_hook(),
        [action] if action == "check" => enzimos_policy::live_update::check()?,
        [action, id, flavor] if action == "try-restore-point" => {
            enzimos_policy::live_update::try_restore_point(id, flavor)?
        }
        [action, id] if action == "prepare-restore-point" => {
            enzimos_policy::live_update::prepare_restore_point(id)?
        }
        [action, id] if action == "confirm-restore-point" => {
            enzimos_policy::live_update::confirm_restore_point(id)?
        }
        [action, review] if action == "apply" => enzimos_policy::live_update::enqueue(review)?,
        [action, review] if action == "apply-worker" => enzimos_policy::live_update::apply(review)?,
        [action, directory] if action == "stage-boot" => {
            return enzimos_policy::live_update::stage_boot(directory);
        }
        [action] => return enzimos_policy::live_update::gate(action, io::stdin().lock()),
        _ => return Err(Error("invalid live update command".into())),
    };
    io::stdout().write_all(&json::canonical(&status)?)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("managed live update: {error}");
            ExitCode::FAILURE
        }
    }
}
