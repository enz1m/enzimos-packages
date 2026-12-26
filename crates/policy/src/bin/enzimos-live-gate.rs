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
        [action] if action == "ai-hardware" => {
            serde_json::to_value(enzimos_platform::ai_components::detect())
                .map_err(|error| Error(error.to_string()))?
        }
        [action] if action == "ai-first-boot" => enzimos_policy::ai_components::first_boot()?,
        [action] if action == "hardware-drivers" => enzimos_policy::hardware_drivers::status()?,
        [action] if action == "hardware-drivers-tree" => {
            enzimos_policy::hardware_drivers::module_tree()?
        }
        [action, module, release] if action == "hardware-drivers-build" => {
            enzimos_policy::hardware_drivers::build_in_tree(module, release)?;
            return Ok(());
        }
        [action] if action == "hardware-drivers-background" => {
            enzimos_policy::hardware_drivers::background()?
        }
        [action, operation] if action == "hardware-drivers-record" => {
            let mut targets = String::new();
            io::Read::read_to_string(&mut io::Read::take(io::stdin(), 1 << 20), &mut targets)?;
            enzimos_policy::hardware_drivers::record(operation, &targets)?;
            return Ok(());
        }
        [action] if action == "reconcile" => enzimos_policy::live_update::reconcile()?,
        [action] if action == "resume-at-boot" => enzimos_policy::live_update::resume_at_boot()?,
        [action] if action == "status" => enzimos_policy::live_update::status()?,
        [action] if action == "settings" => enzimos_policy::live_update::settings_view()?,
        [action] if action == "recovery-default-root" => {
            println!(
                "{}",
                enzimos_policy::graphical_recovery::boot_default_root()?
            );
            return Ok(());
        }
        [action, needed] if action == "reserve-recovery-publication" => {
            let needed = needed
                .parse::<u64>()
                .map_err(|_| Error("invalid recovery publication size".into()))?;
            enzimos_policy::live_update::reserve_recovery_publication(needed).map_err(|error| {
                if error.0 == enzimos_policy::operation::PACKAGES_BUSY {
                    Error(BUSY_EXIT.into())
                } else {
                    error
                }
            })?
        }
        [action] if action == "prune-restore-points" => {
            enzimos_policy::live_update::prune_restore_points()?
        }
        [action] if action == "protect" => return enzimos_policy::live_update::protect_hook(),
        [action] if action == "close-interrupted-switch" => {
            enzimos_policy::live_update::close_interrupted_switch()?
        }
        [action] if action == "carry-board-changes" => {
            enzimos_policy::live_update::carry_board_changes()?
        }
        [action] if action == "adopt" => {
            let result = enzimos_policy::live_update::adopt(false)?;
            io::stdout().write_all(&json::canonical(&result)?)?;
            // Ask the service manager to retry a switch that waits on other work.
            return if result["state"] == "waiting" {
                Err(Error(BUSY_EXIT.into()))
            } else {
                Ok(())
            };
        }
        [action] if action == "check-runtime" => enzimos_policy::live_update::check_runtime()?,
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

/// Exit status systemd units retry after a delay.
const RETRY: u8 = 75;
const BUSY_EXIT: &str = "waiting for other system work";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.0 == BUSY_EXIT || error.0 == enzimos_policy::operation::BUSY => {
            eprintln!("managed live update: {error}");
            ExitCode::from(RETRY)
        }
        Err(error) => {
            eprintln!("managed live update: {error}");
            ExitCode::FAILURE
        }
    }
}
