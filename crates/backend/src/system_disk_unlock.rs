// SPDX-License-Identifier: MIT
//! Disk unlock input crosses the privileged boundary in a sealed descriptor.
use super::{Alive, Api};
use crate::{
    system_provider::Provider,
    system_service::{Call, Reply},
    system_wire,
};
use enzimos_platform::{Error, Result, json, memfile, require};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

impl<P: Provider> Api<P> {
    pub(super) async fn disk_unlock(&self, call: Call) -> Result<Reply> {
        require(
            self.provider.disk_unlock_supported(),
            "operation-unavailable",
        )?;
        let permit = Arc::clone(&self.calls)
            .try_acquire_owned()
            .map_err(|_| Error("service-busy".into()))?;
        let request = system_wire::decode(
            call.body.as_deref().unwrap_or("").as_bytes(),
            system_wire::MAX_REQUEST,
        )?;
        json::fields(&request, "schema mode allow_interaction")?;
        let mode = json::string(&request["mode"])?.to_owned();
        require(
            request["schema"] == 1
                && matches!(
                    mode.as_str(),
                    "tpm"
                        | "pin"
                        | "passphrase"
                        | "check-passphrase"
                        | "check-recovery-key"
                        | "set-recovery-key"
                        | "set-passphrase"
                ),
            "invalid-disk-unlock-input",
        )?;
        // Making a recovery key takes two requests, so only that action keeps its approval, and only
        // for the program that asked.
        let recovery = matches!(
            mode.as_str(),
            "check-passphrase" | "check-recovery-key" | "set-recovery-key"
        );
        // These four change nothing that a start file knows, so either version can do them.
        if !recovery && mode != "set-passphrase" {
            // Nobody should confirm a change that has to wait anyway.
            enzimos_policy::live_update::install_update::disk_unlock_allowed()?;
        }
        let grant = self
            .authority
            .authorize(
                &call.sender,
                if recovery {
                    "dev.enzim.system.recovery-key"
                } else {
                    "dev.enzim.system.disk-unlock"
                },
                json::boolean(&request["allow_interaction"])?,
                call.arrived,
                150000,
            )
            .await?;
        require(
            grant.peer.uid >= 1000 && matches!(grant.peer.kind.as_str(), "wayland" | "x11"),
            "not-authorized",
        )?;
        let descriptor = call
            .descriptor
            .ok_or_else(|| Error("wire-signature".into()))?;
        let owner = grant.peer.uid;
        let alive = Alive(Arc::new(AtomicBool::new(true)));
        let active = Arc::clone(&alive.0);
        let authority = self.authority.clone();
        let runtime = tokio::runtime::Handle::current();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut checkpoint = || {
                require(active.load(Ordering::Acquire), "request-cancelled")?;
                runtime.block_on(authority.recheck(&grant))
            };
            checkpoint()?;
            let secret =
                zeroize::Zeroizing::new(memfile::read_sealed(&descriptor, 2001, grant.peer.uid)?);
            if recovery || mode == "set-passphrase" {
                enzimos_policy::disk_unlock::recovery(&mode, &secret, &mut checkpoint)
            } else {
                enzimos_policy::disk_unlock::set_mode(&mode, &secret, Some(owner), &mut checkpoint)
            }
        })
        .await
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))??;
        drop(alive);
        Ok(result.into())
    }
}
