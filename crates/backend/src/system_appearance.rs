// SPDX-License-Identifier: MIT
//! Caller-selected public login data through the existing session authority.
use super::{Alive, Api};
use crate::{
    authority::Grant,
    system_provider::Provider,
    system_service::{Call, Reply},
    system_wire,
};
use enzimos_platform::{Error, Result, require};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

impl<P: Provider> Api<P> {
    pub(super) async fn appearance(&self, call: Call) -> Result<Reply> {
        require(
            self.provider.login_appearance_supported(),
            "operation-unavailable",
        )?;
        let permit = std::sync::Arc::clone(&self.calls)
            .try_acquire_owned()
            .map_err(|_| Error("service-busy".into()))?;
        let request = system_wire::decode(
            call.body.as_deref().unwrap_or("").as_bytes(),
            system_wire::MAX_REQUEST,
        )?;
        enzimos_policy::login_appearance::request(&request)?;
        let arrival = enzimos_policy::login_sharing::Arrival::now();
        let grant = self.appearance_grant(&call).await?;
        let picture = (request["appearance"]["background"]["kind"] == "image")
            .then(|| Arc::clone(&self.pictures).try_acquire_owned())
            .transpose()
            .map_err(|_| Error("service-busy".into()))?;
        let descriptor = call
            .descriptor
            .ok_or_else(|| Error("wire-signature".into()))?;
        let alive = Alive(Arc::new(AtomicBool::new(true)));
        let active = Arc::clone(&alive.0);
        let authority = self.authority.clone();
        let runtime = tokio::runtime::Handle::current();
        let result = tokio::task::spawn_blocking(move || {
            let _permits = (permit, picture);
            enzimos_policy::login_appearance::publish(
                grant.peer.uid,
                &request,
                &descriptor,
                arrival,
                &|| {
                    require(active.load(Ordering::Acquire), "request-cancelled")?;
                    runtime.block_on(authority.recheck(&grant))
                },
            )
        })
        .await
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))??;
        drop(alive);
        Ok(result.into())
    }

    /// Unlike a publication, this takes no shared permit: image work must not refuse an opt-out.
    pub(super) async fn sharing(&self, call: Call) -> Result<Reply> {
        require(
            self.provider.login_appearance_supported(),
            "operation-unavailable",
        )?;
        let request = system_wire::decode(
            call.body.as_deref().unwrap_or("").as_bytes(),
            system_wire::MAX_REQUEST,
        )?;
        enzimos_policy::login_sharing::request(&request)?;
        let uid = self.appearance_grant(&call).await?.peer.uid;
        tokio::task::spawn_blocking(move || enzimos_policy::login_sharing::respond(uid, &request))
            .await
            .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))?
            .map(Into::into)
    }

    async fn appearance_grant(&self, call: &Call) -> Result<Grant> {
        let grant = self
            .authority
            .authorize(
                &call.sender,
                "dev.enzim.system.login-appearance",
                false,
                call.arrived,
                150000,
            )
            .await?;
        require(
            grant.peer.uid >= 1000 && matches!(grant.peer.kind.as_str(), "wayland" | "x11"),
            "not-authorized",
        )?;
        Ok(grant)
    }
}
