// SPDX-License-Identifier: MIT
//! Bus/session authority surrounds private plans and owned one-shot job bodies.
use super::{
    authority::Authority,
    operation_store::Store,
    system_jobs::Jobs,
    system_provider::{Native, Provider},
    system_service::{Call, Handler, Reply},
    system_wire as wire,
};
use enzimos_platform::{Error, Result, require};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
/// Whether the backend may advertise the native backup enrollment workflow.
pub(crate) const BACKUP_SETUP_RUNTIME_QUALIFIED: bool = true;
/// The `backup_setup` capability. It is advertised as runtime-qualified only
/// when this backend actually serves it: a native provider and an open ledger.
pub(crate) fn backup_setup_capability(served: bool) -> Value {
    json!({"schema":1,"control":"BackupSetupControl(s)->s","input":"BackupSetupInput(sh)->s",
        "runtime_qualified":BACKUP_SETUP_RUNTIME_QUALIFIED && served,
        "ui_qualified":false,"sealed_input_only":true})
}
/// A read-only query that fails while a mutation worker (a backup setup or a
/// job) is running observed state that worker is changing: it is busy, not an
/// unknown result. The internal reason is journaled either way.
pub(crate) fn query_failure(query: &str, error: Error, worker_active: bool) -> Error {
    eprintln!(
        "enzimos-system-backend: {query} query refused: {}",
        enzimos_policy::diagnostic::bounded(&error.0)
    );
    if worker_active && wire::public_failure(&error).starts_with("internal-result-unknown") {
        Error("service-busy".into())
    } else {
        error
    }
}
// These jobs can continue across screen lock after their session-checked entry boundaries.
pub(crate) fn continues_without_session(operation: &str) -> bool {
    matches!(
        operation,
        "backup-create"
            | "update-apply"
            | "update-recovery"
            | "live-update-apply"
            | "live-restore-keep"
            | "ai-component-change"
            | "hardware-driver-change"
            | "hardware-driver-rebuild"
            | "mesh-provider-change"
            | "own-file-restore"
    )
}
/// Session boundary of one admitted job. Returns `Ok(true)` exactly once, on
/// the check that detaches a continuing job from the session.
pub(crate) struct StartBound<F> {
    session: F,
    detach: bool,
    passed: u8,
}
impl<F: FnMut() -> Result<()>> StartBound<F> {
    pub(crate) fn new(detach: bool, session: F) -> Self {
        Self {
            session,
            detach,
            passed: 0,
        }
    }
    pub(crate) fn check(&mut self) -> Result<bool> {
        // Ticket::run checks before verification and the provider checks again
        // at its own entry; a continuing job detaches after both have passed.
        if self.detach && self.passed >= 2 {
            return Ok(false);
        }
        (self.session)()?;
        self.passed = self.passed.saturating_add(1);
        Ok(self.detach && self.passed == 2)
    }
}
struct Alive(Arc<AtomicBool>);
impl Drop for Alive {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
/// System1 request handler: authorization, job ledgers and the operation provider.
pub struct Api<P> {
    authority: Authority,
    provider: Arc<P>,
    jobs: Arc<Jobs<P>>,
    calls: Arc<tokio::sync::Semaphore>,
    /// One login picture at a time: checking one can take about 190 MiB.
    pictures: Arc<tokio::sync::Semaphore>,
    history: Option<super::history_jobs::Ledger>,
    setup: Option<super::backup_setup_jobs::Ledger>,
    light_bar: Option<Arc<light_bar::LightBar>>,
}
impl Api<Native> {
    /// Open the production handler with its native provider and job stores.
    ///
    /// # Errors
    ///
    /// Fails when the provider or a job store cannot be opened.
    pub async fn open(connection: zbus::Connection) -> Result<Self> {
        let provider = Arc::new(Native::open()?);
        let original = std::sync::Arc::clone(&provider);
        let guard: Box<dyn Fn() -> Result<()> + Send + Sync> = Box::new(move || original.recheck());
        let mut store = Store::open(
            &Path::new(enzimos_policy::operation::CONTROL).join("backend-operations"),
            guard,
        )?;
        if let Err(error) = store.reconcile_legacy_tuf() {
            eprintln!("enzimos-system-backend: legacy TUF reconciliation: {error}");
        }
        if let Err(error) = store.settle_interrupted_updates() {
            eprintln!("enzimos-system-backend: interrupted update reconciliation: {error}");
        }
        let restores = Arc::clone(&provider);
        std::thread::spawn(move || restores.settle_restores());
        let original = std::sync::Arc::clone(&provider);
        let history_guard: super::history_jobs::Guard = Box::new(move || original.recheck());
        let history = super::jobs::JobStore::open(
            &Path::new(enzimos_policy::operation::CONTROL).join("backend-jobs"),
            history_guard,
        )?;
        let original = std::sync::Arc::clone(&provider);
        let setup_guard: super::backup_setup_jobs::Guard = Box::new(move || original.recheck());
        let setup = super::backup_setup_store::SetupStore::open(
            &Path::new(enzimos_policy::operation::CONTROL).join("backend-backup-setup"),
            setup_guard,
        )?;
        let mut api = Self::new(Authority::new(connection).await?, store, provider)
            .with_history(history)
            .with_setup(setup);
        api.light_bar = light_bar::LightBar::detect().map(Arc::new);
        Ok(api)
    }
    /// Serve the production backend, restoring the light bar on shutdown.
    ///
    /// # Errors
    ///
    /// Returns an error when the service cannot hold its bus connection or
    /// register for termination on light bar hardware.
    pub async fn serve(self, stream: zbus::MessageStream, idle: std::time::Duration) -> Result<()> {
        let light_bar = self.light_bar.clone();
        let authority = self.authority.clone();
        let serving = crate::system_service::serve(stream, self, idle);
        let Some(bar) = light_bar else {
            return serving.await;
        };
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let result = tokio::select! {
            result = serving => result,
            _ = terminate.recv() => Ok(()),
            () = bar.watch(&authority) => Ok(()),
        };
        bar.stop();
        result
    }
}
impl<P: Provider> Api<P> {
    /// Build a handler over `store` and `provider`.
    pub fn new(
        authority: Authority,
        store: Store<Box<dyn Fn() -> Result<()> + Send + Sync>>,
        provider: Arc<P>,
    ) -> Self {
        Self {
            authority,
            jobs: Arc::new(Jobs::new(store, std::sync::Arc::clone(&provider))),
            provider,
            calls: Arc::new(tokio::sync::Semaphore::new(8)),
            pictures: Arc::new(tokio::sync::Semaphore::new(1)),
            history: None,
            setup: None,
            light_bar: None,
        }
    }
    pub(crate) fn with_history(
        mut self,
        store: super::jobs::JobStore<super::history_jobs::Guard>,
    ) -> Self {
        self.history = Some(Arc::new(std::sync::Mutex::new(store)));
        self
    }
    pub(crate) fn with_setup(
        mut self,
        store: super::backup_setup_store::SetupStore<super::backup_setup_jobs::Guard>,
    ) -> Self {
        self.setup = Some(Arc::new(std::sync::Mutex::new(store)));
        self
    }
    fn capabilities(&self) -> Value {
        let mut operations = self.provider.operations().to_vec();
        if self.history.is_some() {
            operations.push("home-history-create");
        }
        let live = self.provider.live_updates();
        let mut queries = vec![
            "disk-unlock",
            "network-trust",
            "memory-policy",
            "memory-events",
            "tmp-storage",
            "set-aside-records",
            "power-policy",
            "history",
            "snapshots",
            "backup-candidates",
            "backups",
            "backup-points",
        ];
        if operations.contains(&"ai-component-change") {
            queries.push("ai-components");
        }
        if operations.contains(&"hardware-driver-change") {
            queries.push("hardware-drivers");
        }
        if operations.contains(&"mesh-provider-change") {
            queries.push("mesh-providers");
        }
        let offered = live["operations"].as_array().cloned().unwrap_or_default();
        operations.retain(|operation| {
            !operation.starts_with("live-") || offered.iter().any(|name| name == *operation)
        });
        if !live.is_null() {
            queries.push("live-updates");
        }
        json!({"schema":1,"deployment":"dbus-activated",
            "queries":queries,"operations":operations,"live_updates":live,
            "light_bar":self.light_bar.is_some(),
            "arbitrary_command_or_path":false,"long_jobs":"server-made reviewed plans; uncertain results never replay",
            "durable_jobs":"owner UID bound; completed deduplicated; uncertain never replayed",
            "cancellation":"no cancellation after backend entry; disconnect is not rollback",
            "retry":"never retry automatically after timeout/disconnect; result may be unknown",
            "authorization":"polkit system-bus-name; fresh active local session checks",
            "admission":"one mutation worker; queries and status/cancel remain available; no internal queue",
            "ui_qualified":false,"runtime_qualified":false,
            "backup_setup":backup_setup_capability(self.setup.is_some() && self.provider.backup_supported()),
            "login_appearance":{"method":"LoginAppearance(sh)->s","sharing":"LoginSharing(s)->s","available":self.provider.login_appearance_supported(),"runtime_qualified":true,"ui_qualified":true},
            "backup_recovery":{"schema":1,"export":"BackupRecoveryExport(s)->sh","confirm":"BackupRecoveryConfirm(s)->s","runtime_qualified":false,"ui_qualified":false,"physical_copy_verified":false,"automatic_backup_enabled":false},
            "backup_remote_share":{"schema":1,"setup":"BackupRemoteShareSetup(sah)->s","control":"BackupRemoteShare(s)->s",
                "actions":["test","remove","renew-server","read-older"],"authorization":"dev.enzim.system.backup-setup","sealed_input_only":true,
                "available":self.provider.backup_supported(),"runtime_qualified":false,"ui_qualified":false},
            "backup_create":{"schema":1,"destinations":["drive","share"],"status_field":"primary",
                "share_only":"without a backup drive, backup-create and the schedule write the full backup into the ready NAS share",
                "share_recovery":"BackupRecoveryExport/Confirm export the NAS share repository password; the share schedule does not require a recovery confirmation"},
            "backup_scheduling":{"schema":27,"runtime_qualified":false,"ui_qualified":false,"enable_effect":"next-boot","requires_current_recovery_confirmation":true},
            "background_broker_witness":"InspectBackgroundBroker schema1; observation only, no activation or stop grant"})
    }
    async fn operation(&self, call: Call) -> Result<Reply> {
        let permit = std::sync::Arc::clone(&self.calls)
            .try_acquire_owned()
            .map_err(|_| Error("service-busy".into()))?;
        let request = wire::Operation::decode(call.body.as_deref().unwrap_or("").as_bytes())?;
        let (operation, step) = (request.operation, request.action);
        let request_id = request.body()["request_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let (action, interaction) = request.authorization();
        if interaction && matches!(operation, "live-update-check" | "live-update-apply") {
            let provider = Arc::clone(&self.provider);
            tokio::task::spawn_blocking(move || provider.check_recovery_idle())
                .await
                .map_err(|_| Error("service-busy".into()))??;
        }
        let grant = Arc::new(
            self.authority
                .authorize(&call.sender, &action, interaction, call.arrived, 150000)
                .await?,
        );
        let uid = grant.peer.uid;
        let authority = self.authority.clone();
        let runtime = tokio::runtime::Handle::current();
        let jobs = std::sync::Arc::clone(&self.jobs);
        let alive = Alive(Arc::new(AtomicBool::new(true)));
        let active = std::sync::Arc::clone(&alive.0);
        let sender = call.sender;
        let (response, ticket) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut check = || {
                require(active.load(Ordering::Acquire), "sender-disconnected")?;
                runtime.block_on(authority.recheck(&grant))
            };
            let mut response = match request.action {
                "plan" => (jobs.plan(&request, uid, &mut check)?, None),
                "status" => {
                    check()?;
                    (jobs.status(&request, uid)?, None)
                }
                "cancel" => (jobs.cancel(&request, uid, &mut check)?, None),
                "submit" => jobs.submit(&request, uid, &mut check)?,
                _ => return Err(Error("operation-unavailable".into())),
            };
            // Storage has its own schema. The method's public version remains
            // the exact request version, including status and deduplication.
            response.0["schema"] = Value::from(request.schema);
            // Keep the original identity with the worker; receiving a queued
            // reply is not a fresh authorization grant for subsequent effects.
            Ok::<_, Error>((response, grant))
        })
        .await
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))?
        .map(|((response, ticket), grant)| (response, ticket.map(|ticket| (ticket, grant))))
        .inspect_err(|error| {
            // The caller only sees the fixed public code; keep the reason.
            eprintln!(
                "enzimos-system-backend: {operation} {step} refused: {}",
                enzimos_policy::diagnostic::bounded(&error.0)
            );
        })?;
        if let Some((ticket, grant)) = ticket {
            let authority = self.authority.clone();
            let runtime = tokio::runtime::Handle::current();
            // This task owns its permit independently of the transport reply.
            // Its durable ticket settles failure and cannot retry the provider.
            tokio::task::spawn_blocking(move || {
                // Use a fresh authorization independent of the original request deadline.
                // block_in_place also allows calls from the coordinator's private runtime.
                let wait = |f| tokio::task::block_in_place(|| runtime.block_on(f));
                let session = || {
                    wait(authority.still_bound(&grant))?;
                    let fresh = tokio::task::block_in_place(|| {
                        runtime.block_on(authority.authorize(
                            &sender,
                            "dev.enzim.system.query",
                            false,
                            Instant::now(),
                            10000,
                        ))
                    })?;
                    require(fresh.peer == grant.peer, "not-authorized")?;
                    wait(authority.still_bound(&grant))
                };
                let peer = grant.peer.clone();
                let mut boundary = StartBound::new(continues_without_session(operation), session);
                let mut commit = || {
                    let detached = boundary.check()?;
                    if detached {
                        eprintln!(
                            "enzimos-system-backend: {operation} {request_id} started; approved by uid {} pid {} session {}; continues across screen lock and logout",
                            peer.uid, peer.pid, peer.id
                        );
                    }
                    Ok(())
                };
                if let Err(error) = ticket.run(&mut commit) {
                    eprintln!(
                        "enzimos-system-backend: admitted job ended with error: {}",
                        enzimos_policy::diagnostic::bounded(&error.0)
                    );
                }
            });
        }
        drop(alive);
        Ok(response.into())
    }
    async fn query(&self, call: Call) -> Result<Reply> {
        let permit = std::sync::Arc::clone(&self.calls)
            .try_acquire_owned()
            .map_err(|_| Error("service-busy".into()))?;
        let request = wire::query(call.body.as_deref().unwrap_or("").as_bytes())?;
        let grant = self
            .authority
            .authorize(
                &call.sender,
                "dev.enzim.system.query",
                false,
                call.arrived,
                150000,
            )
            .await?;
        let peer = grant.peer.clone();
        let authority = self.authority.clone();
        let runtime = tokio::runtime::Handle::current();
        let provider = std::sync::Arc::clone(&self.provider);
        let query = enzimos_platform::json::string(&request["query"])?.to_owned();
        let name = query.clone();
        let jobs = self.jobs.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            runtime.block_on(authority.recheck(&grant))?;
            let system = query == "system";
            let updating_at_start = system && jobs.update_in_progress()?;
            let mut result = if query == "live-updates"
                && let Some(update) = jobs.active_update()?
            {
                update
            } else if query == "memory-events" {
                super::memory_events::read(grant.peer.uid)?
            } else if query == "set-aside-records" {
                jobs.set_aside_records(grant.peer.uid)?
            } else {
                provider.query(&query)?
            };
            if system {
                result["update_in_progress"] =
                    json!(updating_at_start || jobs.update_in_progress()?);
            }
            runtime.block_on(authority.recheck(&grant))?;
            Ok::<_, Error>(result)
        })
        .await
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))?
        .map_err(|error| query_failure(&name, error, self.jobs.active()))?;
        let fresh = self
            .authority
            .authorize(
                &call.sender,
                "dev.enzim.system.query",
                false,
                call.arrived,
                150000,
            )
            .await?;
        require(fresh.peer == peer, "not-authorized")?;
        Ok(json!({"schema":1,"query":request["query"],"result":result}).into())
    }
    async fn history(&self, call: Call, execute: bool) -> Result<Reply> {
        let permit = std::sync::Arc::clone(&self.calls)
            .try_acquire_owned()
            .map_err(|_| Error("service-busy".into()))?;
        let body = call.body.as_deref().unwrap_or("").as_bytes();
        let request = if execute {
            wire::execute(body)?
        } else {
            wire::job(body)?
        };
        let history = self
            .history
            .clone()
            .ok_or_else(|| Error("operation-unavailable".into()))?;
        let grant = self
            .authority
            .authorize(
                &call.sender,
                "dev.enzim.system.home-history-create",
                enzimos_platform::json::boolean(&request["allow_interaction"])?,
                call.arrived,
                150000,
            )
            .await?;
        let id = if execute {
            enzimos_platform::files::random_hex(16)?
        } else {
            enzimos_platform::json::string(&request["request_id"])?.into()
        };
        let authority = self.authority.clone();
        let runtime = tokio::runtime::Handle::current();
        let jobs = std::sync::Arc::clone(&self.jobs);
        let provider = std::sync::Arc::clone(&self.provider);
        let alive = Alive(Arc::new(AtomicBool::new(true)));
        let active = std::sync::Arc::clone(&alive.0);
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut commit = || {
                require(active.load(Ordering::Acquire),"sender-disconnected")?;
                runtime.block_on(authority.recheck(&grant))?;
                let fresh = runtime.block_on(authority.authorize(&call.sender,"dev.enzim.system.query",false,Instant::now(),10000))?;
                require(fresh.peer == grant.peer,"not-authorized")?;
                runtime.block_on(authority.recheck(&grant))
            };
            if !execute && request["action"] == "status" {
                commit()?;
                return super::history_jobs::status(&history,&id,grant.peer.uid);
            }
            let result = super::history_jobs::run(&history,&jobs,provider.as_ref(),&id,grant.peer.uid,&mut commit)
                .map_err(|error| {
                    // Execute v1 has no durable job ID in its public reply. Its
                    // legacy failure remains unknown; Job v2 exposes the exact
                    // durable uncertain/no-replay refusal instead.
                    if execute && error.0 == "job-result-uncertain-no-replay" {
                        Error("backend-result-unknown-do-not-retry-automatically".into())
                    } else { error }
                })?;
            if execute {
                Ok(json!({"schema":1,"status":"completed","operation":"home-history-create","snapshot":result["snapshot"]}))
            } else {Ok(result)}
        }).await.map_err(|_|Error("backend-result-unknown-do-not-retry-automatically".into()))??;
        drop(alive);
        Ok(result.into())
    }
}
impl<P: Provider> Api<P> {
    async fn dispatch(&self, call: Call) -> Result<Reply> {
        match call.member.as_str() {
            "GetCapabilities" => Ok(self.capabilities().into()),
            "Operation" => self.operation(call).await,
            "Query" => self.query(call).await,
            "Execute" => self.history(call, true).await,
            "Job" => self.history(call, false).await,
            "BackupSetupControl" | "BackupSetupInput" => self.setup(call).await,
            "BackupRecoveryExport" | "BackupRecoveryConfirm" => self.recovery(call).await,
            "BackupRemoteShare" | "BackupRemoteShareSetup" => self.remote_share(call).await,
            "DiskUnlock" => self.disk_unlock(call).await,
            "LoginAppearance" => self.appearance(call).await,
            "LoginSharing" => self.sharing(call).await,
            "LightBar" => self.light_bar(call).await,
            _ => Err(Error("operation-unavailable".into())),
        }
    }
}
impl<P: Provider> Handler for Api<P> {
    async fn handle(&self, call: Call) -> Result<Reply> {
        // Snapshot the login owner once for the entire call, including any
        // detached work. Never retry a call under a replacement authority.
        let Some(authority) = self.light_bar.as_ref().and_then(|bar| bar.replacement()) else {
            return self.dispatch(call).await;
        };
        Self {
            authority,
            provider: Arc::clone(&self.provider),
            jobs: Arc::clone(&self.jobs),
            calls: Arc::clone(&self.calls),
            pictures: Arc::clone(&self.pictures),
            history: self.history.clone(),
            setup: self.setup.clone(),
            light_bar: self.light_bar.clone(),
        }
        .dispatch(call)
        .await
    }

    fn active(&self) -> bool {
        self.jobs.active() || self.calls.available_permits() < 8
    }
    fn retained(&self) -> bool {
        // An idle bar still needs to receive the next sleep signal.
        enzimos_policy::backup_restic_runtime::share_reader::source_lifetime().is_some()
            || self.light_bar.is_some()
    }

    async fn retention_changed(&self) {
        match enzimos_policy::backup_restic_runtime::share_reader::source_lifetime() {
            Some(remaining) => tokio::time::sleep(remaining).await,
            None => std::future::pending().await,
        }
    }

    fn stale(&self) -> bool {
        if self.light_bar.is_some() {
            self.authority.policy_stale()
        } else {
            self.authority.stale()
        }
    }
}

#[path = "system_appearance.rs"]
mod appearance;
#[path = "system_disk_unlock.rs"]
mod disk_unlock;
#[path = "system_light_bar.rs"]
mod light_bar;
#[path = "system_recovery.rs"]
mod recovery;
#[path = "system_remote_share.rs"]
mod remote_share;
#[path = "system_setup.rs"]
mod setup;
#[cfg(test)]
#[path = "system_api_tests.rs"]
mod tests;

#[cfg(test)]
mod start_bound_tests {
    use super::*;

    #[test]
    fn a_detached_job_stops_checking_the_session_after_both_start_checks() {
        let calls = std::cell::Cell::new(0);
        let locked = std::cell::Cell::new(false);
        let mut bound = StartBound::new(true, || {
            calls.set(calls.get() + 1);
            require(!locked.get(), "not-authorized")
        });
        assert!(!bound.check().unwrap());
        assert!(bound.check().unwrap());
        locked.set(true);
        assert!(!bound.check().unwrap());
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn a_bound_job_stops_at_the_next_boundary_after_a_lock() {
        let locked = std::cell::Cell::new(false);
        let mut bound = StartBound::new(false, || require(!locked.get(), "not-authorized"));
        assert!(!bound.check().unwrap());
        assert!(!bound.check().unwrap());
        locked.set(true);
        assert!(bound.check().is_err());
    }
}
