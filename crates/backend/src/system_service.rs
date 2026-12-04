// SPDX-License-Identifier: MIT
//! Exact wire dispatch with bounded calls and no mutation after malformed input.
use super::system_wire as wire;
use enzimos_platform::{Error, Result, json, require};
use futures_util::StreamExt;
use serde_json::Value;
use std::{
    fs::File,
    future::Future,
    time::{Duration, Instant},
};
use tokio::task::JoinSet;
use zbus::{
    AsyncDrop, Connection, Message, MessageStream,
    fdo::{RequestNameFlags, RequestNameReply},
    message::{Flags, Type},
};
/// One admitted method call to the system service.
pub struct Call {
    /// Method name.
    pub member: String,
    /// Unique bus name of the caller.
    pub sender: String,
    /// JSON request body, when the method takes one.
    pub body: Option<String>,
    /// First passed descriptor, when the method takes one.
    pub descriptor: Option<File>,
    /// `BackupRemoteShareSetup` only: the optional second sealed input.
    pub second: Option<File>,
    /// When the call arrived, for request deadlines.
    pub arrived: Instant,
}
/// A method reply.
pub struct Reply {
    /// JSON reply body.
    pub body: Value,
    /// Descriptor returned with the reply, if any.
    pub descriptor: Option<File>,
}
impl From<Value> for Reply {
    fn from(body: Value) -> Self {
        Self {
            body,
            descriptor: None,
        }
    }
}
pub(crate) fn validate(message: &Message) -> Result<Call> {
    let arrived = Instant::now();
    let header = message.header();
    require(
        header.primary().msg_type() == Type::MethodCall,
        "wire-method-unavailable",
    )?;
    let member = header
        .member()
        .map(zbus::names::MemberName::as_str)
        .ok_or_else(|| Error("wire-method-unavailable".into()))?;
    let sender = header
        .sender()
        .map(zbus::names::UniqueName::as_str)
        .ok_or_else(|| Error("unique-system-bus-sender-required".into()))?;
    wire::call(
        header.path().map_or("", zbus::zvariant::ObjectPath::as_str),
        header
            .interface()
            .map_or("", zbus::names::InterfaceName::as_str),
        member,
        &super::system_header::signature(message.data())?,
        header.primary().flags().contains(Flags::NoReplyExpected),
        sender,
    )?;
    require(
        message.body().len() <= wire::MAX_REQUEST + 32,
        "request-bound",
    )?;
    let descriptors = message.data().fds().len();
    require(
        if member == "BackupRemoteShareSetup" {
            matches!(descriptors, 1 | 2)
        } else {
            descriptors
                == usize::from(matches!(
                    member,
                    "BackupSetupInput" | "LoginAppearance" | "DiskUnlock"
                ))
        },
        "wire-signature",
    )?;
    let mut second = None;
    let (body, descriptor) = if member == "GetCapabilities" {
        message
            .body()
            .deserialize::<()>()
            .map_err(|_| Error("wire-signature".into()))?;
        (None, None)
    } else if matches!(
        member,
        "BackupSetupInput" | "LoginAppearance" | "DiskUnlock"
    ) {
        let (body, fd): (String, zbus::zvariant::OwnedFd) = message
            .body()
            .deserialize()
            .map_err(|_| Error("wire-signature".into()))?;
        (Some(body), Some(File::from(std::os::fd::OwnedFd::from(fd))))
    } else if member == "BackupRemoteShareSetup" {
        let (body, fds): (String, Vec<zbus::zvariant::OwnedFd>) = message
            .body()
            .deserialize()
            .map_err(|_| Error("wire-signature".into()))?;
        require(fds.len() == descriptors, "wire-signature")?;
        let mut fds = fds
            .into_iter()
            .map(|fd| File::from(std::os::fd::OwnedFd::from(fd)));
        let first = fds.next();
        second = fds.next();
        (Some(body), first)
    } else {
        (
            Some(
                message
                    .body()
                    .deserialize::<String>()
                    .map_err(|_| Error("wire-signature".into()))?,
            ),
            None,
        )
    };
    require(
        body.as_ref().is_none_or(|b| b.len() <= wire::MAX_REQUEST),
        "request-bound",
    )?;
    Ok(Call {
        member: member.into(),
        sender: sender.into(),
        body,
        descriptor,
        second,
        arrived,
    })
}
/// Request handler served by [`serve`].
pub trait Handler: Send + Sync + 'static {
    /// Handle one admitted call.
    fn handle(&self, call: Call) -> impl Future<Output = Result<Reply>> + Send;
    /// Whether any request is in progress, which keeps the service from idling out.
    fn active(&self) -> bool;
    /// Whether a session-owned hardware setting must outlive the ordinary idle timeout.
    fn retained(&self) -> bool {
        false
    }
    /// Wait for that hardware setting's ownership to change.
    fn retention_changed(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
    /// The pinned logind/polkit owner was replaced; this process can never
    /// authorize again and should exit once idle so activation restarts it.
    fn stale(&self) -> bool {
        false
    }
}
async fn bounded<T, E>(future: impl Future<Output = std::result::Result<T, E>>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(2), future)
        .await
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))?
        .map_err(|_| Error("backend-result-unknown-do-not-retry-automatically".into()))
}
async fn reply(connection: &Connection, message: &Message, result: Result<Reply>) -> Result<()> {
    match result {
        Ok(reply) => {
            require(
                reply.descriptor.is_none()
                    || message
                        .header()
                        .member()
                        .map(zbus::names::MemberName::as_str)
                        == Some("BackupRecoveryExport"),
                "wire-signature",
            )?;
            let bytes = json::canonical(&reply.body)?;
            require(bytes.len() <= 1024 * 1024, "backend-reply-bound")?;
            let body =
                String::from_utf8(bytes).map_err(|_| Error("backend-reply-encoding".into()))?;
            if let Some(file) = reply.descriptor {
                use std::os::fd::AsFd;
                bounded(connection.reply(
                    &message.header(),
                    &(body, zbus::zvariant::Fd::from(file.as_fd())),
                ))
                .await
            } else {
                bounded(connection.reply(&message.header(), &body)).await
            }
        }
        Err(error) => {
            bounded(connection.reply_error(
                &message.header(),
                "org.enzimos.System1.Refused",
                &wire::public_failure(&error),
            ))
            .await
        }
    }
}
/// Serve up to eight ordinary calls and one light bar call, returning once idle for `idle` or when
/// the handler goes stale.
///
/// # Errors
///
/// Fails when `idle` is out of bounds, the bus name cannot be held, or the bus disconnects.
pub async fn serve<H: Handler>(
    mut stream: MessageStream,
    handler: H,
    idle: Duration,
) -> Result<()> {
    require(!idle.is_zero(), "backend-idle-deadline-invalid")?;
    let connection = Connection::from(&stream);
    require(
        bounded(connection.request_name_with_flags(wire::BUS, RequestNameFlags::DoNotQueue.into()))
            .await?
            == RequestNameReply::PrimaryOwner,
        "backend-service-name-unavailable",
    )?;
    let handler = std::sync::Arc::new(handler);
    let mut tasks = JoinSet::new();
    let mut light_bar = JoinSet::new();
    let mut light_bar_refusal = JoinSet::new();
    let mut next_light_bar = tokio::time::Instant::now();
    let mut next_light_bar_refusal = next_light_bar;
    let mut last = next_light_bar;
    loop {
        let active = handler.active();
        let pending = !tasks.is_empty() || !light_bar.is_empty();
        let retained = handler.retained();
        if !active && !pending && (handler.stale() || (!retained && last.elapsed() >= idle)) {
            break;
        }
        let wake = if active {
            Some(tokio::time::Instant::now() + Duration::from_millis(250))
        } else if !pending && !retained {
            Some(last + idle)
        } else {
            None
        };
        tokio::select! {
            biased;
            () = handler.retention_changed() => last = tokio::time::Instant::now(),
            _ = light_bar_refusal.join_next(), if !light_bar_refusal.is_empty() => {},
            finished = light_bar.join_next(), if !light_bar.is_empty() => {
                log_reply(finished);
                last = tokio::time::Instant::now();
            }
            finished = tasks.join_next(), if !tasks.is_empty() => {
                log_reply(finished);
                last = tokio::time::Instant::now();
            }
            () = async {
                if let Some(wake) = wake { tokio::time::sleep_until(wake).await }
                else { std::future::pending().await }
            } => {
                if active { last = tokio::time::Instant::now(); }
            }
            next = stream.next() => {
                let message = next.ok_or_else(|| Error("backend-service-bus-disconnected".into()))?.map_err(|_| Error("backend-service-bus-disconnected".into()))?;
                if message.header().primary().msg_type() != Type::MethodCall { continue; }
                let is_light_bar = message.header().member().is_some_and(|member| member.as_str() == "LightBar");
                let lane = if is_light_bar { &mut light_bar } else { &mut tasks };
                let now = tokio::time::Instant::now();
                let available = if is_light_bar { lane.is_empty() && now >= next_light_bar } else { lane.len() < 8 };
                if is_light_bar && available {
                    next_light_bar = now + Duration::from_millis(50);
                }
                let call = match available.then(|| validate(&message)) {
                    Some(Ok(call)) => call,
                    refused => {
                        let error = refused.and_then(std::result::Result::err).unwrap_or_else(|| Error("service-busy".into()));
                        if is_light_bar {
                            // A stalled reply to excess traffic must not block other callers.
                            if light_bar_refusal.is_empty() && now >= next_light_bar_refusal {
                                next_light_bar_refusal = now + Duration::from_millis(10);
                                let connection = connection.clone();
                                light_bar_refusal.spawn(async move { reply(&connection, &message, Err(error)).await });
                            }
                        } else {
                            let _ = reply(&connection, &message, Err(error)).await;
                            last = now;
                        }
                        continue;
                    }
                };
                let connection = connection.clone();
                let handler = std::sync::Arc::clone(&handler);
                lane.spawn(async move {
                    let result = tokio::time::timeout(Duration::from_secs(180), handler.handle(call)).await.unwrap_or_else(|_| Err(Error("backend-result-unknown-do-not-retry-automatically".into())));
                    reply(&connection, &message, result).await
                });
            },
        }
    }
    bounded(connection.release_name(wire::BUS)).await?;
    stream.async_drop().await;
    Ok(())
}

fn log_reply(finished: Option<std::result::Result<Result<()>, tokio::task::JoinError>>) {
    if let Some(Ok(Err(error))) = finished {
        eprintln!(
            "enzimos-system-backend: reply failed: {}",
            wire::public_failure(&error)
        );
    }
}
