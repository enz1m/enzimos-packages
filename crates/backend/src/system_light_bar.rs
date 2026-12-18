// SPDX-License-Identifier: MIT
use super::{Api, Call, Reply};
use crate::system_wire;
use crate::{
    authority::{Authority, Grant, Peer},
    system_provider::Provider,
};
use enzimos_platform::{Error, Result, require};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use zbus::{MatchRule, MessageStream, message::Type, zvariant::OwnedFd};

const EC: &str = "/sys/class/chromeos/cros_ec/lightbar";
const ACTION: &str = "dev.enzim.system.light-bar";
const MIN_FRAME_INTERVAL: Duration = Duration::from_millis(100);
const LEASE: Duration = Duration::from_secs(10);

fn verified_board(sys: &Path) -> Option<String> {
    let dmi = sys.join("class/dmi/id");
    let field = |name| {
        fs::read_to_string(dmi.join(name))
            .ok()
            .map(|s| s.trim().to_owned())
    };
    let board = field("board_name")?;
    let prefix = format!("Google_{board}.");
    let firmware = |value: &str| {
        value.trim().strip_prefix(&prefix).is_some_and(|version| {
            version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    if sys.join("firmware/efi").try_exists().ok()?
        || !sys.join("bus/acpi/devices/GOOG0005:00").is_dir()
        || !matches!(board.as_str(), "Lapis" | "Moonstone" | "Ruby")
        || field("sys_vendor")? != "Google"
        || field("product_name")? != board
        || !firmware(&field("bios_version")?)
    {
        return None;
    }
    for entry in fs::read_dir(sys.join("bus/platform/devices")).ok()? {
        let device = entry.ok()?;
        let name = device.file_name();
        let name = name.to_str()?;
        if !name.starts_with("GOOG0016:") && !name.starts_with("GGL0001:") {
            continue;
        }
        for id in ["fwid", "frid", "hwid"] {
            let value = match fs::read_to_string(device.path().join(id)) {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            if id == "hwid" {
                if value.trim().split(' ').next()? != board.to_ascii_uppercase() {
                    return None;
                }
            } else if !firmware(&value) {
                return None;
            }
        }
    }
    Some(board)
}

fn has_bar(ec: &Path) -> bool {
    fs::read_to_string(ec.join("num_segments")).is_ok_and(|value| value.trim() == "4")
        && ["userspace_control", "brightness", "led_rgb"]
            .iter()
            .all(|name| ec.join(name).is_file())
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    brightness: u8,
    segments: [[u8; 3]; 4],
}

const DARK: Frame = Frame {
    brightness: 0,
    segments: [[0; 3]; 4],
};

const WHITE: Frame = Frame {
    brightness: 255,
    segments: [[255; 3]; 4],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    #[serde(rename = "dark")]
    Dark,
    #[serde(rename = "restore")]
    Restore,
    #[serde(rename = "frame")]
    Frame(Frame),
    #[serde(rename = "music")]
    Music(Frame),
}

fn parse(body: &str) -> Result<Request> {
    serde_json::from_value(system_wire::decode(body.as_bytes(), 256)?)
        .map_err(|_| Error("light-bar-invalid".into()))
}

#[derive(Clone, PartialEq, Eq)]
struct DarkOwner {
    login: String,
    sender: String,
    peer: Peer,
}

struct State {
    ec: File,
    brightness_max: u8,
    dark: Option<DarkOwner>,
    music: Option<Grant>,
    fallback: Frame,
    watching: bool,
    next_write: Instant,
    #[cfg(test)]
    write_delay: Duration,
    #[cfg(test)]
    check_inhibited: bool,
    #[cfg(test)]
    white_writes: usize,
    frame: Option<Frame>,
    dirty: bool,
    updated: Option<Instant>,
    inhibit: Option<OwnedFd>,
    paused: bool,
    stopped: bool,
    generation: u64,
}

impl State {
    fn next_expiry(&self) -> Option<Instant> {
        if self.paused {
            return None;
        }
        self.updated.map(|updated| updated + LEASE).or_else(|| {
            (self.dirty && self.frame.is_none()).then(|| Instant::now() + Duration::from_secs(1))
        })
    }

    fn write(&self, name: &str, value: &str) -> Result<()> {
        #[cfg(test)]
        {
            if self.check_inhibited {
                assert!(self.inhibit.is_some());
            }
            std::thread::sleep(self.write_delay);
        }
        let path = format!("/proc/self/fd/{}/{name}", self.ec.as_raw_fd());
        let result = OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .and_then(|mut file| file.write_all(value.as_bytes()));
        result.map_err(|error| {
            eprintln!("enzimos-system-backend: light bar {name}: {error}");
            Error("light-bar-write-failed".into())
        })
    }

    fn set(&mut self, frame: Frame) -> Result<()> {
        #[cfg(test)]
        if frame == WHITE {
            self.white_writes += 1;
        }
        let [[r0, g0, b0], [r1, g1, b1], [r2, g2, b2], [r3, g3, b3]] = frame.segments;
        let rgb = if self
            .frame
            .is_some_and(|last| last.segments == frame.segments)
        {
            Ok(())
        } else {
            self.write(
                "led_rgb",
                &format!("0 {r0} {g0} {b0} 1 {r1} {g1} {b1} 2 {r2} {g2} {b2} 3 {r3} {g3} {b3}\n"),
            )
        };
        let scale = |value: u8| (u16::from(value) * u16::from(self.brightness_max) + 127) / 255;
        let level = scale(frame.brightness);
        let brightness = if self
            .frame
            .is_some_and(|last| scale(last.brightness) == level)
        {
            Ok(())
        } else {
            self.write("brightness", &format!("{level}\n"))
        };
        rgb.and(brightness)
    }

    fn restore(&mut self, force: bool) -> Result<()> {
        if self.paused {
            return Ok(());
        }
        self.release(self.fallback, force)
    }

    fn sleep(&mut self) -> Result<()> {
        self.paused = true;
        let result = self.release(DARK, true);
        self.inhibit = None;
        result
    }

    fn resume(&mut self) -> Result<()> {
        self.paused = false;
        if self.dark.is_some() {
            // Revalidate the retained owner before reclaiming control.
            self.dirty = true;
            self.generation = self.generation.wrapping_add(1);
            return Ok(());
        }
        self.restore(true)
    }

    fn invalidate(&mut self) {
        self.music = None;
        self.generation = self.generation.wrapping_add(1);
    }

    fn revoke(&mut self) {
        let active = self.music.is_some();
        self.invalidate();
        if active {
            let _ = self.restore(false);
        }
    }

    fn release(&mut self, frame: Frame, force: bool) -> Result<()> {
        self.music = None;
        self.generation = self.generation.wrapping_add(1);
        self.frame = None;
        self.updated = None;
        if self.dirty || force {
            self.dirty = true;
            // Releasing userspace control leaves the last colour on the hardware.
            let claim = self.write("userspace_control", "1\n");
            let colour = self.set(frame);
            let release = self.write("userspace_control", "0\n");
            self.next_write = Instant::now() + MIN_FRAME_INTERVAL;
            claim.and(colour).and(release)?;
            self.dirty = false;
        }
        Ok(())
    }

    fn apply(&mut self, frame: Frame) -> Result<()> {
        require(!self.paused, "light-bar-unavailable")?;
        if self.frame != Some(frame) {
            let must_claim = self.frame.is_none();
            self.dirty = true;
            let result = if must_claim {
                self.write("userspace_control", "1\n")
            } else {
                Ok(())
            }
            .and_then(|()| self.set(frame));
            self.next_write = Instant::now() + MIN_FRAME_INTERVAL;
            if let Err(error) = result {
                let _ = self.restore(false);
                return Err(error);
            }
            self.frame = Some(frame);
        }
        self.updated = Some(Instant::now());
        Ok(())
    }
}

pub(crate) struct LightBar {
    state: Mutex<State>,
    replacement: std::sync::RwLock<Option<Authority>>,
    request: tokio::sync::Semaphore,
    renewed: tokio::sync::Notify,
}

impl LightBar {
    pub(crate) fn detect() -> Option<Self> {
        let ec = Path::new(EC);
        let board = verified_board(Path::new("/sys"))?;
        if !has_bar(ec) {
            return None;
        }
        let path = fs::canonicalize(ec).ok()?;
        let directory = enzimos_platform::files::directory(&path, Some(0)).ok()?;
        let brightness_max = if board == "Lapis" {
            100
        } else {
            u8::MAX
        };
        Some(Self::for_bar(directory, brightness_max))
    }

    pub(super) fn for_bar(ec: File, brightness_max: u8) -> Self {
        Self {
            replacement: std::sync::RwLock::new(None),
            state: Mutex::new(State {
                ec,
                brightness_max,
                dark: None,
                music: None,
                fallback: DARK,
                watching: false,
                next_write: Instant::now(),
                #[cfg(test)]
                write_delay: Duration::ZERO,
                #[cfg(test)]
                check_inhibited: false,
                #[cfg(test)]
                white_writes: 0,
                dirty: false,
                frame: None,
                updated: None,
                inhibit: None,
                paused: true,
                stopped: false,
                generation: 0,
            }),
            request: tokio::sync::Semaphore::new(1),
            renewed: tokio::sync::Notify::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn expiry_scheduled(&self) -> bool {
        self.state.lock().unwrap().next_expiry().is_some()
    }

    #[cfg(test)]
    pub(super) fn simulate_ec_interval(&self, interval: Duration) {
        self.state.lock().unwrap().write_delay = interval;
    }

    #[cfg(test)]
    pub(super) fn sleep_status(&self) -> (bool, usize) {
        let state = self.state.lock().unwrap();
        (state.inhibit.is_some(), state.white_writes)
    }

    #[cfg(test)]
    pub(super) fn has_dark_owner(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.dark.is_some())
    }

    pub(crate) fn stop(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stopped = true;
        state.inhibit = None;
        state.dark = None;
        if let Err(error) = state.restore(false) {
            eprintln!("enzimos-system-backend: light bar shutdown restore: {error}");
        }
    }

    pub(crate) fn expire(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.paused {
            return;
        }
        if (state.dirty && state.frame.is_none())
            || state
                .updated
                .is_some_and(|updated| updated.elapsed() >= LEASE)
        {
            let _ = state.restore(false);
        }
    }

    pub(super) fn replacement(&self) -> Option<Authority> {
        self.replacement
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) async fn watch(&self, authority: &Authority) {
        loop {
            let result = self.watch_login(authority).await;
            if let Ok(mut state) = self.state.lock() {
                state.watching = false;
                state.revoke();
            }
            if let Err(error) = result {
                eprintln!("enzimos-system-backend: light bar watch: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    async fn watch_login(&self, authority: &Authority) -> Result<()> {
        let owner_rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender("org.freedesktop.DBus")
            .map_err(unavailable)?
            .interface("org.freedesktop.DBus")
            .map_err(unavailable)?
            .member("NameOwnerChanged")
            .map_err(unavailable)?
            .build();
        let mut owners =
            MessageStream::for_match_rule(owner_rule, authority.connection(), Some(16))
                .await
                .map_err(unavailable)?;
        let login = authority.with_current_login().await?;
        let manager = login.logind_manager().await?;
        let mut sleep = manager
            .receive_signal("PrepareForSleep")
            .await
            .map_err(unavailable)?;
        let mut lid = manager.receive_property_changed::<bool>("LidClosed").await;
        let session_rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(manager.destination().clone())
            .map_err(unavailable)?
            .interface("org.freedesktop.DBus.Properties")
            .map_err(unavailable)?
            .member("PropertiesChanged")
            .map_err(unavailable)?
            .path_namespace("/org/freedesktop/login1")
            .map_err(unavailable)?
            .build();
        let mut sessions =
            MessageStream::for_match_rule(session_rule, authority.connection(), Some(16))
                .await
                .map_err(unavailable)?;
        let mut removed = manager
            .receive_signal("SessionRemoved")
            .await
            .map_err(unavailable)?;
        let policy_rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender("org.freedesktop.PolicyKit1")
            .map_err(unavailable)?
            .interface("org.freedesktop.PolicyKit1.Authority")
            .map_err(unavailable)?
            .member("Changed")
            .map_err(unavailable)?
            .build();
        let mut policy =
            MessageStream::for_match_rule(policy_rule, authority.connection(), Some(8))
                .await
                .map_err(unavailable)?;
        let starting = login.logind_manager_property("PreparingForSleep").await?;
        *self.replacement.write().map_err(unavailable)? =
            (login.login_name() != authority.login_name()).then(|| login.clone());
        let authority = &login;
        self.transition(authority, &manager, starting).await?;
        self.state.lock().map_err(unavailable)?.watching = true;
        let mut retry_at = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let (next_expiry, retry_inhibit) = {
                let state = self.state.lock().map_err(unavailable)?;
                (
                    state.next_expiry(),
                    !state.paused && state.inhibit.is_none(),
                )
            };
            let expiry = async {
                if let Some(deadline) = next_expiry {
                    tokio::time::sleep_until(deadline.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = tokio::time::sleep_until(retry_at), if retry_inhibit => {
                    let inhibit = Self::inhibit(&manager).await;
                    self.state.lock().map_err(unavailable)?.inhibit = inhibit;
                    retry_at = tokio::time::Instant::now() + Duration::from_secs(1);
                }
                () = expiry => self.expire(),
                () = self.renewed.notified() => {}
                signal = sleep.next() => {
                    let Some(signal) = signal else { break };
                    let Ok(starting) = signal.body().deserialize::<bool>() else { continue };
                    self.transition(authority, &manager, starting).await?;
                    retry_at = tokio::time::Instant::now() + Duration::from_secs(1);
                }
                event = removed.next() => {
                    let Some(_) = event else { break };
                    self.state.lock().map_err(unavailable)?.revoke();
                }
                event = policy.next() => {
                    let Some(Ok(_)) = event else { break };
                    self.state.lock().map_err(unavailable)?.revoke();
                }
                event = lid.next() => {
                    let Some(event) = event else { break };
                    self.state.lock().map_err(unavailable)?.invalidate();
                    let closed = tokio::time::timeout(Duration::from_secs(1), event.get()).await.ok().and_then(std::result::Result::ok);
                    if closed == Some(true) {
                        let _ = self.state.lock().map_err(unavailable)?.restore(false);
                    } else if closed == Some(false) {
                        self.reconcile_dark(authority).await;
                    }
                }
                event = owners.next() => {
                    let Some(Ok(message)) = event else { break };
                    let Ok((name, _, new)) = message.body().deserialize::<(String, String, String)>() else { continue };
                    if name == "org.freedesktop.login1" {
                        self.state.lock().map_err(unavailable)?.inhibit = None;
                        return Ok(());
                    }
                    if name == "org.freedesktop.PolicyKit1" {
                        self.state.lock().map_err(unavailable)?.revoke();
                    }
                    if !new.is_empty() { continue; }
                    let mut state = self.state.lock().map_err(unavailable)?;
                    if state.music.as_ref().is_some_and(|grant| grant.belongs_to(&name)) {
                        state.revoke();
                    }
                    if state.dark.as_ref().is_some_and(|owner| owner.sender == name) {
                        state.dark = None;
                        let _ = state.restore(false);
                    }
                }
                event = sessions.next() => {
                    let Some(Ok(message)) = event else { break };
                    let Some(path) = message.header().path().map(|p| p.to_string()) else { continue };
                    if !path.starts_with("/org/freedesktop/login1/session/")
                        && !path.starts_with("/org/freedesktop/login1/user/") { continue; }
                    {
                        let mut state = self.state.lock().map_err(unavailable)?;
                        if state.music.as_ref().is_none_or(|grant| path == grant.peer.session
                            || grant.peer.origin_session.as_ref() == Some(&path)
                            || path.starts_with("/org/freedesktop/login1/user/")) {
                            state.revoke();
                        }
                    }
                    let relevant = self.state.lock().map_err(unavailable)?.dark.as_ref().is_some_and(|owner| {
                        message.header().path().is_some_and(|path| path.as_str() == owner.peer.session)
                    });
                    if relevant { self.reconcile_dark(authority).await; }
                }
            }
        }
        Err(unavailable(()))
    }

    async fn inhibit(manager: &zbus::Proxy<'_>) -> Option<OwnedFd> {
        match tokio::time::timeout(
            Duration::from_secs(2),
            manager.call::<_, _, OwnedFd>(
                "Inhibit",
                &(
                    "sleep",
                    "enzimOS light bar",
                    "Turn off the light bar before sleep",
                    "delay",
                ),
            ),
        )
        .await
        {
            Ok(Ok(fd)) => Some(fd),
            _ => {
                eprintln!("enzimos-system-backend: light bar sleep delay unavailable");
                None
            }
        }
    }

    async fn transition(
        &self,
        authority: &Authority,
        manager: &zbus::Proxy<'_>,
        starting: bool,
    ) -> Result<()> {
        if starting {
            let _ = self.state.lock().map_err(unavailable)?.sleep();
        } else {
            let inhibit = Self::inhibit(manager).await;
            {
                let mut state = self.state.lock().map_err(unavailable)?;
                state.inhibit = inhibit;
                let _ = state.resume();
            }
            self.reconcile_dark(authority).await;
        }
        Ok(())
    }

    async fn reconcile_dark(&self, authority: &Authority) {
        let (owner, generation, paused) = {
            let Ok(state) = self.state.lock() else { return };
            let Some(owner) = state.dark.clone() else {
                return;
            };
            (owner, state.generation, state.paused)
        };
        if paused {
            return;
        }
        let admissible = tokio::time::timeout(Duration::from_secs(2), async {
            let peer = if owner.login == authority.login_name() {
                let peer = authority.peer(&owner.sender).await?;
                require(peer == owner.peer, "not-authorized")?;
                peer
            } else {
                // A new logind can assign a different session to the same live sender.
                let grant = authority
                    .authorize(&owner.sender, ACTION, false, Instant::now(), 2000)
                    .await?;
                require(
                    grant.peer.uid == owner.peer.uid && grant.peer.pid == owner.peer.pid,
                    "not-authorized",
                )?;
                grant.peer
            };
            Ok::<_, Error>((peer, Self::ready(authority).await?))
        })
        .await
        .ok()
        .and_then(std::result::Result::ok);
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.stopped || state.generation != generation || state.dark.as_ref() != Some(&owner) {
            return;
        }
        match admissible {
            Some((peer, false)) => {
                state.dark = Some(DarkOwner {
                    sender: owner.sender,
                    login: authority.login_name().to_owned(),
                    peer,
                });
                let _ = state.apply(DARK);
                state.updated = None;
            }
            _ => {
                let _ = state.restore(false);
            }
        }
    }

    async fn ready(authority: &Authority) -> Result<bool> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let closed = authority.logind_manager_property("LidClosed").await?;
            let sleeping = authority
                .logind_manager_property("PreparingForSleep")
                .await?;
            Ok(closed || sleeping)
        })
        .await
        .map_err(unavailable)?
    }

    async fn apply(&self, authority: &Authority, call: Call) -> Result<Reply> {
        let request = parse(call.body.as_deref().unwrap_or_default())?;
        let _permit = self
            .request
            .try_acquire()
            .map_err(|_| Error("service-busy".into()))?;
        let (generation, next_write) = {
            let state = self.state.lock().map_err(unavailable)?;
            require(!state.stopped, "light-bar-unavailable")?;
            if state.paused && matches!(request, Request::Frame(_) | Request::Music(_)) {
                return Ok(json!({"status":"paused"}).into());
            }
            (state.generation, state.next_write)
        };
        if next_write > Instant::now() {
            tokio::time::sleep_until(next_write.into()).await;
        }
        let music = matches!(request, Request::Music(_));
        if let Request::Music(frame) = &request {
            let mut state = self.state.lock().map_err(unavailable)?;
            // Only the bus-assigned unique name can continue this stream. Never
            // reuse its grant for another operation, even from the same peer.
            if state.watching
                && !state.stopped
                && !state.paused
                && generation == state.generation
                && state.updated.is_some_and(|last| last.elapsed() < LEASE)
                && state
                    .music
                    .as_ref()
                    .is_some_and(|grant| authority.current_grant(grant, &call.sender))
            {
                state.apply(*frame)?;
                return Ok(json!({"status":"applied"}).into());
            }
        }
        let ready = if matches!(request, Request::Restore) {
            None
        } else {
            Some(Self::ready(authority).await?)
        };
        let grant = tokio::time::timeout_at(
            (call.arrived + Duration::from_secs(4)).into(),
            authority.authorize(
                &call.sender,
                ACTION,
                false,
                call.arrived,
                if music { 150_000 } else { 4_000 },
            ),
        )
        .await
        .map_err(unavailable)??;
        let mut state = self.state.lock().map_err(unavailable)?;
        require(
            !state.stopped && authority.current_grant(&grant, &call.sender),
            "light-bar-unavailable",
        )?;
        if state.generation != generation || Instant::now() < state.next_write {
            return Ok(json!({"status":"busy"}).into());
        }
        let result = match (request, ready) {
            (Request::Restore, _) => {
                state.dark = None;
                let force = state.fallback != WHITE && state.frame.is_none();
                state.fallback = WHITE;
                state.restore(force)
            }
            (Request::Dark, Some(closed)) => {
                state.music = None;
                state.fallback = DARK;
                state.dark = Some(DarkOwner {
                    login: authority.login_name().to_owned(),
                    sender: call.sender,
                    peer: grant.peer,
                });
                if closed || state.paused {
                    state.restore(false)
                } else {
                    let result = state.apply(DARK);
                    state.updated = None;
                    if result.is_err() {
                        state.dark = None;
                    }
                    result
                }
            }
            (Request::Frame(frame) | Request::Music(frame), Some(false)) if !state.paused => {
                if music && !state.watching {
                    return Ok(json!({"status":"busy"}).into());
                }
                state.dark = None;
                state.fallback = if music { DARK } else { WHITE };
                state.music = music.then_some(grant);
                state.apply(frame)
            }
            _ => return Ok(json!({"status":"paused"}).into()),
        };
        self.renewed.notify_one();
        result?;
        Ok(json!({"status":"applied"}).into())
    }
}

impl Drop for LightBar {
    fn drop(&mut self) {
        self.stop();
    }
}

fn unavailable(_: impl std::fmt::Debug) -> Error {
    Error("light-bar-unavailable".into())
}

impl<P: Provider> Api<P> {
    pub(super) async fn light_bar(&self, call: Call) -> Result<Reply> {
        self.light_bar
            .as_ref()
            .ok_or_else(|| unavailable(()))?
            .apply(&self.authority, call)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, LightBar) {
        let dir = tempfile::tempdir().unwrap();
        for name in ["led_rgb", "brightness", "userspace_control"] {
            fs::write(dir.path().join(name), "").unwrap();
        }
        let bar = LightBar::for_bar(File::open(dir.path()).unwrap(), 100);
        bar.state.lock().unwrap().resume().unwrap();
        (dir, bar)
    }

    #[test]
    fn light_bar_requires_one_consistent_board() {
        let temp = tempfile::tempdir().unwrap();
        let sys = temp.path();
        let dmi = sys.join("class/dmi/id");
        let gsc = sys.join("bus/acpi/devices/GOOG0005:00");
        let acpi = sys.join("bus/platform/devices/GOOG0016:00");
        for path in [&dmi, &gsc, &acpi] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(dmi.join("sys_vendor"), "Google").unwrap();
        for model in ["Lapis", "Moonstone", "Ruby"] {
            fs::write(dmi.join("product_name"), model).unwrap();
            fs::write(dmi.join("board_name"), model).unwrap();
            fs::write(dmi.join("bios_version"), format!("Google_{model}.1")).unwrap();
            fs::write(acpi.join("hwid"), model.to_ascii_uppercase()).unwrap();
            assert_eq!(verified_board(sys).as_deref(), Some(model));
        }
        fs::write(acpi.join("fwid"), "Google_Lapis.1").unwrap();
        assert_eq!(verified_board(sys), None);
        fs::write(acpi.join("fwid"), "Google_Ruby.1").unwrap();
        fs::write(dmi.join("product_name"), "Vendor Googlebook").unwrap();
        assert_eq!(verified_board(sys), None);
        fs::write(dmi.join("product_name"), "Ruby").unwrap();
        fs::write(dmi.join("bios_version"), "Google_Moonstone.1").unwrap();
        assert_eq!(verified_board(sys), None);
        fs::write(dmi.join("bios_version"), "Google_Ruby.1").unwrap();
        fs::remove_dir(gsc).unwrap();
        assert_eq!(verified_board(sys), None);
    }

    #[test]
    fn updates_only_changed_registers_until_control_is_released() {
        let (dir, bar) = fixture();
        let mut state = bar.state.lock().unwrap();
        state.apply(WHITE).unwrap();
        let rgb = dir.path().join("led_rgb");
        let brightness = dir.path().join("brightness");
        fs::write(&brightness, "").unwrap();
        let mut frame = Frame {
            brightness: 254,
            segments: [[20, 40, 60]; 4],
        };
        state.apply(frame).unwrap();
        assert_eq!(fs::read_to_string(&brightness).unwrap(), "");
        assert!(fs::read_to_string(&rgb).unwrap().starts_with("0 20 40 60"));
        fs::write(&rgb, "").unwrap();
        frame.brightness = 128;
        state.apply(frame).unwrap();
        assert_eq!(fs::read_to_string(&rgb).unwrap(), "");
        assert_eq!(fs::read_to_string(&brightness).unwrap(), "50\n");
        state.sleep().unwrap();
        assert_eq!(fs::read_to_string(&brightness).unwrap(), "0\n");
        state.resume().unwrap();
        state.apply(frame).unwrap();
        assert!(fs::read_to_string(rgb).unwrap().starts_with("0 20 40 60"));
    }

    #[test]
    fn sleep_blanks_even_an_idle_bar_and_releases_control() {
        let (dir, bar) = fixture();
        let mut state = bar.state.lock().unwrap();
        state.sleep().unwrap();
        assert!(state.paused);
        assert!(state.apply(WHITE).is_err());
        let read = |name| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("brightness"), "0\n");
        assert_eq!(read("led_rgb"), "0 0 0 0 1 0 0 0 2 0 0 0 3 0 0 0\n");
        assert_eq!(read("userspace_control"), "0\n");
    }

    #[test]
    fn failed_sleep_write_cannot_schedule_or_run_a_white_retry() {
        let (dir, bar) = fixture();
        let rgb = dir.path().join("led_rgb");
        fs::remove_file(&rgb).unwrap();
        assert!(bar.state.lock().unwrap().sleep().is_err());
        fs::write(&rgb, "").unwrap();
        assert!(!bar.expiry_scheduled());
        bar.expire();
        assert_eq!(fs::read_to_string(rgb).unwrap(), "");
        assert_eq!(
            fs::read_to_string(dir.path().join("brightness")).unwrap(),
            "0\n"
        );
    }

    #[test]
    fn resume_restores_white_after_a_clean_sleep_write() {
        let (dir, bar) = fixture();
        let mut state = bar.state.lock().unwrap();
        state.fallback = WHITE;
        state.paused = true;
        state.set(DARK).unwrap();
        state.resume().unwrap();
        assert!(!state.paused);
        let read = |name| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("brightness"), "100\n");
        assert_eq!(
            read("led_rgb"),
            "0 255 255 255 1 255 255 255 2 255 255 255 3 255 255 255\n"
        );
        assert_eq!(read("userspace_control"), "0\n");
    }

    #[test]
    fn sleep_holds_delay_through_release_even_on_write_failure() {
        for fail in [false, true] {
            let (dir, bar) = fixture();
            let mut state = bar.state.lock().unwrap();
            let fd: std::os::fd::OwnedFd = File::open(dir.path()).unwrap().into();
            state.inhibit = Some(fd.into());
            state.check_inhibited = true;
            state.apply(WHITE).unwrap();
            state.restore(false).unwrap();
            if fail {
                fs::remove_file(dir.path().join("led_rgb")).unwrap();
            }
            assert_eq!(state.sleep().is_err(), fail);
            assert!(state.inhibit.is_none());
            assert_eq!(
                fs::read_to_string(dir.path().join("userspace_control")).unwrap(),
                "0\n"
            );
        }
    }

    #[test]
    fn only_a_supported_bar_accepts_a_bounded_frame_and_releases_white() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path();
        for (name, value) in [
            ("num_segments", "4\n"),
            ("userspace_control", "0\n"),
            ("brightness", "255\n"),
            ("led_rgb", ""),
        ] {
            fs::write(path.join(name), value).unwrap();
        }
        assert!(has_bar(path));
        fs::write(path.join("num_segments"), "3").unwrap();
        assert!(!has_bar(path));
        fs::write(path.join("num_segments"), "4").unwrap();
        fs::remove_file(path.join("led_rgb")).unwrap();
        assert!(!has_bar(path));
        fs::write(path.join("led_rgb"), "").unwrap();

        let bar = LightBar::for_bar(File::open(path).unwrap(), 100);
        let mut state = bar.state.lock().unwrap();
        let body =
            r#"{"frame":{"brightness":64,"segments":[[255,0,0],[0,255,0],[0,0,255],[0,0,0]]}}"#;
        for invalid in [
            body.replace("64", "256"),
            body.replace("64", "-1"),
            body.replace(",[0,0,0]", ""),
            body.replace("\"brightness\":64", "\"brightness\":64,\"program\":0"),
        ] {
            assert!(parse(&invalid).is_err());
        }
        let Request::Frame(frame) = parse(body).unwrap() else {
            panic!("expected frame")
        };
        state.paused = false;
        state.fallback = WHITE;
        state.apply(frame).unwrap();
        let read = |name| fs::read_to_string(path.join(name)).unwrap();
        assert_eq!(read("led_rgb"), "0 255 0 0 1 0 255 0 2 0 0 255 3 0 0 0\n");
        assert_eq!(read("brightness"), "25\n");
        assert_eq!(read("userspace_control"), "1\n");
        state.restore(false).unwrap();
        assert_eq!(
            read("led_rgb"),
            "0 255 255 255 1 255 255 255 2 255 255 255 3 255 255 255\n"
        );
        assert_eq!(read("brightness"), "100\n");
        assert_eq!(read("userspace_control"), "0\n");
    }
    #[test]
    fn stop_recovers_brightness_and_releases_control_when_rgb_is_missing() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path();
        for name in ["led_rgb", "brightness", "userspace_control"] {
            fs::write(path.join(name), "").unwrap();
        }
        let bar = LightBar::for_bar(File::open(path).unwrap(), u8::MAX);
        bar.state.lock().unwrap().fallback = WHITE;
        bar.state.lock().unwrap().paused = false;
        bar.state.lock().unwrap().apply(DARK).unwrap();
        assert_eq!(fs::read_to_string(path.join("brightness")).unwrap(), "0\n");
        fs::remove_file(path.join("led_rgb")).unwrap();
        bar.stop();
        assert!(!path.join("led_rgb").exists());
        assert_eq!(
            fs::read_to_string(path.join("brightness")).unwrap(),
            "255\n"
        );
        assert_eq!(
            fs::read_to_string(path.join("userspace_control")).unwrap(),
            "0\n"
        );
        let state = bar.state.lock().unwrap();
        assert!(state.stopped && state.dirty && state.next_write > Instant::now());
    }
}
