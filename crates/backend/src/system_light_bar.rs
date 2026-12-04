// SPDX-License-Identifier: MIT
use super::{Api, Call, Reply};
use crate::system_wire;
use crate::{authority::Authority, system_provider::Provider};
use enzimos_platform::{Error, Result, require};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use zbus::zvariant::OwnedFd;

const DMI: &str = "/sys/class/dmi/id";
const EC: &str = "/sys/class/chromeos/cros_ec/lightbar";
const ACTION: &str = "org.enzimos.system.light-bar";
const MIN_FRAME_INTERVAL: Duration = Duration::from_millis(150);
const LEASE: Duration = Duration::from_secs(10);

fn supported(dmi: &Path, ec: &Path) -> bool {
    let field = |name| fs::read_to_string(dmi.join(name)).unwrap_or_default();
    let googlebook = field("product_name")
        .to_ascii_lowercase()
        .contains("googlebook")
        || (field("sys_vendor").trim() == "Google"
            && matches!(field("board_name").trim(), "Lapis" | "Moonstone"));
    googlebook
        && fs::read_to_string(ec.join("num_segments")).is_ok_and(|value| value.trim() == "4")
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

const WHITE: Frame = Frame {
    brightness: 255,
    segments: [[255; 3]; 4],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    #[serde(rename = "restore")]
    Restore,
    #[serde(rename = "frame")]
    Frame(Frame),
}

fn parse(body: &str) -> Result<Request> {
    serde_json::from_value(system_wire::decode(body.as_bytes(), 256)?)
        .map_err(|_| Error("light-bar-invalid".into()))
}

struct State {
    ec: PathBuf,
    frame: Option<Frame>,
    dirty: bool,
    updated: Option<Instant>,
    inhibit: Option<OwnedFd>,
    paused: bool,
    stopped: bool,
    generation: u64,
}

impl State {
    fn write(&self, name: &str, value: &str) -> Result<()> {
        fs::write(self.ec.join(name), value).map_err(|error| {
            eprintln!("enzimos-system-backend: light bar {name}: {error}");
            Error("light-bar-write-failed".into())
        })
    }

    fn set(&self, frame: Frame) -> Result<()> {
        let [[r0, g0, b0], [r1, g1, b1], [r2, g2, b2], [r3, g3, b3]] = frame.segments;
        self.write(
            "led_rgb",
            &format!("0 {r0} {g0} {b0} 1 {r1} {g1} {b1} 2 {r2} {g2} {b2} 3 {r3} {g3} {b3}\n"),
        )?;
        self.write("brightness", &format!("{}\n", frame.brightness))
    }

    fn restore(&mut self, force: bool) -> Result<()> {
        self.generation = self.generation.wrapping_add(1);
        self.frame = None;
        self.updated = None;
        let _delay = self.inhibit.take();
        if self.dirty || force {
            self.dirty = true;
            // Releasing userspace control leaves the last colour on the hardware.
            let claim = self.write("userspace_control", "1\n");
            let white = self.set(WHITE);
            let release = self.write("userspace_control", "0\n");
            claim.and(white).and(release)?;
            self.dirty = false;
        }
        Ok(())
    }

    fn apply(&mut self, frame: Frame, inhibit: Option<OwnedFd>) -> Result<()> {
        if let Some(inhibit) = inhibit {
            self.inhibit = Some(inhibit);
        }
        if self.frame != Some(frame) {
            let must_claim = self.frame.is_none();
            self.dirty = true;
            let result = if must_claim {
                self.write("userspace_control", "1\n")
            } else {
                Ok(())
            }
            .and_then(|()| self.set(frame));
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
    request: tokio::sync::Semaphore,
    renewed: tokio::sync::Notify,
}

impl LightBar {
    pub(crate) fn detect() -> Option<Self> {
        let ec = Path::new(EC);
        supported(Path::new(DMI), ec).then(|| Self::for_bar(ec))
    }

    pub(super) fn for_bar(ec: &Path) -> Self {
        Self {
            state: Mutex::new(State {
                ec: ec.into(),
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

    pub(crate) fn stop(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stopped = true;
        let _ = state.restore(false);
    }

    pub(crate) fn expire(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if (state.dirty && state.frame.is_none())
            || state
                .updated
                .is_some_and(|updated| updated.elapsed() >= LEASE)
        {
            let _ = state.restore(false);
        }
    }

    pub(crate) async fn watch(&self, authority: &Authority) -> Result<()> {
        let manager = authority.logind_manager().await?;
        let mut sleep = manager
            .receive_signal("PrepareForSleep")
            .await
            .map_err(unavailable)?;
        let mut lid = manager.receive_property_changed::<bool>("LidClosed").await;
        {
            let mut state = self.state.lock().map_err(unavailable)?;
            let _ = state.restore(true);
            state.paused = false;
        }
        loop {
            let next_expiry = {
                let state = self.state.lock().map_err(unavailable)?;
                state
                    .updated
                    .map(|updated| updated + LEASE)
                    .or_else(|| state.dirty.then(|| Instant::now() + Duration::from_secs(1)))
            };
            let expiry = async {
                if let Some(deadline) = next_expiry {
                    tokio::time::sleep_until(deadline.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = expiry => self.expire(),
                () = self.renewed.notified() => {}
                signal = sleep.next() => {
                    let Some(signal) = signal else { break };
                    let Ok(starting) = signal.body().deserialize::<bool>() else { continue };
                    let mut state = self.state.lock().map_err(unavailable)?;
                    state.paused = starting;
                    let _ = state.restore(false);
                }
                event = lid.next() => {
                    let Some(event) = event else { break };
                    if tokio::time::timeout(Duration::from_secs(1), event.get()).await.ok().and_then(std::result::Result::ok) == Some(true) {
                        let _ = self.state.lock().map_err(unavailable)?.restore(false);
                    }
                }
            }
        }
        Err(unavailable(()))
    }

    async fn apply(&self, authority: &Authority, call: Call) -> Result<Reply> {
        let request = parse(call.body.as_deref().unwrap_or_default())?;
        let _permit = self
            .request
            .try_acquire()
            .map_err(|_| Error("service-busy".into()))?;
        let (generation, need_inhibitor) = {
            let state = self.state.lock().map_err(unavailable)?;
            require(!state.stopped, "light-bar-unavailable")?;
            if matches!(request, Request::Frame(_)) {
                if state.paused {
                    return Ok(json!({"status":"paused"}).into());
                }
                require(
                    state
                        .updated
                        .is_none_or(|updated| updated.elapsed() >= MIN_FRAME_INTERVAL),
                    "service-busy",
                )?;
            }
            (state.generation, state.inhibit.is_none())
        };
        let grant = authority
            .authorize(&call.sender, ACTION, false, call.arrived, 4_000)
            .await?;
        let Request::Frame(frame) = request else {
            self.state.lock().map_err(unavailable)?.restore(false)?;
            return Ok(json!({"status":"applied"}).into());
        };

        let manager = authority.logind_manager().await?;
        let delay = tokio::time::timeout(Duration::from_secs(2), async {
            let inhibit = if need_inhibitor {
                Some(
                    manager
                        .call::<_, _, OwnedFd>(
                            "Inhibit",
                            &(
                                "sleep",
                                "enzimOS light bar",
                                "Restore the light bar before sleep",
                                "delay",
                            ),
                        )
                        .await
                        .map_err(unavailable)?,
                )
            } else {
                None
            };
            let closed = authority.logind_manager_property("LidClosed").await?;
            let sleeping = authority
                .logind_manager_property("PreparingForSleep")
                .await?;
            Ok::<_, Error>((inhibit, closed || sleeping))
        })
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        authority.recheck(&grant).await?;
        let mut state = self.state.lock().map_err(unavailable)?;
        require(!state.stopped, "light-bar-unavailable")?;
        if state.generation != generation || state.paused || delay.1 {
            if delay.1 {
                state.restore(false)?;
            }
            return Ok(json!({"status":"paused"}).into());
        }
        let new_lease = state.updated.is_none();
        let result = state.apply(frame, delay.0);
        if new_lease {
            self.renewed.notify_one();
        }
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

    #[test]
    fn only_a_supported_bar_accepts_a_bounded_frame_and_releases_white() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path();
        for (name, value) in [
            ("sys_vendor", "Google\n"),
            ("board_name", "Lapis\n"),
            ("num_segments", "4\n"),
            ("userspace_control", "0\n"),
            ("brightness", "255\n"),
            ("led_rgb", ""),
        ] {
            fs::write(path.join(name), value).unwrap();
        }
        assert!(supported(path, path));
        fs::write(path.join("board_name"), "Nami\n").unwrap();
        assert!(!supported(path, path));

        let mut state = State {
            ec: path.into(),
            frame: None,
            dirty: false,
            updated: None,
            inhibit: None,
            paused: false,
            stopped: false,
            generation: 0,
        };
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
        state.apply(frame, None).unwrap();
        let read = |name| fs::read_to_string(path.join(name)).unwrap();
        assert_eq!(read("led_rgb"), "0 255 0 0 1 0 255 0 2 0 0 255 3 0 0 0\n");
        assert_eq!(read("brightness"), "64\n");
        assert_eq!(read("userspace_control"), "1\n");
        state.restore(false).unwrap();
        assert_eq!(
            read("led_rgb"),
            "0 255 255 255 1 255 255 255 2 255 255 255 3 255 255 255\n"
        );
        assert_eq!(read("brightness"), "255\n");
        assert_eq!(read("userspace_control"), "0\n");
    }
}
