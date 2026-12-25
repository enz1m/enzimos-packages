// SPDX-License-Identifier: MIT
//! The process that writes restored data into a home folder.
//!
//! Root starts it as the person and hands it nothing but the chosen item's
//! data: no backup password, repository or other descriptor. Root itself never
//! opens a path in the home folder, and treats every reply as display text.
use crate::restore_unpack::{CUT_SHORT, Item, Place, Stage, Time, WRITE_FAILED};
use enzimos_platform::{
    Error, Result, accounts::Account, fd_packet::Packet, home_path, json, memfile,
    process_identity, require,
};
use serde_json::{Value, json as value};
use std::{
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const IMAGE: &str = "/usr/lib/enzimos-native/enzimos-policy";
/// The policy command that runs [`entry`].
pub const COMMAND: &str = "restore-helper";
const REQUEST_LIMIT: usize = 64 * 1024 * 1024;
const REPLY_LIMIT: usize = 32 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(300);
/// How long an ended restore may take to remove what it wrote.
const CLEANUP_LIMIT: Duration = Duration::from_secs(300);
/// The helper ended without saying how the restore went.
pub(crate) const LOST: &str = "restore-helper-lost";
const STOPPED: &str = "restore-stopped";

/// Wait up to `wait` (forever for `None`) for a packet or the peer's end.
#[allow(unsafe_code, reason = "Linux syscall ABI (poll).")]
fn readable(channel: &Packet, wait: Option<Duration>) -> Result<bool> {
    let mut poll = libc::pollfd {
        fd: channel.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let wait = wait.map_or(-1, |wait| {
        i32::try_from(wait.as_millis()).unwrap_or(i32::MAX)
    });
    // SAFETY: `poll` is one writable pollfd and the count is 1.
    match unsafe { libc::poll(&mut poll, 1, wait) } {
        0 => Ok(false),
        n if n > 0 => Ok(true),
        _ => match std::io::Error::last_os_error() {
            e if e.kind() == std::io::ErrorKind::Interrupted => Ok(false),
            e => Err(e.into()),
        },
    }
}
fn send(channel: &Packet, body: &Value) -> Result<()> {
    channel.send(&json::canonical(body)?, &[], Duration::from_secs(30))
}

/// What [`Helper::start`] asks for.
pub(crate) enum Task<'a> {
    /// Restore `item` as `name` in `folder`, both relative to the home folder.
    Restore {
        item: &'a Item,
        folder: &'a [u8],
        name: &'a [u8],
    },
    /// Remove what an interrupted restore left in `folder`.
    Clear { folder: &'a [u8] },
}
impl Task<'_> {
    fn request(&self, home: &str, stage: &str) -> Value {
        match self {
            Self::Restore { item, folder, name } => {
                value!({"do":"restore","home":home,"stage":stage,
                "folder":home_path::encode(folder),"name":home_path::encode(name),
                "item":{"folder":item.folder,"path":home_path::encode(&item.path),"bytes":item.bytes,
                "entries":item.entries,"mode":item.mode,"seconds":item.time.seconds,
                "nanoseconds":item.time.nanoseconds,"left_out":item.left_out}})
            }
            Self::Clear { folder } => value!({"do":"clear","home":home,"stage":stage,
                "folder":home_path::encode(folder)}),
        }
    }
}
/// Root's side of one helper. Dropping it ends the restore: the helper removes
/// everything it wrote unless the item already has its real name.
pub(crate) struct Helper {
    child: Child,
    channel: Option<Packet>,
    uid: u32,
    /// Bytes and entries written so far.
    pub(crate) written: (u64, u64),
}
impl Helper {
    #[allow(
        unsafe_code,
        reason = "Linux syscall ABI (close_range, getrlimit, prctl, setrlimit, setsid)."
    )]
    pub(crate) fn start(
        account: &Account,
        task: &Task<'_>,
        stage: &str,
        data: Option<File>,
    ) -> Result<Self> {
        let request = memfile::sealed(
            COMMAND,
            &json::canonical(&task.request(&account.home, stage))?,
        )?;
        let (channel, theirs) = Packet::pair()?;
        let mut command = Command::new(IMAGE);
        command
            .arg(COMMAND)
            .env_clear()
            .current_dir("/")
            .uid(account.uid)
            .gid(account.gid)
            .stdin(data.map_or_else(Stdio::null, Stdio::from))
            .stdout(Stdio::from(theirs.as_fd().try_clone_to_owned()?))
            .stderr(Stdio::null());
        // SAFETY: The closure only makes system calls that are safe between fork and exec.
        unsafe {
            command.pre_exec(|| {
                let done = |result: libc::c_int| {
                    if result == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                };
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                done(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
                done(libc::setrlimit(
                    libc::RLIMIT_CORE,
                    &libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    },
                ))?;
                // One open folder for each level of the restored one.
                let mut files = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                done(libc::getrlimit(libc::RLIMIT_NOFILE, &mut files))?;
                files.rlim_cur = files.rlim_max.min(4096);
                done(libc::setrlimit(libc::RLIMIT_NOFILE, &files))?;
                done(libc::close_range(
                    3,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
                ))
            });
        }
        let this = Self {
            child: command.spawn()?,
            channel: Some(channel),
            uid: account.uid,
            written: (0, 0),
        };
        this.channel()?
            .send(b"request", &[request.as_fd()], Duration::from_secs(5))?;
        Ok(this)
    }
    fn channel(&self) -> Result<&Packet> {
        self.channel.as_ref().ok_or_else(|| Error(LOST.into()))
    }
    pub(crate) fn tell(&self, word: &str) -> Result<()> {
        self.channel()?
            .send(word.as_bytes(), &[], Duration::from_secs(5))
    }
    /// The next reply that isn't progress, if one arrives within `wait`.
    /// A failure the helper reports is returned as an error.
    pub(crate) fn reply(&mut self, wait: Duration) -> Result<Option<Value>> {
        let deadline = Instant::now() + wait;
        while readable(
            self.channel()?,
            Some(deadline.saturating_duration_since(Instant::now())),
        )? {
            let message = self
                .channel()?
                .receive(REPLY_LIMIT, 0, Duration::from_secs(1))
                .map_err(|_| Error(LOST.into()))?;
            require(
                message.sender.pid == self.child.id() && message.sender.uid == self.uid,
                LOST,
            )?;
            let reply = json::decode(&message.body, REPLY_LIMIT)?;
            if let Some(failure) = reply["failed"].as_str() {
                return Err(Error(crate::diagnostic::bounded(failure)));
            }
            match (reply["bytes"].as_u64(), reply["entries"].as_u64()) {
                (Some(bytes), Some(entries)) => self.written = (bytes, entries),
                _ => return Ok(Some(reply)),
            }
        }
        Ok(None)
    }
    /// End the helper and say whether it left nothing unfinished behind.
    pub(crate) fn finish(mut self) -> bool {
        self.end()
    }
    fn end(&mut self) -> bool {
        self.channel = None;
        let deadline = Instant::now() + CLEANUP_LIMIT;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return false;
                }
            }
        }
    }
}
impl Drop for Helper {
    fn drop(&mut self) {
        self.end();
    }
}

fn text<'a>(request: &'a Value, key: &str) -> Result<&'a str> {
    json::string(&request[key])
}
fn number(request: &Value, key: &str) -> Result<u64> {
    request[key]
        .as_u64()
        .ok_or_else(|| Error("restore request number".into()))
}
fn item(request: &Value) -> Result<Item> {
    Ok(Item {
        folder: json::boolean(&request["folder"])?,
        path: home_path::decode(text(request, "path")?)?,
        bytes: number(request, "bytes")?,
        entries: number(request, "entries")?,
        mode: number(request, "mode")? as u32,
        time: Time {
            seconds: request["seconds"].as_i64().unwrap_or_default(),
            nanoseconds: request["nanoseconds"].as_i64().unwrap_or_default(),
        },
        left_out: request["left_out"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|path| path.as_str().map(str::to_owned))
            .collect(),
    })
}
/// Whether root says `word`; its end of the channel closing means stop.
fn told(channel: &Packet, word: &str) -> bool {
    while let Ok(ready) = readable(channel, None) {
        if ready {
            return channel
                .receive(16, 0, Duration::from_secs(1))
                .is_ok_and(|message| message.sender.uid == 0 && message.body == word.as_bytes());
        }
    }
    false
}
/// Runs until the item has its real name or nothing of it is left. An error
/// means that something was left behind.
fn restore(channel: &Packet, request: &Value, place: &Place) -> Result<()> {
    let item = item(&request["item"])?;
    let name = home_path::decode(text(request, "name")?)?;
    let placed = place
        .require_space(&item)
        .and_then(|()| place.free_name(&name, item.folder))
        .and_then(|name| {
            send(
                channel,
                &value!({"folder":home_path::encode(&place.folder),"name":home_path::encode(&name)}),
            )
        });
    if let Err(error) = placed {
        return send(channel, &value!({"failed":error.0}));
    }
    if !told(channel, "go") {
        return Ok(());
    }
    let stage = match Stage::create(place, text(request, "stage")?) {
        Ok(stage) => stage,
        Err(error) => return send(channel, &value!({"failed":error.0})),
    };
    let mut sent = Instant::now();
    let restored = stage
        .unpack(&item, &mut data(), &mut |bytes, entries| {
            if sent.elapsed() < PROGRESS_INTERVAL {
                return Ok(());
            }
            sent = Instant::now();
            send(channel, &value!({"bytes":bytes,"entries":entries}))
        })
        .and_then(|()| stage.settle())
        .and_then(|()| {
            send(
                channel,
                &value!({"bytes":item.bytes,"entries":item.entries}),
            )?;
            send(channel, &value!({"unpacked":true}))?;
            require(told(channel, "commit"), STOPPED)?;
            stage.publish(&item, &name)
        });
    match restored {
        Ok(name) => {
            // The item is restored even if nobody listens any more.
            let _ = send(channel, &value!({"done":home_path::encode(&name)}));
        }
        Err(error) => {
            let discarded = stage.discard();
            let reason = match &discarded {
                Ok(()) => error.0,
                Err(left) => format!("{}; not removed: {}", error.0, left.0),
            };
            let _ = send(channel, &value!({"failed":reason}));
            return discarded;
        }
    }
    Ok(())
}
#[allow(unsafe_code, reason = "Adopts the descriptors root passed.")]
fn data() -> File {
    // SAFETY: Standard input is the data pipe, and nothing else here reads it.
    unsafe { File::from_raw_fd(0) }
}
#[allow(unsafe_code, reason = "Adopts the descriptors root passed.")]
fn run() -> Result<()> {
    require(
        process_identity::effective_uid() != 0 && process_identity::real_uid() != 0,
        "the restore helper runs as a person",
    )?;
    // SAFETY: Standard output is root's channel, and nothing else here writes to it.
    let channel = Packet::from_file(unsafe { File::from(OwnedFd::from_raw_fd(1)) })?;
    let message = channel.receive(16, 1, Duration::from_secs(30))?;
    require(
        message.sender.uid == 0,
        "restore request from root required",
    )?;
    let request = message
        .files
        .into_iter()
        .next()
        .ok_or_else(|| Error("restore request required".into()))?;
    let request = json::decode(
        &memfile::read_sealed(&File::from(request), REQUEST_LIMIT, 0)?,
        REQUEST_LIMIT,
    )?;
    let home = Path::new(text(&request, "home")?);
    let folder = home_path::decode(text(&request, "folder")?)?;
    let place = std::fs::metadata(home)
        .map_err(|e| Error(format!("{WRITE_FAILED}: {e}")))
        .and_then(|m| {
            require(
                m.is_dir() && m.uid() == process_identity::effective_uid(),
                WRITE_FAILED,
            )
        })
        .and_then(|()| Place::find(home, &folder));
    let place = match place {
        Ok(place) => place,
        Err(error) => {
            send(&channel, &value!({"failed":error.0}))?;
            return Err(error);
        }
    };
    if request["do"] == "clear" {
        return place.clear(text(&request, "stage")?);
    }
    restore(&channel, &request, &place)
}
/// The helper process: exit status 0 means that nothing unfinished is left.
pub fn entry() -> i32 {
    i32::from(run().is_err())
}
/// Whether an error only says that the data ended too early.
pub(crate) fn cut_short(error: &Error) -> bool {
    error.0.starts_with(CUT_SHORT)
}
