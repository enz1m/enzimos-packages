//! systemd's password questions, and the disk they are about.
use crate::Result;
use serde_json::Value;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) struct Question {
    file: PathBuf,
    socket: PathBuf,
    process: Option<u32>,
    not_after: u64,
    pub(crate) message: String,
    pub(crate) accept_cached: bool,
}

impl Question {
    pub(crate) fn read(file: &Path) -> Result<Self> {
        let text = std::fs::read(file)?;
        let text = String::from_utf8_lossy(&text);
        let field = |name: &str| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value)
        };
        Ok(Self {
            file: file.to_owned(),
            socket: field("Socket").ok_or("a question without a socket")?.into(),
            process: field("PID").and_then(|value| value.parse().ok()),
            not_after: field("NotAfter")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            message: field("Message").unwrap_or("Password:").to_owned(),
            accept_cached: field("AcceptCached") == Some("1"),
        })
    }

    /// Whether somebody still waits for the answer.
    pub(crate) fn open(&self) -> bool {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let now = now.tv_sec.unsigned_abs() * 1_000_000 + now.tv_nsec.unsigned_abs() / 1000;
        self.file.exists()
            && (self.not_after == 0 || now <= self.not_after)
            && self
                .process
                .is_none_or(|process| Path::new("/proc").join(process.to_string()).exists())
    }

    /// The disk that `systemd-cryptsetup attach NAME DISK …` asks about.
    pub(crate) fn disk(&self) -> Option<PathBuf> {
        let process = Path::new("/proc").join(self.process?.to_string());
        let words = std::fs::read(process.join("cmdline")).ok()?;
        let mut words = words.split(|byte| *byte == 0);
        let program = std::str::from_utf8(words.next()?).ok()?;
        let attach = program.ends_with("systemd-cryptsetup") && words.next()? == b"attach";
        let disk = words.nth(1).filter(|_| attach)?;
        Some(std::str::from_utf8(disk).ok()?.into())
    }

    pub(crate) fn is_pin(&self) -> bool {
        self.message.contains("PIN")
    }

    pub(crate) fn reply(&self, answers: &[Zeroizing<String>]) -> Result<()> {
        let size = answers.iter().map(|answer| answer.len() + 1).sum::<usize>();
        let mut packet = Zeroizing::new(Vec::with_capacity(size + 1));
        packet.push(b'+');
        for answer in answers {
            packet.extend_from_slice(answer.as_bytes());
            packet.push(0);
        }
        self.send(&packet)
    }

    pub(crate) fn cancel(&self) -> Result<()> {
        self.send(b"-")
    }

    fn send(&self, packet: &[u8]) -> Result<()> {
        UnixDatagram::unbound()?.send_to(packet, &self.socket)?;
        Ok(())
    }
}

/// The description of the keys in a LUKS2 header. It holds no secret.
pub(crate) fn luks_header(disk: &Path) -> Result<Value> {
    const START: u64 = 4096;
    const LARGEST: u64 = 4 * 1024 * 1024;
    let mut disk = std::fs::File::open(disk)?;
    let mut start = [0; 16];
    disk.read_exact(&mut start)?;
    if start[..8] != *b"LUKS\xba\xbe\0\x02" {
        return Err("not a LUKS2 disk".into());
    }
    let size = u64::from_be_bytes(start[8..].try_into()?);
    disk.seek(SeekFrom::Start(START))?;
    let mut text = Vec::new();
    disk.take(size.saturating_sub(START).min(LARGEST))
        .read_to_end(&mut text)?;
    let text = text.split(|byte| *byte == 0).next().unwrap_or_default();
    Ok(serde_json::from_slice(text)?)
}
