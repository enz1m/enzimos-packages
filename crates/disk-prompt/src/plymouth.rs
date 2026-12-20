//! The part of Plymouth's boot protocol that systemd's password agent speaks.
use crate::{Result, question::Question};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::{Read as _, Write as _};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixStream};
use zeroize::Zeroizing;

const NO_ANSWER: u8 = 5;
const ANSWER: u8 = 2;
const ANSWERS: u8 = 9;
/// The most that Plymouth may answer.
const ANSWER_SIZE: usize = 8 * 1024;

fn connect() -> Result<UnixStream> {
    let address = SocketAddr::from_abstract_name("/org/freedesktop/plymouthd")?;
    Ok(UnixStream::connect_addr(&address)?)
}

fn packet(command: u8, text: &str) -> Result<Vec<u8>> {
    let length = u8::try_from(text.len() + 1)?;
    let mut packet = vec![command, 2, length];
    packet.extend_from_slice(text.as_bytes());
    packet.push(0);
    Ok(packet)
}

/// Hands `text` to the start screen's theme.
pub(crate) fn tell(text: &str) -> Result<()> {
    let mut plymouth = connect()?;
    plymouth.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    plymouth.write_all(&packet(b'M', text)?)?;
    let _ = plymouth.read(&mut [0])?;
    Ok(())
}

/// Shows `question` and waits for what the person types. `None` when the question went away. With
/// `remembered`, what was typed for another disk is tried first.
pub(crate) fn ask(question: &Question, remembered: bool) -> Result<Option<Vec<Zeroizing<String>>>> {
    let mut plymouth = connect()?;
    // Plymouth measures the text in one byte.
    let mut message = question.message.clone();
    while message.len() > 250 {
        message.pop();
    }
    let ask = packet(b'*', &message)?;
    let mut cached = remembered;
    if cached {
        plymouth.write_all(b"c\0")?;
    } else {
        plymouth.write_all(&ask)?;
    }
    let mut answer = Zeroizing::new([0u8; ANSWER_SIZE]);
    let mut length = 0;
    loop {
        // Looks now and then whether something else answered the question.
        let wait = Timespec {
            tv_sec: 0,
            tv_nsec: 200_000_000,
        };
        if poll(&mut [PollFd::new(&plymouth, PollFlags::IN)], Some(&wait))? == 0 {
            if question.open() {
                continue;
            }
            return Ok(None);
        }
        let read = plymouth.read(&mut answer[length..])?;
        if read == 0 {
            return Err("Plymouth closed the question".into());
        }
        length += read;
        match answer[0] {
            NO_ANSWER if cached => {
                cached = false;
                length = 0;
                plymouth.write_all(&ask)?;
            }
            NO_ANSWER => return Err("Plymouth can't ask".into()),
            ANSWER | ANSWERS if length < 5 => {}
            ANSWER | ANSWERS => {
                let size = u32::from_le_bytes([answer[1], answer[2], answer[3], answer[4]]);
                let size = usize::try_from(size)?;
                if size + 5 > ANSWER_SIZE {
                    return Err("the answer is too long".into());
                }
                if length - 5 < size {
                    continue;
                }
                let texts = texts(&answer[5..5 + size])?;
                // Ctrl+C arrives as its control character. An empty answer would use up a try.
                if texts
                    .iter()
                    .all(|text| matches!(text.as_str(), "" | "\x03"))
                {
                    cached = false;
                    length = 0;
                    plymouth = connect()?;
                    plymouth.write_all(&ask)?;
                    continue;
                }
                return Ok(Some(texts));
            }
            _ => return Err("Plymouth answered something else".into()),
        }
    }
}

fn texts(answer: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    answer
        .strip_suffix(&[0])
        .unwrap_or(answer)
        .split(|byte| *byte == 0)
        .map(|text| {
            let text = text.rsplit(|byte| *byte == b'\t').next().unwrap_or(text);
            Ok(Zeroizing::new(std::str::from_utf8(text)?.to_owned()))
        })
        .collect()
}
