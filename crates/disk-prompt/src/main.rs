// SPDX-License-Identifier: MIT
//! Passes the start screen's disk questions on to Plymouth and its answers back, like systemd's own
//! password agent, and lets a recovery key be typed at any of them.
//!
//! On the start screen Tab switches between the normal field and the recovery key's fields, so an
//! answer is what follows the last tab. The LUKS2 token asks for its PIN before systemd asks for a
//! passphrase or recovery key. A key typed at the PIN question is therefore held in memory, the PIN
//! questions are cancelled, and the key answers the question after them.
//!
//! If this agent fails in any way, systemd's agent takes its place.
mod plymouth;
mod question;

use enzimos_recovery_key as recovery_key;
use question::Question;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::inotify;
use std::collections::HashSet;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Command;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const QUESTIONS: &str = "/run/systemd/ask-password";
/// The argument of the process that does the work.
const WORKER: &str = "--worker";
/// The disk has at most two PIN questions before the one for a passphrase or recovery key.
const CANCELLED_PINS: u8 = 4;
/// How often in a row a question may fail to be asked before systemd's agent takes over.
const FAILURES: u8 = 10;

fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|first| first == WORKER)
    {
        if let Err(error) = work() {
            eprintln!("disk prompt: {error}");
            std::process::exit(1);
        }
        return;
    }
    let ended = std::env::current_exe().and_then(|program| {
        let mut worker = Command::new(program);
        worker.arg(WORKER).status()
    });
    if ended.is_ok_and(|status| status.success()) {
        return;
    }
    // systemd's agent passes tabs on, so the start screen must not switch to the key's fields.
    let _ = plymouth::tell("recovery:none");
    let error = Command::new("/usr/bin/systemd-tty-ask-password-agent")
        .args(["--watch", "--plymouth"])
        .exec();
    eprintln!("disk prompt: {error}");
    std::process::exit(1);
}

/// Keeps typed secrets out of swap, crash dumps and other processes' reach.
fn protect_memory() -> Result<()> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, Signal, set_dumpable_behavior,
        set_parent_process_death_signal, setrlimit,
    };
    set_parent_process_death_signal(Some(Signal::TERM))?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE)?;
    Ok(())
}

fn work() -> Result<()> {
    protect_memory()?;
    let watch = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?;
    let changes = inotify::WatchFlags::CLOSE_WRITE | inotify::WatchFlags::MOVED_TO;
    std::fs::create_dir_all(QUESTIONS)?;
    inotify::add_watch(&watch, QUESTIONS, changes)?;
    let mut asked = HashSet::new();
    let mut disks = HashSet::new();
    let mut held = Held::default();
    let mut failures = 0;
    loop {
        let mut names: Vec<_> = std::fs::read_dir(QUESTIONS)?
            .filter_map(|entry| Some(entry.ok()?.file_name()))
            .filter(|name| name.as_encoded_bytes().starts_with(b"ask."))
            .collect();
        names.sort();
        asked.retain(|name| names.contains(name));
        let next = names.into_iter().find(|name| !asked.contains(name));
        let Some(name) = next else {
            let mut ready = [PollFd::new(&watch, PollFlags::IN)];
            // A held key waits only for the question that follows a cancelled one.
            let wait = held.key.is_some().then_some(Timespec {
                tv_sec: 30,
                tv_nsec: 0,
            });
            if poll(&mut ready, wait.as_ref())? == 0 {
                held.drop_and_tell();
            }
            let mut events = [0; 4096];
            while rustix::io::read(&watch, &mut events).is_ok() {}
            continue;
        };
        let file = Path::new(QUESTIONS).join(&name);
        let result = match Question::read(&file) {
            Ok(question) => held
                .answer(&question, |question| {
                    announce_recovery_key(question);
                    // What was typed earlier may open another disk with the same passphrase. For
                    // the same disk it was wrong, and wrong PINs lock the TPM.
                    let new = disks.insert(question.disk());
                    let remembered = new && question.accept_cached && !question.is_pin();
                    plymouth::ask(question, remembered)
                })
                .map_err(|error| (error, question.open())),
            Err(error) => Err((error, file.exists())),
        };
        // A question that went away must not keep others from being asked.
        if let Err((error, true)) = result {
            eprintln!("disk prompt: {error}");
            failures += 1;
            if failures == FAILURES {
                return Err("giving up".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }
        failures = 0;
        asked.insert(name);
    }
}

/// A recovery key typed at a PIN question.
#[derive(Default)]
struct Held {
    key: Option<Zeroizing<String>>,
    cancelled: u8,
}

impl Held {
    fn answer(
        &mut self,
        question: &Question,
        ask: impl FnOnce(&Question) -> Result<Option<Vec<Zeroizing<String>>>>,
    ) -> Result<()> {
        if !question.open() {
            return Ok(());
        }
        if !question.is_pin() {
            self.cancelled = 0;
            if let Some(typed) = self.key.take() {
                return question.reply(&tries(&typed));
            }
        } else if self.key.is_some() {
            if self.cancelled < CANCELLED_PINS {
                self.cancelled += 1;
                return question.cancel();
            }
            self.drop_and_tell();
        }
        let Some(answers) = ask(question)? else {
            return Ok(());
        };
        if question.is_pin()
            && let Some(key) = answers
                .iter()
                .find(|typed| recovery_key::written(typed).is_some())
        {
            self.key = Some(key.clone());
            self.cancelled = 1;
            return question.cancel();
        }
        let all: Vec<_> = answers.iter().flat_map(|typed| tries(typed)).collect();
        question.reply(&all)
    }

    fn drop_and_tell(&mut self) {
        self.cancelled = 0;
        if self.key.take().is_some() {
            let _ = plymouth::tell("Enter your recovery key again at the next question");
        }
    }
}

/// What to send for a typed text: the recovery key it may spell, then the text as it was typed.
fn tries(typed: &str) -> Vec<Zeroizing<String>> {
    let mut all = Vec::with_capacity(2);
    all.extend(recovery_key::written(typed).filter(|key| key.as_str() != typed));
    all.push(Zeroizing::new(typed.to_owned()));
    all
}

/// Tells the start screen how the recovery key of the disk in `question` is written. Without a key
/// there is no switch to its fields.
fn announce_recovery_key(question: &Question) {
    let format = question
        .disk()
        .and_then(|disk| question::luks_header(&disk).ok())
        .and_then(|header| recovery_key::format(&header))
        .unwrap_or("none");
    let _ = plymouth::tell(&format!("recovery:{format}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn a_key_typed_at_the_pin_question_answers_the_next_one() {
        let directory = std::env::temp_dir().join(format!("disk-prompt-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("sck");
        let asker = UnixDatagram::bind(&socket).unwrap();
        let ask = |message: &str| {
            let file = directory.join("ask.1");
            let text = format!("[Ask]\nSocket={}\nMessage={message}\n", socket.display());
            std::fs::write(&file, text).unwrap();
            Question::read(&file).unwrap()
        };
        let received = || {
            let mut packet = [0; 200];
            let size = asker.recv(&mut packet).unwrap();
            String::from_utf8(packet[..size].to_vec()).unwrap()
        };
        let key = ["ABCD"; 6].join("-");
        let typed = Zeroizing::new(key.replace('-', "").to_lowercase());
        let mut held = Held::default();
        let pin = ask("Please enter LUKS2 token PIN:");
        held.answer(&pin, |_| Ok(Some(vec![typed.clone()])))
            .unwrap();
        assert_eq!(received(), "-");
        held.answer(&ask("Please enter TPM2 PIN:"), |_| panic!("asked"))
            .unwrap();
        assert_eq!(received(), "-");
        let passphrase = ask("Please enter passphrase or recovery key for disk:");
        held.answer(&passphrase, |_| panic!("asked")).unwrap();
        assert_eq!(received(), format!("+{key}\0{}\0", typed.as_str()));
        held.answer(&pin, |_| Ok(Some(vec![Zeroizing::new("1234".into())])))
            .unwrap();
        assert_eq!(received(), "+1234\0");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
