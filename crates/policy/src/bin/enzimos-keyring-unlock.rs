// SPDX-License-Identifier: MIT
//! Protect the oo7 login collection key with this machine's TPM.

use enzimos_platform::{
    Error, Result, fd_packet::Packet, process_identity::effective_uid, require,
};
use enzimos_policy::keyring_unlock::{BUSY, Environment, KEY_SIZE, Sealed};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::time::Duration;
use zeroize::Zeroizing;

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let euid = effective_uid();
    let cleanup = Environment::cleanup();
    if args == ["revoke-peer"] {
        require(euid == 0, "root-required")?;
        let uid = peer_uid(libc::STDIN_FILENO)?;
        require(uid != 0, "account-unavailable")?;
        cleanup.retire_for_rekey(uid, IO)?;
        let mut socket = revocation_socket()?;
        socket.write_all(b"y")?;
        return Ok(());
    }
    if args == ["prune"] {
        require(euid == 0, "root-required")?;
        let _transaction = match cleanup.wait_for_transaction(IO) {
            // The timer and the next boot repeat this cleanup.
            Err(error) if error.0 == BUSY => return Ok(()),
            result => result?,
        };
        return cleanup.prune();
    }
    let [action, flag, uid] = args.as_slice() else {
        return Err(Error("usage".into()));
    };
    require(flag == "--uid", "usage")?;
    let action = action.as_str();
    let uid: u32 = uid.parse().map_err(|_| Error("usage".into()))?;
    require(uid != 0, "usage")?;
    if action == "status" {
        require(euid == 0 || euid == uid, "account-mismatch")?;
        let environment = Environment::system().unwrap_or(cleanup);
        return report(&environment.status(uid).to_string());
    }
    require(euid == 0, "root-required")?;
    if action == "disable" || action == "forget" {
        let _transaction = cleanup.wait_for_transaction(IO)?;
        return if action == "disable" {
            cleanup.revoke(uid)
        } else {
            cleanup.forget(uid)
        };
    }
    let environment = Environment::system()?;
    match action {
        "enroll" | "deliver" => {
            let account = environment.account(uid)?;
            let mut input = Zeroizing::new(Vec::new());
            std::io::stdin().take(5300).read_to_end(&mut input)?;
            let (verifier, home, password) = login_input(&input)?;
            require(
                verifier == account.verifier && home == account.home,
                "account-changed",
            )?;
            require(
                (action == "deliver" && password.is_empty())
                    || (action == "enroll" && (1..=1024).contains(&password.len())),
                "credential-size",
            )?;
            require(
                environment.status(uid)["supported"] == true,
                "backend-unavailable",
            )?;
            let socket = connect_daemon(uid)?;
            let ready = socket.receive(1, 0, IO)?;
            require(
                ready.sender.uid == uid && ready.body == b"r",
                "wrong-receiver",
            )?;
            verify_receiver(uid, ready.sender.pid)?;
            // Readiness reserves the daemon mutation guard. Rekey takes that
            // guard before requesting this same root transaction.
            let transaction = environment.transaction()?;
            require(environment.account(uid)? == account, "account-changed")?;
            if action == "enroll" {
                let mut request = Zeroizing::new(vec![b'E']);
                request.extend_from_slice(password);
                socket.send(&request, &[], IO)?;
                let mut reply = socket.receive(KEY_SIZE, 0, IO)?;
                let key = Zeroizing::new(std::mem::take(&mut reply.body));
                require(
                    reply.sender.uid == uid && key.len() == KEY_SIZE,
                    "credential-rejected",
                )?;
                let result = environment.seal(&account, &key, || {
                    require(environment.account(uid)? == account, "account-changed")
                })?;
                return report(match result {
                    Sealed::Created => "created",
                    Sealed::Current => "current",
                    Sealed::Skipped => "skipped",
                });
            }
            let key = environment.unseal(&account)?;
            require(environment.account(uid)? == account, "account-changed")?;
            let mut request = Zeroizing::new(vec![b'D']);
            request.extend_from_slice(&key);
            // The daemon keeps this same open description through application of the key.
            // Even helper timeout or death cannot let completed opt-out overtake an accepted grant.
            socket.send(&request, &[transaction.as_file().as_fd()], IO)?;
            let reply = socket.receive(1, 0, IO)?;
            require(reply.sender.uid == uid, "wrong-receiver")?;
            if reply.body == b"n" {
                environment.forget(uid)?;
            }
            require(reply.body == b"y", "credential-rejected")
        }
        "check" => {
            // Automatic login skips sign-in only when this boot can release the credential.
            let _transaction = environment.transaction()?;
            let account = environment.account(uid)?;
            environment.unseal(&account)?;
            report("sealed")
        }
        "enable" => {
            let _transaction = environment.transaction()?;
            let account = environment.account(uid)?;
            require(
                environment.status(uid)["supported"] == true,
                "backend-unavailable",
            )?;
            environment.set_enabled(&account, true)
        }
        _ => Err(Error("usage".into())),
    }
}

fn login_input(input: &[u8]) -> Result<(&str, &str, &[u8])> {
    let mut fields = input.splitn(3, |byte| *byte == 0);
    let [Some(verifier), Some(home), Some(password)] =
        [fields.next(), fields.next(), fields.next()]
    else {
        return Err(Error("credential-shape".into()));
    };
    Ok((
        std::str::from_utf8(verifier).map_err(|_| Error("invalid verifier".into()))?,
        std::str::from_utf8(home).map_err(|_| Error("invalid home".into()))?,
        password,
    ))
}

const IO: Duration = Duration::from_secs(8);

// systemd owns both the socket pathname and the listening descriptor. Only the
// protected executable can inherit the receiving descriptor from the manager.
#[allow(unsafe_code, reason = "Open and authenticate the systemd Unix socket.")]
fn connect_daemon(uid: u32) -> Result<Packet> {
    use std::os::unix::fs::MetadataExt;
    require(
        matches!(
            std::fs::read_to_string("/proc/sys/fs/suid_dumpable")?.trim(),
            "0" | "2"
        ),
        "startup-tracing-protection-unavailable",
    )?;
    let path = format!("/run/enzimos-oo7/credential/{uid}");
    let metadata = std::fs::symlink_metadata(&path)?;
    require(
        metadata.uid() == 0 && metadata.mode() & 0o777 == 0o600,
        "untrusted-keyring-socket",
    )?;
    // SAFETY: socket returns a new file descriptor exclusive to the caller.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let enabled: libc::c_int = 1;
    // SAFETY: the live descriptor and integer buffer remain valid for the call.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&raw const enabled).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: sockaddr_un has a plain zero-initialized C layout.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    for (target, byte) in address.sun_path.iter_mut().zip(path.bytes()) {
        *target = byte as _;
    }
    // SAFETY: address lives through the system call and is NUL-terminated.
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const address).cast(),
            std::mem::size_of_val(&address) as _,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let packet = Packet::from_file(File::from(fd))?;
    let peer = packet.peer_credentials()?;
    require(peer.uid == 0 && peer.pid == 1, "untrusted-keyring-listener")?;
    Ok(packet)
}

fn verify_receiver(uid: u32, pid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let protected =
        std::fs::symlink_metadata(format!("/run/enzimos-oo7/program/{uid}/oo7-daemon"))?;
    let executable = std::fs::metadata(format!("/proc/{pid}/exe"))?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    require(
        protected.is_file()
            && protected.uid() == 0
            && protected.mode() & 0o7777 == 0o111
            && protected.dev() == executable.dev()
            && protected.ino() == executable.ino()
            && status.lines().any(|line| {
                line.strip_prefix("TracerPid:")
                    .is_some_and(|pid| pid.trim() == "0")
            }),
        "untrusted-keyring-receiver",
    )
}

#[allow(
    unsafe_code,
    reason = "Duplicate the systemd connection without taking stdin ownership."
)]
fn revocation_socket() -> Result<std::os::unix::net::UnixStream> {
    // SAFETY: fcntl duplicates a live descriptor or reports an error.
    let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) })
}

#[allow(
    unsafe_code,
    reason = "Read the kernel-authenticated Unix socket peer identity."
)]
fn peer_uid(socket: std::os::fd::RawFd) -> Result<u32> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes at most length bytes into the ucred buffer.
    let result = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    require(
        result == 0 && length as usize == std::mem::size_of::<libc::ucred>(),
        "invalid-revocation-peer",
    )?;
    // SAFETY: getsockopt succeeded and reported that it filled the entire structure.
    Ok(unsafe { credentials.assume_init() }.uid)
}

fn report(text: &str) -> Result<()> {
    writeln!(std::io::stdout().lock(), "{text}")?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.0 == "usage" => {
            eprintln!(
                "usage: enzimos-keyring-unlock enroll|deliver --uid UID | forget|enable|disable|check|status --uid UID | prune"
            );
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("enzimos-keyring-unlock: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::net::UnixStream};

    #[test]
    fn revocation_accepts_only_a_kernel_identified_peer() {
        let (socket, _peer) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(socket.as_raw_fd()).unwrap(), effective_uid());
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(peer_uid(file.as_raw_fd()).is_err());
    }
}
