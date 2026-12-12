#!/usr/bin/env python3
"""Interrupt one live update in a disposable upgrade-matrix overlay."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import time

LEDGER = Path("/var/lib/enzimos-control/live-update-v1/transaction.json")
GATE = "/usr/lib/enzimos-native/enzimos-live-gate"
PHASES = ("intent", "snapshot-verified", "boot-ready", "boot-selected",
          "commit-entered", "packages-observed", "live-boot-ready", "applied")


def receipt():
    try:
        return json.loads(LEDGER.read_bytes())
    except FileNotFoundError:
        return {}


def stop_publisher(pid, row):
    # The package owner waits for a separate, pinned publisher. Killing
    # only the owner can let that publisher finish before the reset.
    children = Path(f"/proc/{pid}/task/{pid}/children")
    for child in children.read_text().split():
        fd = os.pidfd_open(int(child))
        argv = Path(f"/proc/{child}/cmdline").read_bytes().split(b"\0")
        if argv[:2] != [os.fsencode(GATE), b"complete"]:
            os.close(fd)
            continue
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        try:
            if receipt() != row:
                raise SystemExit("phase advanced before publisher stopped")
            return fd
        except BaseException:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
            raise
    raise SystemExit("no live publisher")


def interrupt(args, boot):
    publisher = None
    if args.resume:
        # Replay an existing receipt from a different boot. Stop the gate
        # while it owns the package lock and before it completes the receipt.
        old = receipt()
        if old.get("phase") != args.phase or old.get("boot_id") == boot:
            raise SystemExit("missing interrupted receipt")
        child = subprocess.Popen([GATE, "resume-at-boot"])
        lock = Path("/var/lib/pacman/db.lck")
        while child.poll() is None:
            try:
                owned = lock.samefile(lock.with_name(".enzimos-reconcile"))
            except FileNotFoundError:
                owned = False
            if owned:
                child.send_signal(signal.SIGSTOP)
                break
            time.sleep(.005)
        else:
            raise SystemExit("missed resume")
        if receipt() != old:
            child.send_signal(signal.SIGCONT)
            raise SystemExit("receipt changed before interruption")
        if args.action == "kill":
            child.kill()
            child.wait()
    else:
        # Wake on atomic replacement even for short-lived phase receipts.
        libc = ctypes.CDLL(None, use_errno=True)
        changes = libc.inotify_init1(os.O_CLOEXEC)
        moved_to, close_write = 0x80, 0x08
        if changes < 0 or libc.inotify_add_watch(
                changes, os.fsencode(LEDGER.parent), moved_to | close_write) < 0:
            raise OSError(ctypes.get_errno(), "cannot watch live receipts")
        previous = receipt().get("id")
        deadline = time.monotonic() + 12 * 3600
        postwrite = args.phase in ("packages-observed", "live-boot-ready")
        while time.monotonic() < deadline:
            row = receipt()
            if (row.get("boot_id") == boot and row.get("id") != previous
                    and row.get("phase") == args.phase):
                break
            if select.select([changes], [], [], 5)[0]:
                os.read(changes, 65536)
        else:
            raise SystemExit("phase not observed")
        if args.action == "kill" or postwrite:
            pid = row["pid"]
            if pid <= 1:
                raise SystemExit("invalid package owner")
            fd = os.pidfd_open(pid)
            if not any(p.resolve(strict=False) == Path("/var/lib/pacman/db.lck")
                       for p in Path(f"/proc/{pid}/fd").glob("*")):
                raise SystemExit("package owner no longer owns lock")
            if receipt() != row:
                raise SystemExit("phase advanced")
            if postwrite:
                publisher = stop_publisher(pid, row)
            if args.action == "kill":
                if publisher is not None:
                    signal.pidfd_send_signal(publisher, signal.SIGKILL)
                signal.pidfd_send_signal(fd, signal.SIGKILL)
    print(args.action, args.phase, receipt().get("phase"), flush=True)
    if args.action != "power-cut":
        os.sync()
    if args.action in ("cut", "power-cut"):
        try:
            Path("/proc/sysrq-trigger").write_text("b")
        finally:
            if args.resume:
                child.send_signal(signal.SIGCONT)
            if publisher is not None:
                signal.pidfd_send_signal(publisher, signal.SIGCONT)
    else:
        subprocess.run(["systemctl", "reboot"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("kill", "cut", "power-cut"),
                        help="kill and reboot, synced reset, or immediate unsynced reset")
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--disposable-boot", required=True)
    options = parser.parse_args()
    current = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if (options.disposable_boot != current or os.geteuid() != 0
            or subprocess.run(["systemd-detect-virt", "--vm"]).returncode):
        raise SystemExit("requires a disposable virtual guest and its current boot ID")
    interrupt(options, current)
