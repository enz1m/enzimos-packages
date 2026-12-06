#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the built pacman-key script with isolated authority state."""
from pathlib import Path
import subprocess
import sys
import tempfile


source = Path(sys.argv[1]).read_text()
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    ring = root / 'gnupg'
    ring.mkdir(mode=0o700)
    for name in ('pubring.gpg', 'trustdb.gpg'):
        (ring / name).touch(mode=0o600)
    config = ring / 'gpg.conf'
    config.write_text('trust-model direct\n')
    marker = root / 'live-update-mode'
    marker.write_text('qualification-v1\n')
    lock = root / 'db.lck'
    lock.touch()
    executable = root / 'pacman-key'
    executable.write_text(
        source.replace('/etc/pacman.d/gnupg', str(ring))
        .replace('/var/lib/enzimos-control/live-update-mode', str(marker))
        .replace('/var/lib/pacman/db.lck', str(lock))
    )

    def populate(*options):
        return subprocess.run(
            ['bash', str(executable), '--gpgdir', str(ring), '--populate', *options],
            text=True, capture_output=True, timeout=15,
        )

    deferred = populate('archlinux')
    assert deferred.returncode == 0, deferred.stderr
    assert 'managed package authority handles' in deferred.stdout
    assert not (ring / 'private-keys-v1.d').exists()
    assert populate('archlinux', 'other').returncode != 0
    assert populate('--populate-from', str(root), 'archlinux').returncode != 0
    config.write_text('trust-model pgp\n')
    assert populate('archlinux').returncode != 0
    config.write_text('trust-model direct\n')
    lock.unlink()
    assert populate('archlinux').returncode != 0
    lock.touch()
    marker.unlink()
    assert populate('archlinux').returncode != 0
