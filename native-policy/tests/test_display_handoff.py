# SPDX-License-Identifier: MIT
import subprocess
import unittest
from pathlib import Path


class DisplayHandoff(unittest.TestCase):
    def check_handoff(self, failed, running):
        helper = (Path(__file__).resolve().parents[2] / "desktop-integration/root"
                  / "usr/lib/enzimos-desktop/plymouth-boot-handoff")
        script = helper.read_text().replace("plymouth=/usr/bin/plymouth", "plymouth=mock")
        stubs = """
mock() {
    echo "$*"
    if [[ $1 == --ping ]]; then return "$PING"; fi
}
systemctl() {
    echo "$*"
    return "$FAILED"
}
"""
        result = subprocess.run(["bash", "-c", stubs + script, "handoff", "--check"],
                                env={"PING": str(int(not running)), "FAILED": str(int(not failed))},
                                capture_output=True, check=True, text=True)
        return result.stdout.splitlines()

    def test_release_after_failed_quit(self):
        self.assertEqual(self.check_handoff(True, True),
                         ["--ping", "is-failed --quiet plymouth-quit.service", "quit"])

    def test_preserve_first_frame_handoff(self):
        self.assertEqual(self.check_handoff(False, True),
                         ["--ping", "is-failed --quiet plymouth-quit.service"])

    def test_absent_splash(self):
        self.assertEqual(self.check_handoff(True, False), ["--ping"])
