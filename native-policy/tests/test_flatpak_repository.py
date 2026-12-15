# SPDX-License-Identifier: MIT
import hashlib
import stat
import unittest
from pathlib import Path


class FlatpakRepository(unittest.TestCase):
    def test_public_definition_matches_the_signed_media_input(self):
        definition = (Path(__file__).resolve().parents[1] /
                      "root/usr/share/flatpak/remotes.d/enzim.flatpakrepo")
        self.assertEqual(stat.S_IMODE(definition.stat().st_mode), 0o644)
        self.assertEqual(
            hashlib.sha256(definition.read_bytes()).hexdigest(),
            "17540b0694cfb206e6b4858788bdced3fbac5062a335aba9fef6f7e0eee902bd",
        )
