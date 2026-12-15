# SPDX-License-Identifier: MIT
import hashlib
import stat
import unittest
from pathlib import Path


class FlatpakRepository(unittest.TestCase):
    def test_public_definition_matches_the_signed_media_input(self):
        definition = (Path(__file__).resolve().parents[1] /
                      "root/usr/share/flatpak/remotes.d/enzimos.flatpakrepo")
        self.assertEqual(stat.S_IMODE(definition.stat().st_mode), 0o644)
        self.assertEqual(
            hashlib.sha256(definition.read_bytes()).hexdigest(),
            "45d6ca0d7eaef454a15d16c3104bac0973b4c4502eed664e4898f965ed488117",
        )
