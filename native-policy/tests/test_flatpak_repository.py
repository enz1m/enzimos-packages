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
            "d9628aee0aaca7826c9410719b1d72daefe9d55ffc9a813c831b7ff7979c89ff",
        )
