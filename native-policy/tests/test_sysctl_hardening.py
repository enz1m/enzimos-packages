# SPDX-License-Identifier: MIT
import pathlib
import unittest

CONFIG = (
    pathlib.Path(__file__).resolve().parents[1]
    / 'root/usr/lib/sysctl.d/60-enzimos-hardening.conf'
)


class SysctlHardeningTest(unittest.TestCase):
    def test_defaults_cover_existing_and_new_interfaces(self):
        settings = dict(
            tuple(part.strip() for part in line.split('=', 1))
            for line in CONFIG.read_text().splitlines()
            if line.strip() and not line.startswith('#')
        )
        self.assertEqual(settings.pop('kernel.kptr_restrict'), '1')
        expected = {
            f'net.{family}.conf.{interface}.{setting}': '0'
            for family, setting in (
                ('ipv4', 'accept_redirects'),
                ('ipv4', 'send_redirects'),
                ('ipv6', 'accept_redirects'),
            )
            for interface in ('all', 'default', '*')
        }
        self.assertEqual(settings, expected)
