# SPDX-License-Identifier: MIT
import pathlib
import shutil
import subprocess
import unittest

POLICY = pathlib.Path(__file__).resolve().parents[1]
RULE = '72-enzimos-restrict-uinput.rules'


class UInputRuleTest(unittest.TestCase):
    def test_rule_is_available_for_opt_in_and_targets_only_the_virtual_device(self):
        path = POLICY / 'root/usr/share/enzimos/udev' / RULE
        self.assertFalse((POLICY / 'root/usr/lib/udev/rules.d' / RULE).exists())
        entries = [
            line for line in path.read_text().splitlines()
            if line and not line.startswith('#')
        ]
        self.assertEqual(len(entries), 1)
        fields = set(entries[0].split(', '))
        self.assertEqual(fields, {
            'KERNEL=="uinput"', 'SUBSYSTEM=="misc"', 'OWNER:="root"',
            'GROUP:="root"', 'MODE:="0600"', 'TAG-="uaccess"',
        })

    @unittest.skipUnless(shutil.which('udevadm'), 'udevadm is unavailable')
    def test_rule_passes_udev_validation(self):
        subprocess.run(
            ['udevadm', 'verify', str(POLICY / 'root/usr/share/enzimos/udev' / RULE)],
            check=True,
        )
