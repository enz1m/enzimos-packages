# SPDX-License-Identifier: MIT
import pathlib
import unittest
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]


class BackupPolicyTest(unittest.TestCase):
    def test_only_active_local_sessions_can_trigger_existing_backup_jobs(self):
        for path, actions in {
            'system-backend/org.enzimos.System1.policy': (
                'org.enzimos.system.home-history-create',
                'org.enzimos.system.backup-create',
            ),
            'native-policy/root/usr/share/polkit-1/actions/org.enzimos.history.policy': (
                'org.enzimos.history.backup-now',
            ),
        }.items():
            policy = ET.parse(ROOT / path)
            for name in actions:
                with self.subTest(action=name):
                    action = policy.find(f'action[@id="{name}"]')
                    self.assertIsNotNone(action)
                    self.assertEqual(
                        {entry.tag: entry.text for entry in action.find('defaults')},
                        {'allow_any': 'no', 'allow_inactive': 'no', 'allow_active': 'yes'},
                    )
                    messages = action.findall('message')
                    self.assertTrue(messages)
                    for message in messages:
                        self.assertRegex(message.text, r'^(The active local session can|La sesión local activa puede) ')
