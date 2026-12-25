# SPDX-License-Identifier: MIT
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'root/usr/lib/enzimos/load-apparmor'


class BootPolicy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.policy = self.root / 'policy'
        self.policy.mkdir()
        self.profile = self.policy / 'profile'
        self.profile.write_text('first')
        self.cache = self.root / 'cache'
        self.main = runpy.run_path(str(SCRIPT))['main']
        self.env = self.main.__globals__
        self.load = Mock(side_effect=self.compile)
        self.features = 'first.0'
        self.env.update(CACHE=self.cache, load=self.load,
                        features_dir=lambda directory: directory / self.features,
                        policy_key=lambda: self.env['digest'](self.policy))
        self.fallback = self.enterContext(patch('os.execv'))

    def compile(self, directory, cold):
        features = directory / self.features
        if cold:
            features.mkdir(exist_ok=True)
            (features / '.features').write_text(self.features)
            (features / 'binary').write_bytes(self.profile.read_bytes())
        else:
            self.assertEqual((features / 'binary').read_bytes(), self.profile.read_bytes())

    def test_reuse_and_equal_timestamp_replacement(self):
        self.main()
        self.main()
        mtime = self.profile.stat().st_mtime_ns
        self.profile.write_text('other')
        os.utime(self.profile, ns=(mtime, mtime))
        self.main()
        self.assertEqual([call.args[1] for call in self.load.call_args_list], [True, False, True])
        self.fallback.assert_not_called()

    def test_corrupt_or_uncommitted_cache_is_rebuilt(self):
        self.main()
        (self.cache / 'profiles/first.0/binary').write_bytes(b'bad')
        self.main()
        (self.cache / 'verified').unlink()
        self.main()
        self.assertEqual([call.args[1] for call in self.load.call_args_list], [True] * 3)
        self.fallback.assert_not_called()

    def test_change_during_load_does_not_publish(self):
        self.load.side_effect = lambda *_: self.profile.write_text('other')
        self.main()
        self.assertFalse((self.cache / 'verified').exists())

    def test_failed_loader_retries_stock_without_publishing(self):
        self.load.side_effect = subprocess.CalledProcessError(1, 'loader')
        self.main()
        self.fallback.assert_called_once_with(self.env['LOADER'][0], self.env['LOADER'])
        self.assertFalse((self.cache / 'verified').exists())

    def test_unsafe_directories_and_symlinks_are_ignored(self):
        self.cache.mkdir()
        self.cache.chmod(0o755)
        self.main()
        self.cache.chmod(0o700)
        (self.policy / 'link').symlink_to(self.profile)
        self.main()
        self.load.assert_not_called()
        self.assertEqual(self.fallback.call_count, 2)


class ShippedLocalOverrides(unittest.TestCase):
    def test_fusermount3_override_only_adds_the_media_folder(self):
        # The helper is setuid root, so nothing else may be granted.
        path = SCRIPT.parents[3] / 'etc/apparmor.d/local/fusermount3'
        rules = [line.strip() for line in path.read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith('#')]
        granted = [rule for rule in rules if not rule.startswith('deny ')]
        self.assertEqual([rule.split()[0] for rule in granted], ['mount', 'umount'])
        for rule in granted:
            self.assertTrue(rule.endswith(' @{run}/media/*/*/,'), rule)
