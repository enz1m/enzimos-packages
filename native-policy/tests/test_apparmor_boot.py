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

    def test_new_kernel_features_are_added_once(self):
        self.main()
        self.features = 'second.0'
        self.main()
        self.main()
        self.features = 'first.0'
        self.main()
        self.assertEqual([call.args[1] for call in self.load.call_args_list],
                         [True, True, False, False])
        self.assertTrue((self.cache / 'profiles/first.0/binary').is_file())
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

    def test_disable_links_are_part_of_the_key(self):
        disabled = self.policy / 'disable'
        disabled.mkdir()
        (disabled / 'profile').symlink_to('../profile')
        self.main()
        self.main()
        (disabled / 'profile').unlink()
        self.main()
        self.assertEqual([call.args[1] for call in self.load.call_args_list], [True, False, True])
        self.fallback.assert_not_called()

    def test_no_second_load_when_verification_fails(self):
        self.env['policy_key'] = Mock(side_effect=['first', OSError('read failed')])
        self.main()
        self.assertFalse((self.cache / 'verified').exists())
        self.load.assert_called_once()
        self.fallback.assert_not_called()

    def test_custom_parser_configuration_uses_stock_loader(self):
        config = self.root / 'config'
        config.write_text('# settings\nwrite-cache\n')
        main = runpy.run_path(str(SCRIPT))['main']
        main.__globals__.update(CONFIG=config, load=self.load)
        main()
        self.fallback.assert_called_once()
        self.load.assert_not_called()


class ShippedDisableLinks(unittest.TestCase):
    def test_links_name_sibling_profiles(self):
        # Flatpak runtimes ship these binaries at the same paths, so the host
        # profiles would attach inside every sandbox.
        disabled = SCRIPT.parents[3] / 'etc/apparmor.d/disable'
        names = sorted(path.name for path in disabled.iterdir())
        self.assertIn('curl', names)
        for name in names:
            self.assertEqual(os.readlink(disabled / name), f'../{name}')


class ShippedLocalOverrides(unittest.TestCase):
    def test_fusermount3_override_only_silences_denials(self):
        # Granting these would widen a setuid-root helper; the override may only deny.
        path = SCRIPT.parents[3] / 'etc/apparmor.d/local/fusermount3'
        rules = [line.strip() for line in path.read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith('#')]
        self.assertTrue(rules)
        for rule in rules:
            self.assertTrue(rule.startswith('deny '), rule)
