# SPDX-License-Identifier: MIT
"""The migration runner and the shipped migrations, against a fixture root."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

POLICY = pathlib.Path(__file__).resolve().parents[1] / 'root'
RUNNER = POLICY / 'usr/share/libalpm/scripts/enzimos-migrate'
INSTALLER_UNIT = '''[Unit]
Description=enzimOS: build the independent recovery image (first boot)
ConditionPathExists=/var/lib/enzimos-control/recovery-image-pending
ConditionPathExists=!/var/lib/enzimos-control/recovery-image-attempted
After=local-fs.target enzimos-recovery-session-state.service
[Service]
Type=oneshot
ExecStart=/usr/lib/enzimos-native/enzimos-policy recovery-image first-boot --kernel 7.3.7-arch1-1 --options "console=tty0 systemd.log_color=no panic=10 lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
TimeoutStartSec=30min
[Install]
WantedBy=multi-user.target
'''


class Migrations(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        shutil.copytree(POLICY / 'usr/lib/enzimos/migrations', self.root / 'usr/lib/enzimos/migrations')
        self.etc = self.root / 'etc/systemd/system'
        (self.etc / 'multi-user.target.wants').mkdir(parents=True)
        units = self.root / 'usr/lib/systemd/system'
        units.mkdir(parents=True)
        (units / 'apparmor.service').write_text('[Install]\nWantedBy=sysinit.target\n')
        (self.root / 'var/lib/enzimos-control').mkdir(parents=True)

    def run_migrations(self):
        result = subprocess.run(['/usr/bin/bash', str(RUNNER)], capture_output=True, text=True,
                                env={**os.environ, 'ENZIMOS_MIGRATION_ROOT': str(self.root)}, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def done(self):
        record = self.root / 'var/lib/enzimos/migrations.done'
        return record.read_text().split() if record.exists() else []

    def test_old_apparmor_link_moves_to_early_boot_once(self):
        old = self.etc / 'multi-user.target.wants/apparmor.service'
        old.symlink_to('/usr/lib/systemd/system/apparmor.service')
        self.run_migrations()
        self.assertFalse(old.is_symlink())
        self.assertEqual(os.readlink(self.etc / 'sysinit.target.wants/apparmor.service'),
                         '/usr/lib/systemd/system/apparmor.service')
        self.assertIn('0001-apparmor-early-boot', self.done())
        # Finished migrations never run again, even if the administrator moves it back.
        (self.etc / 'sysinit.target.wants/apparmor.service').unlink()
        old.symlink_to('/usr/lib/systemd/system/apparmor.service')
        self.run_migrations()
        self.assertTrue(old.is_symlink())

    def test_disabled_or_masked_apparmor_stays_off(self):
        self.run_migrations()
        self.assertFalse((self.etc / 'sysinit.target.wants/apparmor.service').exists())
        root2 = self.etc / 'multi-user.target.wants/apparmor.service'
        (self.root / 'var/lib/enzimos/migrations.done').write_text('')
        root2.symlink_to('/usr/lib/systemd/system/apparmor.service')
        (self.etc / 'apparmor.service').symlink_to('/dev/null')
        self.run_migrations()
        self.assertTrue(root2.is_symlink())
        self.assertFalse((self.etc / 'sysinit.target.wants/apparmor.service').is_symlink())

    def test_apparmor_waits_until_its_unit_moved(self):
        (self.root / 'usr/lib/systemd/system/apparmor.service').write_text('[Install]\nWantedBy=multi-user.target\n')
        self.run_migrations()
        self.assertNotIn('0001-apparmor-early-boot', self.done())

    def install_unit(self, text=INSTALLER_UNIT):
        unit = self.etc / 'enzimos-recovery-image.service'
        unit.write_text(text)
        link = self.etc / 'multi-user.target.wants/enzimos-recovery-image.service'
        link.symlink_to('/etc/systemd/system/enzimos-recovery-image.service')
        return unit, link

    def test_finished_installer_recovery_unit_is_removed(self):
        unit, link = self.install_unit()
        self.run_migrations()
        self.assertTrue(unit.exists(), 'kept until the first boot has tried')
        self.assertNotIn('0002-recovery-image-installer-unit', self.done())
        (self.root / 'var/lib/enzimos-control/recovery-image-attempted').touch()
        self.run_migrations()
        self.assertFalse(unit.exists())
        self.assertFalse(link.is_symlink())
        self.assertIn('0002-recovery-image-installer-unit', self.done())

    def test_edited_recovery_unit_is_kept(self):
        (self.root / 'var/lib/enzimos-control/recovery-image-attempted').touch()
        unit, link = self.install_unit(INSTALLER_UNIT.replace('30min', '2h'))
        self.run_migrations()
        self.assertTrue(unit.exists() and link.is_symlink())

    def test_board_kernel_options_gain_apparmor_once(self):
        def put(path, text):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)

        def migrated(before):
            put('etc/kernel/cmdline', before)
            put('var/lib/enzimos/migrations.done', '')
            self.run_migrations()
            return (self.root / 'etc/kernel/cmdline').read_text()

        plain = 'root=/dev/mapper/x rw owner.option=1\n'
        self.assertEqual(migrated(plain), plain)
        put('etc/enzimos/boot-management.json', '{"schema":1,"provider":"depthcharge-android-v4"}\n')
        put('sys/class/dmi/id/sys_vendor', 'Google\n')
        put('sys/class/dmi/id/product_name', 'Other\n')
        self.assertEqual(migrated(plain), plain, 'a copied record does not make a board')
        put('sys/class/dmi/id/product_name', 'Lapis\n')
        (self.root / 'sys/firmware/efi').mkdir(parents=True)
        self.assertEqual(migrated(plain), plain, 'EFI firmware starts from loader entries')
        (self.root / 'sys/firmware/efi').rmdir()
        for own in ('rw apparmor=0\n', 'lsm=landlock,bpf rw\n', 'rw ' + 'x' * 1400 + '\n'):
            self.assertEqual(migrated(own), own)
        self.assertNotIn('0003-board-apparmor', self.done(), 'tried again once the options fit')
        self.assertEqual(migrated(plain), plain.rstrip() + ' lsm=landlock,lockdown,yama,integrity,apparmor,bpf\n')

    def test_failed_migration_never_fails_the_transaction_and_retries(self):
        failing = self.root / 'usr/lib/enzimos/migrations/0003-fails'
        failing.write_text('#!/usr/bin/bash\nexit 3\n')
        failing.chmod(0o755)
        result = self.run_migrations()
        self.assertIn('0003-fails did not finish', result.stderr)
        self.assertNotIn('0003-fails', self.done())
        failing.write_text('#!/usr/bin/bash\nexit 0\n')
        self.run_migrations()
        self.assertIn('0003-fails', self.done())


if __name__ == '__main__':
    unittest.main()
