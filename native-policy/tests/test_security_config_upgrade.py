# SPDX-License-Identifier: MIT
from hashlib import md5
import pathlib
from unittest.mock import patch
import runpy
import tempfile
import unittest

POLICY = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = POLICY / 'root/usr/share/libalpm/scripts/enzimos-retain-package-config'
NAMESPACE = runpy.run_path(str(SCRIPT))
LOCK_DEFAULT = (
    b'#%PAM-1.0\n'
    b'# Lock screen of the enzUI session: re-authentication only. The client runs\n'
    b'# as the user, so account checks (expiry, lock-out) stay with the login stack.\n'
    b'auth       include      login\n'
)
PUBLIC_DEFAULT = (POLICY / 'root/etc/firewalld/zones/public.xml').read_bytes()


class SecurityConfigUpgradeTest(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = pathlib.Path(fixture.name)
        self.log = self.root / 'var/log/pacman.log'
        self.log.parent.mkdir(parents=True)
        root_files = patch.dict(
            NAMESPACE['retain'].__globals__,
            regular_root_file=lambda path: path.is_file() and not path.is_symlink(),
        )
        root_files.start()
        self.addCleanup(root_files.stop)

    def upgrade(self, package, name, live, replacement):
        path = self.root / name.lstrip('/')
        path.parent.mkdir(parents=True)
        path.write_bytes(live)
        path.chmod(0o640)
        path.with_suffix(path.suffix + '.pacnew').write_bytes(b'stale package default\n')
        path.with_suffix(path.suffix + '.pacnew.1').write_bytes(replacement)
        database = self.root / f'var/lib/pacman/local/{package}-0.1.0-2'
        database.mkdir(parents=True)
        package_hash = md5(replacement, usedforsecurity=False).hexdigest()
        (database / 'files').write_text(f'%BACKUP%\n{name.lstrip("/")}\t{package_hash}\n')
        self.log.write_text(
            ' [ALPM] transaction started\n'
            f' [ALPM] upgraded {package} (0.1.0-1 -> 0.1.0-2)\n'
            ' [ALPM] transaction completed\n'
        )
        NAMESPACE['retain'](self.root)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(path.with_suffix(path.suffix + '.pacnew').read_bytes(),
                         b'stale package default\n')
        self.assertEqual(path.with_suffix(path.suffix + '.pacnew.1').exists(),
                         path.read_bytes() == live)
        return path.read_bytes()

    def test_lock_default_changes_without_losing_installer_keyring(self):
        replacement = LOCK_DEFAULT.replace(b'auth       include', b'auth       substack')
        keyring = NAMESPACE['KEYRING']
        self.assertEqual(
            self.upgrade('enzimos-desktop-runtime-v2', NAMESPACE['LOCK'],
                         LOCK_DEFAULT + keyring, replacement),
            replacement + keyring,
        )

    def test_custom_lock_configuration_is_retained(self):
        customized = LOCK_DEFAULT + NAMESPACE['KEYRING'].replace(b' auto_start', b'')
        self.assertEqual(
            self.upgrade('enzimos-desktop-runtime-v2', NAMESPACE['LOCK'],
                         customized, LOCK_DEFAULT),
            customized,
        )

    def test_changed_public_default_replaces_only_a_stock_zone(self):
        replacement = PUBLIC_DEFAULT.replace(b'<short>Public</short>', b'<short>Default</short>')
        self.assertEqual(
            self.upgrade('enzimos-native-policy-v2', NAMESPACE['PUBLIC'],
                         PUBLIC_DEFAULT, replacement),
            replacement,
        )

    def test_admin_firewall_exception_is_retained(self):
        customized = PUBLIC_DEFAULT.replace(b'</zone>', b'<service name="ssh"/></zone>')
        self.assertEqual(
            self.upgrade('enzimos-native-policy-v2', NAMESPACE['PUBLIC'],
                         customized, PUBLIC_DEFAULT),
            customized,
        )
