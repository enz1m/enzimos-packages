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

    def test_mdns_default_preserves_other_databases_and_is_idempotent(self):
        path = self.root / 'etc/nsswitch.conf'
        path.parent.mkdir()
        path.write_bytes(b'passwd: files systemd\n' + NAMESPACE['STOCK_HOSTS'] + b'\ngroup: files\n')
        path.chmod(0o640)
        NAMESPACE['apply_mdns_default'](self.root)
        self.assertEqual(path.read_bytes(),
                         b'passwd: files systemd\n' + NAMESPACE['MDNS_HOSTS'] + b'\ngroup: files\n')
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        applied = path.stat()
        NAMESPACE['apply_mdns_default'](self.root)
        self.assertEqual(path.stat(), applied)

    def test_mdns_leaves_whitespace_variants_of_the_stock_line_alone(self):
        path = self.root / 'etc/nsswitch.conf'
        path.parent.mkdir()
        stock = b'hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns'
        for variant in (stock.replace(b': ', b':  '), stock.replace(b': ', b':\t'),
                        b' ' + stock, stock + b' '):
            path.write_bytes(b'passwd: files\n' + variant + b'\n')
            NAMESPACE['apply_mdns_default'](self.root)
            self.assertEqual(path.read_bytes(), b'passwd: files\n' + variant + b'\n')

    def test_mdns_leaves_custom_hosts_order_and_symlinks_alone(self):
        path = self.root / 'etc/nsswitch.conf'
        path.parent.mkdir()
        custom = b'hosts: files dns\n'
        path.write_bytes(custom)
        NAMESPACE['apply_mdns_default'](self.root)
        self.assertEqual(path.read_bytes(), custom)
        target = path.with_suffix('.custom')
        path.rename(target)
        target.write_bytes(NAMESPACE['STOCK_HOSTS'] + b'\n')
        path.symlink_to(target)
        NAMESPACE['apply_mdns_default'](self.root)
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), NAMESPACE['STOCK_HOSTS'] + b'\n')

    def sane(self, body, stock):
        path = self.root / 'etc/sane.d/dll.conf'
        path.parent.mkdir(parents=True)
        path.write_bytes(body)
        database = self.root / 'var/lib/pacman/local/sane-1.4.0-4'
        database.mkdir(parents=True)
        (database / 'desc').write_text('%NAME%\nsane\n\n%VERSION%\n1.4.0-4\n')
        digest = md5(stock, usedforsecurity=False).hexdigest()
        (database / 'files').write_text(f'%FILES%\netc/sane.d/dll.conf\n\n%BACKUP%\netc/sane.d/dll.conf\t{digest}\n')
        NAMESPACE['apply_sane_default'](self.root)
        return path

    def test_stock_sane_list_omits_cameras_and_escl_once(self):
        stock = b'# backends\nnet\nepsonds\nescl\npixma\nv4l\nxerox_mfp\n'
        path = self.sane(stock, stock)
        expected = b'# backends\nnet\nepsonds\n#escl\npixma\n#v4l\nxerox_mfp\n'
        self.assertEqual(path.read_bytes(), expected)
        NAMESPACE['apply_sane_default'](self.root)
        self.assertEqual(path.read_bytes(), expected)

    def test_changed_sane_list_is_left_alone(self):
        stock = b'net\nescl\nv4l\n'
        path = self.sane(b'net\nescl\nv4l\nextra\n', stock)
        self.assertEqual(path.read_bytes(), b'net\nescl\nv4l\nextra\n')

    def test_lock_default_changes_without_losing_installer_keyring(self):
        replacement = LOCK_DEFAULT.replace(b'auth       include', b'auth       substack')
        keyring = NAMESPACE['KEYRING']
        self.assertEqual(
            self.upgrade('enzimos-desktop-runtime', NAMESPACE['LOCK'],
                         LOCK_DEFAULT + keyring, replacement),
            replacement + keyring,
        )

    def test_custom_lock_configuration_is_retained(self):
        customized = LOCK_DEFAULT + NAMESPACE['KEYRING'].replace(b' auto_start', b'')
        self.assertEqual(
            self.upgrade('enzimos-desktop-runtime', NAMESPACE['LOCK'],
                         customized, LOCK_DEFAULT),
            customized,
        )

    def test_changed_public_default_replaces_only_a_stock_zone(self):
        replacement = PUBLIC_DEFAULT.replace(b'<short>Public</short>', b'<short>Default</short>')
        self.assertEqual(
            self.upgrade('enzimos-native-policy', NAMESPACE['PUBLIC'],
                         PUBLIC_DEFAULT, replacement),
            replacement,
        )

    def test_admin_firewall_exception_is_retained(self):
        customized = PUBLIC_DEFAULT.replace(b'</zone>', b'<service name="ssh"/></zone>')
        self.assertEqual(
            self.upgrade('enzimos-native-policy', NAMESPACE['PUBLIC'],
                         customized, PUBLIC_DEFAULT),
            customized,
        )

    def test_renamed_package_keeps_the_administrator_file(self):
        path = self.root / 'etc/firewalld/zones/public.xml'
        path.parent.mkdir(parents=True)
        path.write_bytes(PUBLIC_DEFAULT)
        path.with_name('public.xml.pacsave').write_bytes(b'<zone>administrator</zone>\n')
        database = self.root / 'var/lib/pacman/local/enzimos-native-policy-0.1.0-2'
        database.mkdir(parents=True)
        digest = md5(PUBLIC_DEFAULT, usedforsecurity=False).hexdigest()
        (database / 'files').write_text(f'%BACKUP%\netc/firewalld/zones/public.xml\t{digest}\n')
        (database / 'desc').write_text('%NAME%\nenzimos-native-policy\n\n%REPLACES%\nold-policy\n\n')
        self.log.write_text(
            ' [ALPM] transaction started\n'
            ' [ALPM] warning: /etc/firewalld/zones/public.xml saved as '
            '/etc/firewalld/zones/public.xml.pacsave\n'
            ' [ALPM] removed old-policy (0.1.0-1)\n'
            ' [ALPM] installed enzimos-native-policy (0.1.0-2)\n'
            ' [ALPM] transaction completed\n'
        )
        NAMESPACE['retain'](self.root)
        self.assertEqual(path.read_bytes(), b'<zone>administrator</zone>\n')
        self.assertEqual(path.with_name('public.xml.pacnew').read_bytes(), PUBLIC_DEFAULT)
        self.assertFalse(path.with_name('public.xml.pacsave').exists())
