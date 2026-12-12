# SPDX-License-Identifier: MIT
import subprocess
import tempfile
import unittest
from pathlib import Path


class BootVolumes(unittest.TestCase):
    def generate(self, fstab):
        script = (Path(__file__).resolve().parents[1] /
                  'root/usr/lib/systemd/system-generators/enzimos-boot-volumes')
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            (d / 'fstab').write_text(fstab)
            body = script.read_text().replace('/etc/fstab', str(d / 'fstab'))
            body = body.replace('/etc/initrd-release', str(d / 'initrd'))
            subprocess.run(['sh', '-c', body, 'test', 'normal', 'early', str(d)], check=True)
            return {p.parent.name: p.read_text() for p in d.glob('*.device.d/*.conf')}

    def test_only_required_volumes(self):
        result = self.generate("""UUID=aa-bb / btrfs defaults 0 0
UUID=aa-bb /var/lib/enzimos-control btrfs defaults 0 0
UUID=CA-FE /boot vfat defaults 0 2
UUID=dd-ee /mnt vfat defaults 0 0
""")
        self.assertEqual(set(result), {r'dev-disk-by\x2duuid-aa\x2dbb.device.d',
                                       r'dev-disk-by\x2duuid-CA\x2dFE.device.d'})
        self.assertEqual(set(result.values()), {'[Unit]\nJobRunningTimeoutSec=5min\n'})

    def test_preserve_local_choices(self):
        self.assertEqual(self.generate("""UUID=aa-bb / btrfs rw,x-systemd.device-timeout=9min 0 0
UUID=cc-dd /boot vfat nofail 0 0
UUID=ee-ff /var/lib/enzimos-control btrfs noauto 0 0
UUID=../other /boot vfat defaults 0 0
"""), {})
