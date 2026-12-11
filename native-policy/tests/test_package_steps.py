# SPDX-License-Identifier: MIT
"""Package scriptlets and hooks must not fail a managed live update.

A managed live update treats a failed scriptlet or post-transaction hook as an
interrupted transaction, which selects the restore point and refuses later
updates. Only the read-only admission guards may abort a transaction, and
only the package authority refresh may fail one.
"""
import os
import pathlib
import re
import shlex
import subprocess
import tempfile
import unittest

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
GUARDS = {'00-enzimos-live-admission.hook', '05-enzimos-owner-boot.hook'}
# A lost authority refresh is never retried, so its failure stops the update.
FAIL_CLOSED = {'90-enzimos-authority.hook': '/usr/lib/enzimos-native/enzimos-policy authority hook'}
FUNCTIONS = ('pre_install', 'post_install', 'pre_upgrade', 'post_upgrade', 'pre_remove', 'post_remove')
# Upgrades from a release before every vercmp-gated step, and a same-version reinstall.
VERSIONS = (('0.1.0-300', '0.1.0-1'), ('0.1.0-300', '0.1.0-300'))


def tracked(pattern):
    listed = subprocess.run(
        ['git', '-C', str(REPOSITORY), 'ls-files', '-z', pattern],
        check=True, capture_output=True,
    ).stdout.split(b'\0')
    return [REPOSITORY / name.decode() for name in listed if name]


def run_scriptlet(scriptlet, function, arguments, status):
    """Run `function` with every external command missing or returning `status`."""
    with tempfile.TemporaryDirectory() as empty:
        program = (
            f'command_not_found_handle() {{ return {status}; }}\n'
            f'. {shlex.quote(str(scriptlet))}\n'
            f'declare -F {function} >/dev/null || exit 0\n'
            f'{function} {" ".join(shlex.quote(value) for value in arguments)}\n'
        )
        return subprocess.run(
            ['/usr/bin/bash', '-c', program],
            env={'PATH': empty, 'LC_ALL': 'C'}, capture_output=True, text=True, timeout=30,
        )


class PackageStepTest(unittest.TestCase):
    def test_scriptlets_succeed_when_every_command_fails(self):
        scriptlets = tracked('*.install')
        self.assertTrue(scriptlets)
        for scriptlet in scriptlets:
            for function in FUNCTIONS:
                for arguments in VERSIONS:
                    for status in (0, 1, 127):
                        with self.subTest(scriptlet=scriptlet.relative_to(REPOSITORY),
                                          function=function, arguments=arguments, status=status):
                            result = run_scriptlet(scriptlet, function, arguments, status)
                            self.assertEqual(result.returncode, 0, result.stderr)

    def test_hooks_cannot_fail_the_transaction(self):
        hooks = [path for path in tracked('*.hook') if 'libalpm/hooks/' in path.as_posix()]
        self.assertTrue(hooks)
        for hook in hooks:
            with self.subTest(hook=hook.name):
                text = hook.read_text()
                if hook.name in GUARDS:
                    self.assertIn('When = PreTransaction', text)
                    self.assertIn('AbortOnFail', text)
                    continue
                self.assertNotIn('AbortOnFail', text)
                commands = re.findall(r'^Exec = (.*)$', text, re.M)
                self.assertEqual(len(commands), 1)
                if hook.name in FAIL_CLOSED:
                    self.assertEqual(commands[0], FAIL_CLOSED[hook.name])
                    continue
                words = shlex.split(commands[0])
                self.assertEqual(words[:2], ['/usr/bin/sh', '-c'])
                self.assertEqual(len(words), 3)
                self.assertTrue(words[2].rstrip().endswith('; exit 0'), words[2])

    def test_hook_wrappers_report_and_ignore_a_failure(self):
        for hook in tracked('*.hook'):
            if hook.name in GUARDS | FAIL_CLOSED.keys() or 'libalpm/hooks/' not in hook.as_posix():
                continue
            with self.subTest(hook=hook.name), tempfile.TemporaryDirectory() as empty:
                command = shlex.split(re.search(r'^Exec = (.*)$', hook.read_text(), re.M)[1])[2]
                # Point the wrapped program at a missing path; keep the wrapper.
                command = re.sub(r'^\S+', os.path.join(empty, 'missing'), command, count=1)
                result = subprocess.run(
                    ['/usr/bin/sh', '-c', command], env={'PATH': empty},
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('continuing', result.stderr)


if __name__ == '__main__':
    unittest.main()
