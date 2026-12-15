"""Run from repository root with python3 -m unittest discover -s tests."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from roles.security_check.library.server_security_check import collect


class SecurityChecks(unittest.TestCase):
    def test_missing_probes_never_pass(self):
        report = collect(lambda args: (127, ''), '', '', '')
        self.assertTrue(report)
        self.assertTrue(all(value.startswith('UNKNOWN:') for value in report.values()))

    def test_healthy_baseline(self):
        def run(args):
            return 0, {
                'systemctl': 'active',
                'ufw': 'Status: active',
                'apt-config': "AUTO='1'",
                'sshd': ('permitrootlogin no\npasswordauthentication no\n'
                         'kbdinteractiveauthentication no\npermitemptypasswords no\n'
                         'strictmodes yes\npubkeyauthentication yes'),
            }[args[0]]

        report = collect(run, 'deploy', '', '192.0.2.5 12345 192.0.2.6 22')
        self.assertTrue(all(v.startswith('PASS:') for v in report.values()), report)

    @unittest.skipUnless(shutil.which('sshd') and shutil.which('ssh-keygen'), 'OpenSSH required')
    def test_real_match_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = str(Path(tmp) / 'host_key')
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key], check=True)
            config = Path(tmp) / 'sshd_config'
            overrides = Path(tmp) / 'overrides.conf'
            overrides.write_text('PermitRootLogin no\nPasswordAuthentication no\n')
            config.write_text(f'Include {overrides}\nMatch User root\n'
                              '    PermitRootLogin prohibit-password\n'
                              'Match User deploy Address 192.0.2.5\n'
                              '    PasswordAuthentication yes\n'
                              '    KbdInteractiveAuthentication yes\n')

            def run(args):
                if args[0] != 'sshd':
                    return 127, ''
                cmd = [shutil.which('sshd'), '-h', key, '-f', str(config)] + args[1:]
                return 0, subprocess.check_output(cmd, text=True)

            report = collect(run, 'deploy', '', '192.0.2.5 12345 192.0.2.6 22')
            self.assertEqual(report['SSH [global] permitrootlogin'], 'PASS: no')
            self.assertIn('REVIEW:', report['SSH [root@192.0.2.5] permitrootlogin'])
            for key in ('passwordauthentication', 'kbdinteractiveauthentication'):
                self.assertIn('REVIEW: yes', report[f'SSH [deploy@192.0.2.5] {key}'])
