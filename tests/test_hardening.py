"""Exercise the SSH transaction with isolated files and simulated systemd."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROLE = Path(__file__).resolve().parents[1] / 'roles/security_hardening'


@unittest.skipUnless(shutil.which('sshd') and shutil.which('ssh-keygen'), 'OpenSSH required')
class SSHTransaction(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.conf = self.root / 'ssh'
        self.conf.mkdir()
        self.base = self.root / 'backups'
        self.token = 'a' * 32
        self.folder = self.base / self.token
        self.first = '00-server-bootstrap-root.conf'
        self.second = '00-server-bootstrap-password.conf'
        (self.conf / self.first).write_text('# original\n')
        (self.conf / 'other.conf').write_text('# unrelated\n')
        key = self.root / 'key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key], check=True)
        config = self.root / 'sshd_config'
        config.write_text(f'HostKey {key}\nInclude {self.conf}/*.conf\n')
        self.sshd = [shutil.which('sshd'), '-f', str(config)]
        self.script = self.root / 'transaction'
        source = (ROLE / 'files/ssh-transaction').read_text()
        source = source.replace('/etc/ssh/sshd_config.d', str(self.conf))
        source = source.replace('/var/backups/server-bootstrap-ssh', str(self.base))
        source = source.replace('install -o root -g root', 'install')
        source = source.replace('/usr/sbin/sshd -t', ' '.join(self.sshd + ['-t']))
        self.script.write_text(source)
        for name in ('systemd-run', 'systemctl'):
            stub = self.root / name
            stub.write_text('#!/bin/sh\necho "$@" >> "$LOG"\n')
            stub.chmod(0o700)
        self.env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}", LOG=str(self.root / 'log'))

    def execute(self, action, *files, success=True):
        script = self.script if action == 'prepare' else self.folder / 'transaction'
        result = subprocess.run(['bash', script, action, self.token, *files],
                                env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)

    def stage(self, password='PasswordAuthentication no'):
        self.execute('prepare', self.first, self.second)
        self.assertIn('--on-active=5min', (self.root / 'log').read_text())
        (self.folder / ('new-' + self.first)).write_text('PermitRootLogin no\n')
        (self.folder / ('new-' + self.second)).write_text(password + '\n')

    def test_commit_ignores_late_timer(self):
        self.stage()
        self.execute('apply')
        effective = subprocess.check_output(self.sshd + ['-T'], text=True).splitlines()
        self.assertIn('permitrootlogin no', effective)
        self.assertIn('passwordauthentication no', effective)
        self.execute('commit')
        self.execute('rollback')
        self.assertTrue((self.conf / self.second).exists())
        self.assertEqual((self.folder / self.first).read_text(), '# original\n')

    def test_timer_rollback_blocks_late_apply_and_commit(self):
        self.stage()
        self.execute('apply')
        self.execute('rollback')
        self.execute('apply', success=False)
        self.execute('commit', success=False)
        self.assertFalse((self.conf / self.second).exists())
        self.assertEqual((self.conf / self.first).read_text(), '# original\n')

    def test_invalid_snippet_restores_old_state(self):
        self.stage('InvalidSetting yes')
        self.execute('apply', success=False)
        self.execute('rollback')
        self.assertFalse((self.conf / self.second).exists())
        self.assertEqual((self.conf / 'other.conf').read_text(), '# unrelated\n')
        self.assertIn('reload ssh.service', (self.root / 'log').read_text())
