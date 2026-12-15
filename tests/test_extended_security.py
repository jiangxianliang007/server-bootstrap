import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from roles.security_check.library import server_security_check as checks


class ExtendedChecks(unittest.TestCase):
    def setUp(self):
        self.report = {}

    def test_sensitive_tcp_ports(self):
        data = ('LISTEN 0 128 127.0.0.1:6379 0.0.0.0:*\n'
                'LISTEN 0 128 [::]:8220 [::]:*\n'
                'LISTEN 0 128 *:2375 *:*\n'
                'LISTEN 0 128 0.0.0.0:443 0.0.0.0:*')
        checks.check_listeners(lambda args: (0, data), self.report, [6379, 8220, 2375])
        self.assertEqual(list(self.report.values()), ['REVIEW: 2375, 8220'])

    def test_accounts(self):
        def run(args):
            if args[0] == 'passwd':
                return 0, 'root L 01/01/2020\nexample NP 01/01/2020'
            if args[-1] == 'passwd':
                return 0, 'root:x:0:0::/root:/bin/bash\nextra:x:0:0::/:/bin/sh'
            return 0, 'sudo:x:27:deploy'

        checks.check_accounts(run, self.report)
        self.assertIn('extra', self.report['Accounts / UID 0'])
        self.assertEqual(self.report['Accounts / empty passwords'], 'REVIEW: example')
        self.assertIn('deploy', self.report['Accounts / sudo group'])

    def test_file_modes(self):
        with patch.object(checks.os, 'lstat', return_value=SimpleNamespace(
                st_mode=0o100644, st_uid=0, st_gid=0)):
            checks.check_files(self.report)
        self.assertTrue(self.report['Permissions / /etc/passwd'].startswith('PASS'))
        self.assertTrue(self.report['Permissions / /etc/shadow'].startswith('REVIEW'))

    def test_docker_redaction_and_partial_results(self):
        def run(args):
            if 'ps' in args:
                return 0, 'a' * 64 + '\n' + 'b' * 64
            self.assertNotIn('Config.Env', args[-2])
            if args[-1].startswith('b'):
                return 1, ''
            data = [True, 'host', '0:0', [{'Source': '/run/docker.sock'},
                    {'Source': '/etc/private-name'}],
                    {'80/tcp': [{'HostIp': '0.0.0.0'}]}, 'json-file', '']
            return 0, json.dumps(data)[1:-1]

        checks.check_docker(run, self.report)
        self.assertEqual(sum(v.startswith('REVIEW') for v in self.report.values()), 7)
        self.assertIn('UNKNOWN', self.report['Docker / running containers'])
        self.assertNotIn('private-name', str(self.report))

    def test_cached_security_updates(self):
        with patch.object(checks.glob, 'glob', return_value=['index']):
            checks.check_updates(lambda args: (0, 'example/resolute-security 2 amd64\n'
                                              'other/resolute-updates 3 amd64'), self.report)
        self.assertEqual(self.report['Updates / security candidates'], 'REVIEW: example')

    def test_missing_tools(self):
        def missing(args):
            return 127, ''
        checks.check_accounts(missing, self.report)
        checks.check_docker(missing, self.report)
        checks.check_listeners(missing, self.report, [8220])
        self.assertTrue(all(v.startswith('UNKNOWN') for v in self.report.values()))
