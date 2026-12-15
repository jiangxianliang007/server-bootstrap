import json
import unittest
from unittest.mock import patch

from roles.health_check.library import server_health_check as health
from roles.security_check.library import server_security_check as security


FP = 'SHA256:' + 'A' * 43
LOGIN = f'Accepted publickey for deploy from 192.0.2.10 port 44110 ssh2: ED25519 {FP}'
RESET = 'error: kex_exchange_identification: read: Connection reset by peer'


def record(message, comm='sshd-session'):
    return json.dumps({'MESSAGE': message, '_COMM': comm, 'PRIORITY': '3'})


class JournalChecks(unittest.TestCase):
    def audit(self, messages, ips=('192.0.2.0/24',), keys=(FP,)):
        report = {}
        data = '\n'.join(record(m) for m in messages)

        def run(cmd):
            if cmd[0] == 'journalctl':
                return 0, data
            return 0, 'Currently banned: 3\nTotal banned: 12\nBanned IP list: private'

        security.check_login_history(run, report, dict(
            allowed_ips=ips, allowed_fingerprints=keys, reset_threshold=3))
        return report

    def test_grouped_sessions_and_separate_resets(self):
        report = self.audit([LOGIN, RESET, LOGIN, RESET, LOGIN, RESET])
        self.assertIn('PASS: 3 successful', report['SSH accepted (24h)'])
        self.assertTrue(report['SSH resets (24h)'].startswith('REVIEW: 3'))
        self.assertEqual(len([k for k in report if k.startswith('SSH login /')]), 1)
        self.assertIn('192.0.2.10=3', report['SSH source totals (24h)'])
        self.assertIn('currently banned=3', report['Fail2Ban / sshd jail'])
        self.assertNotIn('private', str(report))

    def test_both_conditions_and_missing_fingerprint(self):
        for msg in (LOGIN.replace('192.0.2.10', '198.51.100.1'),
                    LOGIN.replace(FP, 'SHA256:' + 'B' * 43),
                    LOGIN.split('ssh2')[0] + 'ssh2',
                    LOGIN.replace('publickey', 'password').split('ssh2')[0] + 'ssh2'):
            self.assertTrue(self.audit([msg])['SSH accepted (24h)'].startswith('REVIEW:'))

    def test_ipv6_and_disabled_lists(self):
        result = self.audit([LOGIN.replace('192.0.2.10', '2001:db8::1')], ['2001:db8::/64'], [])
        self.assertTrue(result['SSH accepted (24h)'].startswith('PASS:'))
        self.assertTrue(self.audit([LOGIN], [], [])['SSH accepted (24h)'].startswith('UNKNOWN:'))

    def test_missing_or_partial_data(self):
        self.assertIn('UNKNOWN', self.audit([])['SSH journal coverage'])
        self.assertIn('UNKNOWN', self.audit(['Accepted broken'])['SSH journal coverage'])
        with patch.object(security, 'SSH_LIMIT', 1):
            self.assertIn('truncated=True', self.audit([LOGIN, LOGIN])['SSH journal coverage'])

    def test_health_log_classification(self):
        reset = record(RESET)
        self.assertEqual(health.journal_summary('\n'.join([reset] * 52)), 'PASS: 52 records, SSH reset=52')
        self.assertIn('REVIEW:', health.journal_summary(reset, 1))
        for other in (record('I/O error secret', 'kernel'), record(RESET, 'other'), 'bad json'):
            result = health.journal_summary(reset + '\n' + other)
            self.assertTrue(result.startswith('REVIEW:'))
            self.assertNotIn('secret', result)
        self.assertIn('truncated', health.journal_summary('\n'.join([reset] * 101)))

    def test_reboot_packages(self):
        with patch.object(health.Path, 'exists', return_value=True), patch.object(
                health.Path, 'read_text', return_value='dbus\nlibc6\ndbus\nlinux-image-1-aws\n'):
            result = health.reboot_reason()
            self.assertIn('running kernel', result)
            self.assertEqual(result.count('dbus'), 1)
            self.assertIn('linux-image-1-aws', result)
