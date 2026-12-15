import unittest

from ansible.errors import AnsibleFilterError
from roles.check_report.filter_plugins.report_view import view


class Presentation(unittest.TestCase):
    def setUp(self):
        self.data = {
            'SSH [global] passwordauthentication': 'PASS: no',
            'SSH [deploy@192.0.2.1] passwordauthentication': 'PASS: no',
            'SSH [global] permitrootlogin': 'REVIEW: prohibit-password, expected no',
            'SSH [root@192.0.2.1] permitrootlogin': 'REVIEW: prohibit-password, expected no',
            'Permissions / /etc/passwd': 'PASS: 0644',
            'Permissions / /etc/group': 'PASS: 0644',
            'Permissions / /etc/shadow': 'REVIEW: 0666',
            'SSH resets (24h)': 'PASS: 5 resets',
            'Fail2Ban / sshd jail': 'UNKNOWN: missing',
        }

    def test_summary(self):
        rows = view(self.data)['rows']
        self.assertEqual(len(rows), 6)
        self.assertEqual(sum(r['name'] == 'permitrootlogin' for r in rows), 1)
        self.assertEqual(next(r['text'] for r in rows if r['name'] == 'File permissions'), '2 files passed')
        self.assertTrue(any(r['name'] == '/etc/shadow' and r['level'] == 'WARN' for r in rows))

    def test_mismatch_keeps_context(self):
        self.data['SSH [root@192.0.2.1] permitrootlogin'] = 'REVIEW: yes, expected no'
        row = view(self.data, 'issues')['rows'][0]
        self.assertEqual(row['level'], 'HIGH')
        self.assertIn('global', row['details'][0])
        self.assertIn('root@192.0.2.1', row['details'][1])

    def test_modes_keep_raw_severity(self):
        issues = view(self.data, 'issues')
        full = view(self.data, 'full')
        self.assertEqual(len(full['rows']), len(self.data))
        self.assertEqual(full['severity'], issues['severity'])
        self.assertEqual([r['level'] for r in issues['rows']], ['WARN', 'WARN', 'UNKNOWN'])
        with self.assertRaises(AnsibleFilterError):
            view(self.data, 'other')

    def test_key_abbreviation(self):
        key = 'SHA256:' + 'A' * 43
        data = {'SSH login / deploy / 192.0.2.1 / publickey / ' + key: 'REVIEW: unlisted fingerprint',
                'SSH source totals (24h)': 'REVIEW: 192.0.2.1=1'}
        rows = view(data)['rows']
        self.assertEqual(len(rows), 1)
        self.assertNotIn(key, rows[0]['name'])
        self.assertEqual(rows[0]['login']['fingerprint'], key)
        self.assertIn(key, view(data, 'full')['rows'][0]['name'])
