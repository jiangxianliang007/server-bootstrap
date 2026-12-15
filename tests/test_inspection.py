import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from roles.security_check.library import server_security_check as checks
from scripts.history import compare, history, read


class Baseline(unittest.TestCase):
    def test_primary_and_listed_members(self):
        def run(args):
            if args[-1] == 'passwd':
                return 0, 'extra:x:1000:27::/:/bin/bash'
            if args[-1] == 'sudo':
                return 0, 'sudo:x:27:ubuntu'
            return 0, 'docker:x:999:ckb'

        report = {}
        checks.check_accounts(run, report, dict(allowed_sudo_users=['ubuntu'], allowed_docker_users=['ckb']))
        self.assertEqual(report['Accounts / sudo group'], 'REVIEW: unexpected members extra')
        self.assertTrue(report['Accounts / docker group'].startswith('PASS:'))

    def test_allowlist_checks_all_wildcard_ports(self):
        def run(args):
            return 0, 'LISTEN 0 128 *:22 *:*\nLISTEN 0 128 [::]:8080 [::]:*'

        for ports, result in [([], 'unexpected ports 22, 8080'), ([22], 'unexpected ports 8080'),
                              ([22, 8080], 'PASS:')]:
            report = {}
            checks.check_listeners(run, report, [8220], ports)
            self.assertIn(result, report['Network / wildcard TCP listeners'])

    def test_cloud_rules_not_assumed(self):
        seen = []

        def run(args):
            seen.append(args[-1])
            return 3, 'inactive'

        result = checks.collect(run, '', '', '', dict(required_services=['vector', 'vector.service'],
                                                     firewall_provider='aws_security_group'))
        self.assertEqual(seen.count('vector.service'), 1)
        self.assertEqual(result['vector.service'], 'REVIEW: inactive')
        self.assertIn('UNKNOWN', result['Network / AWS security group'])
        with self.assertRaises(ValueError):
            checks.collect(run, '', '', '', dict(required_services=['--help']))


class History(unittest.TestCase):
    def test_transitions(self):
        previous = dict(report={'a': 'REVIEW: x', 'b': 'UNKNOWN: x', 'c': 'REVIEW: x',
                                'd': 'PASS: x', 'e': 'REVIEW: x', 'f': 'PASS: 5%'})
        now = dict(report={'a': 'PASS: y', 'b': 'UNKNOWN: x', 'c': 'UNKNOWN: y',
                           'd': 'REVIEW: y', 'e': 'REVIEW: x', 'f': 'PASS: 6%'}, severity={'e': 'HIGH'})
        rows = list(compare({'host': previous}, {'host': now}, True))
        self.assertEqual([r['state'] for r in rows], ['RESOLVED', 'ONGOING', 'UNKNOWN', 'NEW', 'ESCALATED'])
        self.assertEqual(list(compare({'host': previous}, {'host': now}))[-1]['state'], 'CHANGED')

    def test_policy_change_is_not_recovery(self):
        key = 'Network / wildcard TCP listeners'
        old = dict(report={key: 'REVIEW: unexpected ports 8080'},
                   policy_ids=checks.policy_ids({'expected_ports': [22]}, [8220]))
        new = dict(report={key: 'PASS: none found'}, policy_ids=checks.policy_ids({}, [8220]))
        row, = compare({'host': old}, {'host': new}, True)
        self.assertEqual(row['state'], 'POLICY_CHANGED')

    def test_missing_is_never_resolved(self):
        entry = dict(report={'a': 'REVIEW: x'})
        rows = compare({'a': entry, 'b': entry, 'c': entry},
                       {'b': {'error': 'failed'}, 'c': dict(report={'b': 'PASS: y'})}, True)
        self.assertEqual([r['state'] for r in rows], ['MISSING_HOST', 'UNAVAILABLE', 'MISSING_CHECK'])

    def test_offline_per_kind_and_legacy_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i, kind in enumerate(['security', 'health', 'security']):
                folder = root / f'2026-01-01_00-00-0{i}_000000'
                folder.mkdir()
                path = folder / (kind + '.json')
                path.write_text(json.dumps({'one': {'report': {'test': 'REVIEW: x'}}}))
            (root / 'latest').symlink_to(folder)
            self.assertEqual(len(history(root, 'security')), 2)
            result = json.loads(subprocess.check_output(
                ['./bootstrap', 'diff', '--report-dir', tmp, '--json']))
            self.assertNotIn('previous', result['health'])
            self.assertEqual(result['security']['changes'][0]['state'], 'ONGOING')
            path.write_text('{"host":{}}')
            with self.assertRaises(ValueError):
                read(path)
