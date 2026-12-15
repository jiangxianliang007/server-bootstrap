"""Exercise report destinations without collecting any live host data."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(shutil.which('ansible-playbook'), 'requires ansible-playbook')
class Reports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'roles').symlink_to(Path(__file__).resolve().parents[1] / 'roles')
        (self.root / 'play.yml').write_text('''
- hosts: all
  gather_facts: false
  vars:
    sample:
      report: {sample: "PASS: <example>"}
      summary: {PASS: 1, REVIEW: 0, UNKNOWN: 0}
      findings: []
  tasks:
    - ansible.builtin.set_fact:
        security_check_result: "{{ sample }}"
        health_check_result: "{{ sample }}"
    - ansible.builtin.include_role:
        name: check_report
      loop: "{{ kinds | default(['security', 'health']) }}"
      loop_control:
        loop_var: kind
      vars:
        check_type: "{{ kind }}"
        check_result: "{{ sample }}"
        check_report_dir: "{{ legacy | default('') }}"
        check_strict: false
''')

    def play(self, **options):
        result = subprocess.run(['ansible-playbook', '-c', 'local', '-i', 'one,two,',
                                 'play.yml', '-e', json.dumps(options)],
                                cwd=self.root, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        return result.stdout

    def test_history_and_latest(self):
        output = self.play()
        latest = self.root / 'reports/latest'
        self.assertTrue(latest.is_symlink())
        first = latest.resolve()
        self.assertEqual(first.stat().st_mode & 0o777, 0o700)
        for kind in ('security', 'health'):
            for ext in ('json', 'html'):
                path = first / f'{kind}.{ext}'
                self.assertIn(str(path), output)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            hosts = json.loads((first / f'{kind}.json').read_text())
            self.assertEqual(set(hosts), {'one', 'two'})
            self.assertEqual(hosts['one']['severity']['sample'], 'PASS')
            self.assertEqual(hosts['one']['report']['sample'], 'PASS: <example>')
            html = (first / f'{kind}.html').read_text()
            self.assertIn('&lt;example&gt;', html)
            self.assertNotIn('<example>', html)
        self.play(kinds=['health'])
        self.assertNotEqual(first, latest.resolve())
        self.assertTrue((first / 'security.html').exists())
        self.assertFalse((latest / 'security.html').exists())
        self.assertTrue((latest / 'health.html').exists())

    def test_custom_and_legacy_paths(self):
        self.play(kinds=['security'], report_dir='custom', security_report_mode='issues')
        self.assertNotIn('&lt;example&gt;', (self.root / 'custom/latest/security.html').read_text())
        self.assertIn('PASS: <example>', (self.root / 'custom/latest/security.json').read_text())
        self.assertTrue((self.root / 'custom/latest/security.json').exists())
        self.play(kinds=['security'], legacy='direct')
        self.assertTrue((self.root / 'direct/security.json').exists())
        self.assertFalse((self.root / 'direct/latest').exists())
        self.assertFalse((self.root / 'reports').exists())
