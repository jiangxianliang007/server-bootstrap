import unittest
from unittest.mock import patch

from roles.health_check.library import server_health_check as health


class Health(unittest.TestCase):
    def test_thresholds(self):
        self.assertTrue(health.percent(84, 100, 85).startswith('PASS:'))
        self.assertTrue(health.percent(85, 100, 85).startswith('REVIEW:'))
        self.assertTrue(health.percent(0, 0, 85).startswith('UNKNOWN:'))

    def test_container_states_and_restarts(self):
        report = {}
        with patch.object(health, 'run', side_effect=[
            (0, 'a' * 64 + '\n' + 'b' * 64 + '\n' + 'c' * 64),
            (0, 'running healthy 0'), (0, 'running unhealthy 5'), (1, '')]):
            health.docker_status(report)
        self.assertTrue(report['Docker aaaaaaaaaaaa'].startswith('PASS:'))
        self.assertTrue(report['Docker bbbbbbbbbbbb'].startswith('REVIEW:'))
        self.assertTrue(report['Docker cccccccccccc'].startswith('UNKNOWN:'))

    def test_service_certificate_and_logs(self):
        report = {}
        with patch.object(health, 'run', side_effect=[
            (0, 'example.service loaded failed failed Example'),
            (3, 'inactive'), (0, 'yes'), (0, 'secret log data'), (0, 'secret kernel message'),
            (0, 'record'), (0, ''), (1, 'Certificate will expire')]):
            health.system_checks(report, dict(services=['example'], nginx=True, nginx_binary='nginx',
                                              certificates=['sample.pem'], cert_days=30, docker='false'))
        self.assertIn('example.service', report['Failed units'])
        self.assertTrue(report['Service example'].startswith('REVIEW:'))
        self.assertTrue(report['Certificate sample.pem'].startswith('REVIEW:'))
        self.assertTrue(report['Nginx configuration'].startswith('PASS:'))
        self.assertNotIn('secret', str(report))
