#!/usr/bin/python
"""Read-only checks for Debian/Ubuntu hosts. Return only selected settings."""
import ipaddress
import os
import re

from ansible.module_utils.basic import AnsibleModule


def check_ssh(run, report, user, address, connection):
    fields = connection.split()
    if not address and len(fields) == 4:
        address = fields[0]
    contexts = [('global', [])]
    if not address:
        report['SSH client address'] = 'UNKNOWN: set security_check_client_ip for Match Address'
        address = '192.0.2.1'
    ipaddress.ip_address(address)
    if not user:
        report['SSH login user'] = 'UNKNOWN: set security_check_user for Match User'
    for name in dict.fromkeys(['root', user]):
        if not name:
            continue
        if not re.fullmatch(r'[a-zA-Z0-9_.@-]+', name):
            raise ValueError('Invalid SSH user for connection context')
        spec = f'user={name},addr={address},host={address}'
        if len(fields) == 4 and fields[3].isdigit():
            ipaddress.ip_address(fields[2])
            spec += f',laddr={fields[2]},lport={fields[3]}'
        contexts.append((f'{name}@{address}', ['-C', spec]))

    for label, args in contexts:
        prefix = f'SSH [{label}] '
        code, output = run(['sshd', '-T'] + args)
        if code:
            report[prefix + 'policy'] = 'UNKNOWN: check sshd -t, host keys and permissions'
            continue
        settings = dict(line.split(None, 1) for line in output.splitlines()
                        if len(line.split(None, 1)) == 2)
        expected = {'passwordauthentication': 'no', 'kbdinteractiveauthentication': 'no',
                    'permitemptypasswords': 'no', 'strictmodes': 'yes'}
        if label == 'global' or label.startswith('root@'):
            expected['permitrootlogin'] = 'no'
        if not label.startswith('root@'):
            expected['pubkeyauthentication'] = 'yes'
        for key, wanted in expected.items():
            value = settings.get(key)
            if value is None:
                result = 'UNKNOWN: setting missing'
            elif value == wanted:
                result = f'PASS: {value}'
            else:
                result = f'REVIEW: {value}, expected {wanted}'
            report[prefix + key] = result


def collect(run, user, address, connection):
    report = {}
    check_ssh(run, report, user, address, connection)
    for unit in ('auditd.service', 'fail2ban.service', 'apt-daily-upgrade.timer'):
        code, state = run(['systemctl', 'is-active', unit])
        if code == 0 and state == 'active':
            report[unit] = 'PASS: active'
        elif state in ('inactive', 'failed', 'unknown', 'activating', 'deactivating'):
            report[unit] = 'REVIEW: ' + state
        else:
            report[unit] = 'UNKNOWN: cannot confirm service state'

    code, status = run(['ufw', 'status'])
    if not code and status.startswith('Status: active'):
        report['UFW'] = 'PASS: active'
    elif not code and status.startswith('Status: inactive'):
        report['UFW'] = 'REVIEW: inactive, verify other firewall controls'
    else:
        report['UFW'] = 'UNKNOWN: verify host or cloud firewall'

    code, setting = run(['apt-config', 'shell', 'AUTO', 'APT::Periodic::Unattended-Upgrade'])
    if code:
        report['APT unattended upgrades'] = 'UNKNOWN: apt-config unavailable'
    elif re.fullmatch(r"AUTO='(always|[1-9][0-9]*)'", setting):
        report['APT unattended upgrades'] = 'PASS: periodic upgrade setting enabled'
    else:
        report['APT unattended upgrades'] = 'REVIEW: periodic upgrades not confirmed'
    return report


def main():
    module = AnsibleModule(
        argument_spec=dict(connection=dict(type='str', default=''),
                           login_user=dict(type='str', default=''),
                           client_ip=dict(type='str', default='')),
        supports_check_mode=True,
    )

    def run(args):
        binary = module.get_bin_path(args[0])
        if not binary:
            return 127, ''
        code, out, _ = module.run_command([binary] + args[1:], environ_update={'LC_ALL': 'C'})
        return code, out.strip()

    try:
        user = module.params['login_user'] or os.environ.get('SUDO_USER', '')
        report = collect(run, user, module.params['client_ip'], module.params['connection'])
    except ValueError as exc:
        module.fail_json(msg=str(exc))
    findings = [key for key, value in report.items() if not value.startswith('PASS:')]
    module.exit_json(changed=False, report=report, findings=findings)


if __name__ == '__main__':
    main()
