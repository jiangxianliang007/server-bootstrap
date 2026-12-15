#!/usr/bin/python
"""Read-only checks for Debian/Ubuntu hosts. Return only selected settings."""
import glob
import grp
import ipaddress
import json
import stat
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



def review(items):
    items = sorted(set(items))
    return 'REVIEW: ' + ', '.join(items) if items else 'PASS: none found'


def check_accounts(run, report):
    code, data = run(['getent', '-s', 'files', 'passwd'])
    records = [line.split(':') for line in data.splitlines()]
    if code or not records or any(len(row) != 7 for row in records):
        report['Accounts / UID 0'] = 'UNKNOWN: local account list unavailable'
    else:
        roots = sorted(row[0] for row in records if row[2] == '0')
        report['Accounts / UID 0'] = ('PASS: root only' if roots == ['root'] else
                                      'REVIEW: ' + (', '.join(roots) or 'root missing'))

    # passwd -S exposes status flags without returning password hashes.
    code, data = run(['passwd', '-S', '-a'])
    statuses = [line.split() for line in data.splitlines()]
    if code or not statuses or any(len(row) < 2 or row[1] not in ('L', 'P', 'NP')
                                   for row in statuses):
        report['Accounts / empty passwords'] = 'UNKNOWN: cannot read password status'
    else:
        report['Accounts / empty passwords'] = review(row[0] for row in statuses if row[1] == 'NP')

    for group in ('sudo', 'docker'):
        code, data = run(['getent', 'group', group])
        key = 'Accounts / ' + group + ' group'
        if code == 2:
            report[key] = 'PASS: group absent'
        elif code or len(data.split(':')) != 4:
            report[key] = 'UNKNOWN: group lookup failed'
        else:
            members = data.split(':')[3]
            report[key] = 'REVIEW: confirm members ' + members if members else 'PASS: no listed members'


def check_files(report):
    for path, allowed in [('/etc/passwd', 0o644), ('/etc/group', 0o644),
                          ('/etc/shadow', 0o640), ('/etc/gshadow', 0o640),
                          ('/etc/sudoers', 0o440), ('/etc/ssh/sshd_config', 0o644)]:
        key = 'Permissions / ' + path
        try:
            info = os.lstat(path)
            mode = stat.S_IMODE(info.st_mode)
            valid = stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not mode & ~allowed
            if path in ('/etc/shadow', '/etc/gshadow') and mode & 0o040:
                valid = valid and grp.getgrgid(info.st_gid).gr_name in ('root', 'shadow')
            report[key] = ('PASS' if valid else 'REVIEW') + f': {mode:04o} uid={info.st_uid} gid={info.st_gid}'
        except (OSError, KeyError):
            report[key] = 'UNKNOWN: file or group unavailable'


def check_listeners(run, report, ports):
    code, data = run(['ss', '-H', '-lnt'])
    key = 'Network / wildcard TCP listeners'
    hits = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) < 5:
            code = 1
            continue
        host, _, port = fields[3].rpartition(':')
        if host in ('*', '0.0.0.0', '[::]', '::') and port.isdigit() and int(port) in ports:
            hits.append(port)
    report[key] = 'UNKNOWN: ss unavailable or invalid output' if code else review(hits)


def check_updates(run, report):
    key = 'Updates / security candidates'
    code, data = run(['apt', 'list', '--upgradable'])
    if code or not glob.glob('/var/lib/apt/lists/*_Packages*'):
        report[key] = 'UNKNOWN: APT indexes unavailable'
    else:
        packages = [line.split('/', 1)[0] for line in data.splitlines()
                    if '/' in line and '-security' in line.split()[0]]
        report[key] = review(packages)
    report['Updates / reboot marker'] = ('REVIEW: reboot requested' if os.path.exists(
        '/run/reboot-required') else 'PASS: no reboot marker')


# Select only fields needed for checks. Never return inspect output to Ansible.
DOCKER_FIELDS = ('HostConfig.Privileged', 'HostConfig.NetworkMode', 'Config.User',
                 'Mounts', 'NetworkSettings.Ports', 'HostConfig.LogConfig.Type')
DOCKER_FORMAT = ', '.join('{{json .' + field + '}}' for field in DOCKER_FIELDS)
DOCKER_FORMAT += ', {{json (index .HostConfig.LogConfig.Config "max-size")}}'


def check_docker(run, report):
    docker = ['docker', '--host', 'unix:///var/run/docker.sock']
    code, ids = run(docker + ['ps', '-q', '--no-trunc'])
    if code:
        report['Docker / running containers'] = 'UNKNOWN: local Docker unavailable'
        return
    if not ids:
        report['Docker / running containers'] = 'PASS: no running containers'
        return
    incomplete = []
    checks = {key: [] for key in ('privileged', 'host network', 'root or default user',
                                  'socket mounts', 'sensitive mounts', 'wildcard published ports',
                                  'json-file without size limit')}
    for cid in ids.splitlines():
        if not re.fullmatch('[0-9a-f]{64}', cid):
            report['Docker / running containers'] = 'UNKNOWN: invalid container ID'
            return
        code, data = run(docker + ['inspect', '--type', 'container', '--format', DOCKER_FORMAT, cid])
        try:
            if code:
                raise ValueError
            privileged, network, user, mounts, ports, driver, size = json.loads('[' + data + ']')
            flags = {
                'privileged': privileged,
                'host network': network == 'host',
                'root or default user': user.split(':')[0] in ('', 'root', '0'),
                'socket mounts': any(m['Source'].endswith('/docker.sock') for m in mounts or []),
                'sensitive mounts': any(m['Source'] == '/' or m['Source'].startswith(
                    ('/etc/', '/proc/', '/sys/', '/root/', '/var/lib/docker/containers/'))
                    or m['Source'] in ('/etc', '/root', '/proc', '/sys', '/var/lib/docker',
                                       '/run', '/var/run') for m in mounts or []),
                'wildcard published ports': any(b['HostIp'] in ('', '0.0.0.0', '::')
                                                for bindings in (ports or {}).values()
                                                for b in bindings or []),
                'json-file without size limit': driver == 'json-file' and size in ('', '-1', None),
            }
        except (TypeError, ValueError, KeyError, AttributeError):
            incomplete.append(cid[:12])
            continue
        for key, flagged in flags.items():
            if flagged:
                checks[key].append(cid[:12])
    for key, items in checks.items():
        report['Docker / ' + key] = (review(items) if items or not incomplete
                                    else 'UNKNOWN: inspection incomplete')
    if incomplete:
        report['Docker / running containers'] = 'UNKNOWN: could not inspect ' + ', '.join(incomplete)


def main():
    module = AnsibleModule(
        argument_spec=dict(connection=dict(type='str', default=''),
                           login_user=dict(type='str', default=''),
                           client_ip=dict(type='str', default=''),
                           ports=dict(type='list', elements='int', required=True),
                           docker=dict(type='bool', default=True)),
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
    check_accounts(run, report)
    check_files(report)
    check_listeners(run, report, module.params['ports'])
    check_updates(run, report)
    if module.params['docker']:
        check_docker(run, report)
    summary = {state: sum(v.startswith(state + ':') for v in report.values())
               for state in ('PASS', 'REVIEW', 'UNKNOWN')}
    findings = [key for key, value in report.items() if not value.startswith('PASS:')]
    module.exit_json(changed=False, summary=summary, report=report, findings=findings)


if __name__ == '__main__':
    main()
