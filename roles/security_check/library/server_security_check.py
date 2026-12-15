#!/usr/bin/python
"""Read-only checks for Debian/Ubuntu hosts. Return only selected settings."""
from collections import Counter
import glob
import grp
import hashlib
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


def collect(run, user, address, connection, baseline=None):
    baseline = baseline or {}
    units = ['auditd.service', 'fail2ban.service', 'apt-daily-upgrade.timer']
    for unit in baseline.get('required_services') or []:
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_@.-]*', unit):
            raise ValueError('Invalid required service name')
        units.append(unit if unit.endswith(('.timer', '.service')) else unit + '.service')
    report = {}
    check_ssh(run, report, user, address, connection)
    for unit in dict.fromkeys(units):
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

    if baseline.get('firewall_provider') == 'aws_security_group':
        report['Network / AWS security group'] = 'UNKNOWN: verify AWS rules separately'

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


def check_accounts(run, report, baseline=None):
    code, data = run(['getent', '-s', 'files', 'passwd'])
    records = [line.split(':') for line in data.splitlines()]
    accounts_ok = not code and records and all(len(row) == 7 for row in records)
    if not accounts_ok:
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
            allowed = (baseline or {}).get('allowed_' + group + '_users')
            if allowed is None:
                report[key] = 'REVIEW: confirm members ' + members if members else 'PASS: no listed members'
            elif not accounts_ok:
                report[key] = 'UNKNOWN: cannot verify primary groups'
            else:
                users = set(filter(None, members.split(',')))
                users.update(row[0] for row in records if row[3] == data.split(':')[2])
                unexpected = sorted(users.difference(allowed))
                report[key] = ('REVIEW: unexpected members ' + ', '.join(unexpected) if unexpected
                               else 'PASS: approved members ' + (', '.join(sorted(users)) or 'none'))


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


def check_listeners(run, report, ports, expected=None):
    code, data = run(['ss', '-H', '-lnt'])
    key = 'Network / wildcard TCP listeners'
    hits = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) < 5:
            code = 1
            continue
        host, _, port = fields[3].rpartition(':')
        if host in ('*', '0.0.0.0', '[::]', '::') and port.isdigit() and (expected is not None or int(port) in ports):
            hits.append(port)
    if expected is not None and not code:
        unexpected = sorted(set(map(int, hits)).difference(expected))
        report[key] = ('REVIEW: unexpected ports ' + ', '.join(map(str, unexpected)) if unexpected
                       else 'PASS: within allowed ports, external access unverified')
        return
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



ACCEPTED = re.compile(
    r'^Accepted ([\w/.-]+) for ([\w.@+-]+) from ([0-9a-fA-F:.]+) port \d+ ssh2(?:$|: (.*))')
FINGERPRINT = re.compile(r'(?<!\S)SHA256:[A-Za-z0-9+/]{43}(?!\S)')
SSH_LIMIT = 10000


def login_summary(report, lines, networks, trusted, reset_threshold):
    """Classify successful authentications, never correlating resets by timestamp."""
    entries = Counter()
    sources = Counter()
    resets = malformed = accepted = 0
    clipped = len(lines) > SSH_LIMIT
    for line in lines[-SSH_LIMIT:]:
        try:
            msg = json.loads(line)['MESSAGE']
            if not isinstance(msg, str):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            malformed += 1
            continue
        if msg.endswith('Connection reset by peer'):
            resets += 1
        if not msg.startswith('Accepted '):
            continue
        accepted += 1
        match = ACCEPTED.fullmatch(msg)
        if not match:
            malformed += 1
            continue
        method, user, source, detail = match.groups()
        try:
            ip = ipaddress.ip_address(source)
        except ValueError:
            malformed += 1
            continue
        # A certificate issuer's fingerprint cannot substitute for the login key.
        found = FINGERPRINT.search((detail or '').split(' CA ')[0]) if method == 'publickey' else None
        fp = found.group() if found else ''
        reasons = []
        if networks and not any(ip in net for net in networks):
            reasons.append('IP outside policy')
        if trusted and fp not in trusted:
            reasons.append('unlisted fingerprint' if fp else 'no verified fingerprint')
        if method != 'publickey':
            reasons.append('non-publickey login')
        sources[str(ip)] += 1
        entries[(user, str(ip), method, fp, tuple(reasons))] += 1

    status = 'UNKNOWN' if malformed or clipped else 'PASS'
    if any(entry[-1] for entry in entries):
        status = 'REVIEW'
    elif accepted and not (networks or trusted):
        status = 'UNKNOWN'
    policy = ', '.join(name for name, enabled in [('IP', networks), ('fingerprint', trusted)] if enabled)
    report['SSH accepted (24h)'] = f'{status}: {accepted} successful, policy: {policy or "not configured"}'
    if sources:
        report['SSH source totals (24h)'] = status + ': ' + ', '.join(
            f'{addr}={n}' for addr, n in sources.most_common())
    if malformed or clipped:
        report['SSH journal coverage'] = (f'UNKNOWN: last {min(len(lines), SSH_LIMIT)} SSH records, '
                                          f'truncated={clipped}, unparsed={malformed}')
    reset_state = 'REVIEW' if resets >= reset_threshold else 'UNKNOWN' if clipped or malformed else 'PASS'
    report['SSH resets (24h)'] = f'{reset_state}: {resets} connection resets (threshold {reset_threshold})'
    for (user, ip, method, fp, reasons), count in entries.items():
        key = f'SSH login / {user} / {ip} / {method} / {fp or "no fingerprint"}'
        result = 'REVIEW' if reasons else 'PASS' if networks or trusted else 'UNKNOWN'
        note = ', '.join(reasons) if reasons else ('policy matched' if networks or trusted else 'no allowlist')
        report[key] = f'{result}: {count} successful, {note}'


def check_login_history(run, report, params):
    networks = [ipaddress.ip_network(ip, strict=True) for ip in params['allowed_ips']]
    trusted = set(params['allowed_fingerprints'])
    if any(not FINGERPRINT.fullmatch(fp) for fp in trusted):
        raise ValueError('Expected OpenSSH SHA256 public key fingerprints')
    if params['reset_threshold'] < 1:
        raise ValueError('SSH reset threshold must be positive')
    rc, data = run(['journalctl', '--quiet', '--no-pager', '--since=-24h',
                    '--lines=' + str(SSH_LIMIT + 1), '--output=json', '--output-fields=MESSAGE',
                    '_COMM=sshd', '_COMM=sshd-session', '_COMM=sshd-auth'])
    if rc or not data:
        report['SSH journal coverage'] = 'UNKNOWN: no readable SSH records in the last 24 hours'
    else:
        login_summary(report, data.splitlines(), networks, trusted, params['reset_threshold'])

    rc, output = run(['fail2ban-client', 'status', 'sshd'])
    current = re.search(r'Currently banned:\s*(\d+)', output)
    total = re.search(r'Total banned:\s*(\d+)', output)
    report['Fail2Ban / sshd jail'] = (
        f'PASS: active, currently banned={current[1]}, jail total={total[1]}'
        if not rc and current and total else 'UNKNOWN: cannot verify sshd jail and ban counts')


def policy_ids(baseline, ports):
    """Compare policy changes without copying private allowlists to reports."""
    expected = baseline.get('expected_ports')
    rules = {
        'Accounts / sudo group': baseline.get('allowed_sudo_users'),
        'Accounts / docker group': baseline.get('allowed_docker_users'),
        'Network / wildcard TCP listeners': (
            ['watch', sorted(ports)] if expected is None else ['allow', sorted(expected)]),
    }
    return {key: hashlib.sha256(json.dumps(rule).encode()).hexdigest()
            for key, rule in rules.items() if rule is not None}


def main():
    module = AnsibleModule(
        argument_spec=dict(connection=dict(type='str', default=''),
                           login_user=dict(type='str', default=''),
                           client_ip=dict(type='str', default=''),
                           baseline=dict(type='dict', default={}, options=dict(
                               allowed_sudo_users=dict(type='list', elements='str'),
                               allowed_docker_users=dict(type='list', elements='str'),
                               expected_ports=dict(type='list', elements='int'),
                               required_services=dict(type='list', elements='str'),
                               firewall_provider=dict(type='str', choices=['ufw', 'aws_security_group']))),
                           ports=dict(type='list', elements='int', required=True),
                           allowed_ips=dict(type='list', elements='str', default=[]),
                           allowed_fingerprints=dict(type='list', elements='str', default=[]),
                           reset_threshold=dict(type='int', default=100),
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
        baseline = module.params['baseline']
        if any(not 1 <= port <= 65535 for port in baseline.get('expected_ports') or []):
            raise ValueError('Expected ports must be between 1 and 65535')
        report = collect(run, user, module.params['client_ip'], module.params['connection'], baseline)
        check_login_history(run, report, module.params)
    except ValueError as exc:
        module.fail_json(msg=str(exc))
    check_accounts(run, report, baseline)
    check_files(report)
    check_listeners(run, report, module.params['ports'], baseline.get('expected_ports'))
    check_updates(run, report)
    if module.params['docker']:
        check_docker(run, report)
    summary = {state: sum(v.startswith(state + ':') for v in report.values())
               for state in ('PASS', 'REVIEW', 'UNKNOWN')}
    findings = [key for key, value in report.items() if not value.startswith('PASS:')]
    module.exit_json(changed=False, summary=summary, report=report, findings=findings,
                     policy_ids=policy_ids(baseline, module.params['ports']))


if __name__ == '__main__':
    main()
