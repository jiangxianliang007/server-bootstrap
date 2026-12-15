"""Controller-only presentation. Keep the original findings for strict mode."""
import re
from collections import defaultdict

from ansible.errors import AnsibleFilterError

LEVELS = ('HIGH', 'WARN', 'UNKNOWN', 'INFO', 'PASS')
SSH_SETTING = re.compile(r'^SSH \[(.+)\] (\w+)$')
TIPS = {
    'SSH policy': 'Verify sshd -T for the affected user and address. Test a second key login before changes.',
    'SSH activity': 'Verify the source and key against trusted records. Review the SSH journal before changing policy.',
    'Accounts': 'Confirm membership and privileges against approved administrators.',
    'Permissions': 'Inspect ownership and mode against the host baseline.',
    'Network': 'Check firewall rules and expected interfaces. A wildcard listener alone does not prove exposure.',
    'Docker': 'Inspect the affected container or daemon and compare with its deployment settings.',
    'Updates': 'Check APT metadata and schedule updates or a required reboot during maintenance.',
    'Services': 'Check the unit status and journal on the host.',
    'Storage': 'Inspect free space, inodes and mount availability before cleanup.',
    'Resources': 'Compare with recent load and memory trends.',
    'System': 'Check the corresponding host logs and configuration.',
}


def category(name):
    if SSH_SETTING.match(name) or name in ('SSH login user', 'SSH client address'):
        return 'SSH policy'
    if name.startswith(('SSH ', 'Fail2Ban')):
        return 'SSH activity'
    if name.startswith(('Disk ', 'Inodes ', 'Mount ')):
        return 'Storage'
    if name.startswith(('CPU', 'Memory', 'Load', 'Swap')):
        return 'Resources'
    if name.startswith(('APT', 'apt-', 'Updates', 'Reboot')):
        return 'Updates'
    if name.startswith(('Network', 'UFW')):
        return 'Network'
    if name.startswith(('Service ', 'Failed units', 'Nginx', 'Certificate ')) or name.endswith('.service'):
        return 'Services'
    if name.startswith('Docker'):
        return 'Docker'
    return name.split(' / ')[0] if name.startswith(('Accounts / ', 'Permissions / ')) else 'System'


def severity(name, value):
    status, _, detail = value.partition(': ')
    if status == 'PASS':
        return 'INFO' if name.startswith(('SSH accepted', 'SSH source totals', 'SSH resets')) else 'PASS'
    if status != 'REVIEW':
        return 'UNKNOWN'
    if (name in ('Accounts / UID 0', 'Accounts / empty passwords', 'Docker / privileged')
            or name.startswith(('SSH login / ', 'Kernel OOM'))
            or (name.endswith(('] permitrootlogin', '] permitemptypasswords')) and detail.startswith('yes'))
            or (name.startswith('Journal errors') and 'storage error=' in detail)):
        return 'HIGH'
    return 'WARN'


def view(report, mode='summary'):
    if mode not in ('summary', 'issues', 'full'):
        raise AnsibleFilterError('Report mode must be summary, issues or full')
    levels = {key: severity(key, value) for key, value in report.items()}
    has_logins = any(k.startswith('SSH login / ') for k in report)
    groups = defaultdict(list)
    for key in report:
        match = SSH_SETTING.match(key)
        if mode != 'full' and match:
            label = 'SSH / ' + match[2]
        elif mode != 'full' and key.startswith('Permissions / ') and levels[key] == 'PASS':
            label = 'File permissions'
        elif mode != 'full' and key == 'SSH source totals (24h)' and has_logins:
            continue
        else:
            label = key
        groups[label].append(key)

    rows = []
    for label, keys in groups.items():
        level = min((levels[k] for k in keys), key=LEVELS.index)
        if mode == 'issues' and level in ('PASS', 'INFO'):
            continue
        group = category(keys[0])
        details = []
        login = None
        text = report[keys[0]].partition(': ')[2]
        if label == 'File permissions':
            text = f'{len(keys)} files passed'
            details = [f'{k} · {report[k]}' for k in keys]
        elif len(keys) > 1 and len({report[k] for k in keys}) > 1:
            details = [f'{SSH_SETTING.match(k)[1]} · {report[k]}' for k in keys]
            text = 'Settings differ'
        elif label.startswith('SSH login / '):
            _, user, address, method, fingerprint = label.split(' / ', 4)
            short = fingerprint if len(fingerprint) <= 24 else fingerprint[:15] + '…' + fingerprint[-6:]
            login = dict(user=user, address=address, method=method, fingerprint=fingerprint, short=short)
            if mode != 'full':
                label = f'{user} · {address} · {method} · {short}'
        if mode != 'full':
            label = label.removeprefix(group + ' / ').removeprefix('SSH / ')
        tip = TIPS[group] if level in ('HIGH', 'WARN', 'UNKNOWN') else ''
        rows.append(dict(name=label, level=level, group=group, text=text,
                         details=details, login=login, tip=tip))
    rows.sort(key=lambda row: (LEVELS.index(row['level']), row['group'], row['name']))
    # Show repeated guidance once within each severity band.
    seen = set()
    for row in rows:
        pair = (row['level'], row['tip'])
        if pair in seen:
            row['tip'] = ''
        seen.add(pair)
    return dict(rows=rows, severity=levels)


class FilterModule:
    def filters(self):
        return {'bootstrap_report_view': view}
