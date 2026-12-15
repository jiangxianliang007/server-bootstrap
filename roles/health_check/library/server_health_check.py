#!/usr/bin/python
"""Local Linux health snapshot. Do not return raw logs or container configuration."""
from collections import Counter
import json
import os
import re
import subprocess
import time
from pathlib import Path

from ansible.module_utils.basic import AnsibleModule


def run(*args):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=dict(os.environ, LC_ALL='C'), timeout=15, text=True,
                                errors='replace')
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 127, ''


def percent(used, total, limit):
    if total <= 0 or not 0 <= used <= total:
        return 'UNKNOWN: invalid counters'
    value = 100 * used / total
    state = 'REVIEW' if value >= limit else 'PASS'
    return f'{state}: {value:.1f}% (threshold {limit}%)'


def cpu_ticks():
    ticks = [int(x) for x in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
    return sum(ticks), ticks[3] + ticks[4]


def resources(report, p):
    try:
        start, idle = cpu_ticks()
        time.sleep(1)
        end, idle_end = cpu_ticks()
        report['CPU busy'] = percent(end - start - idle_end + idle, end - start, p['cpu'])
        load = os.getloadavg()[0]
        count = os.cpu_count() or 1
        report['Load (1 min)'] = ('REVIEW' if load > count else 'PASS') + f': {load:.2f} / {count} CPUs'
    except (OSError, ValueError, IndexError):
        report['CPU busy'] = 'UNKNOWN: counters unavailable'
    try:
        mem = {row.split(':')[0]: int(row.split()[1])
               for row in Path('/proc/meminfo').read_text().splitlines()}
        report['Memory'] = percent(mem['MemTotal'] - mem['MemAvailable'], mem['MemTotal'], p['memory'])
        report['Swap'] = (percent(mem['SwapTotal'] - mem['SwapFree'], mem['SwapTotal'], p['swap'])
                          if mem['SwapTotal'] else 'PASS: no swap configured')
    except (OSError, KeyError, IndexError, ValueError):
        report['Memory'] = 'UNKNOWN: counters unavailable'

    try:
        counters = [row.split(':', 1)[1].split() for row in Path('/proc/net/dev').read_text().splitlines()[2:]
                    if row.split(':', 1)[0].strip() != 'lo']
        errors = sum(int(row[2]) + int(row[10]) for row in counters)
        report['Network errors'] = (f'REVIEW: {errors} cumulative RX/TX errors' if errors
                                    else 'PASS: no interface errors')
    except (OSError, ValueError, IndexError):
        report['Network errors'] = 'UNKNOWN: counters unavailable'

    for path in p['mounts']:
        if not os.path.isabs(path) or not os.path.ismount(path):
            report['Mount ' + path] = 'REVIEW: expected mount missing'
            continue
        try:
            fs = os.statvfs(path)
            used = fs.f_blocks - fs.f_bfree
            report['Disk ' + path] = percent(used, used + fs.f_bavail, p['disk'])
            report['Inodes ' + path] = percent(fs.f_files - fs.f_ffree, fs.f_files, p['inode'])
        except OSError:
            report['Disk ' + path] = 'UNKNOWN: cannot read filesystem'


def docker_status(report):
    docker = ['docker', '--host', 'unix:///var/run/docker.sock']
    rc, ids = run(*docker, 'ps', '-aq', '--no-trunc')
    if rc:
        report['Docker'] = 'UNKNOWN: local daemon unavailable'
        return
    if not ids:
        report['Docker'] = 'PASS: no containers'
        return
    fmt = '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.RestartCount}}'
    for cid in ids.splitlines():
        if not re.fullmatch('[0-9a-f]{64}', cid):
            report['Docker'] = 'UNKNOWN: invalid container list'
            return
        rc, data = run(*docker, 'inspect', '--type', 'container', '--format', fmt, cid)
        label = 'Docker ' + cid[:12]
        fields = data.split()
        if rc or len(fields) != 3 or not fields[2].isdigit():
            report[label] = 'UNKNOWN: inspection failed'
            continue
        state, health, restarts = fields
        ok = state == 'running' and health in ('none', 'healthy') and restarts == '0'
        report[label] = ('PASS' if ok else 'REVIEW') + f': {state}, health={health}, restarts={restarts}'



def journal_summary(data, reset_threshold=100):
    """Return counts only. Avoid including message text or service arguments."""
    lines = data.splitlines()
    groups = Counter()
    for line in lines[-100:]:
        try:
            row = json.loads(line)
            comm = row.get('_COMM', '')
            msg = row.get('MESSAGE')
            if not isinstance(msg, str):
                raise ValueError
            if (comm in ('sshd', 'sshd-session', 'sshd-auth')
                    and msg.endswith('Connection reset by peer') and row.get('PRIORITY') == '3'):
                label = 'SSH reset'
            elif 'I/O error' in msg or 'Read-only file system' in msg:
                label = 'storage error'
            elif 'Out of memory:' in msg or 'oom-kill:' in msg:
                label = 'OOM'
            elif comm in ('sshd', 'sshd-session', 'sshd-auth'):
                label = 'other SSH error'
            elif comm == 'systemd':
                label = 'systemd error'
            else:
                label = 'other error'
        except (ValueError, AttributeError):
            label = 'unparsed'
        groups[label] += 1
    if not groups:
        return 'PASS: none'
    clipped = len(lines) > 100
    review = clipped or set(groups) != {'SSH reset'} or groups['SSH reset'] >= reset_threshold
    status = 'REVIEW' if review else 'PASS'
    detail = ', '.join(f'{label}={n}' for label, n in groups.most_common())
    return f'{status}: {"last 100, truncated" if clipped else len(lines)} records, {detail}'


def reboot_reason():
    if not Path('/run/reboot-required').exists():
        return 'PASS: none'
    try:
        names = Path('/run/reboot-required.pkgs').read_text().splitlines()
    except (OSError, UnicodeError):
        names = []
    packages = sorted({name for name in names if re.fullmatch(r'[a-z0-9][a-z0-9+.:_-]*', name)})
    return (f'REVIEW: reboot requested, running kernel {os.uname().release}, '
            f'packages: {", ".join(packages) or "unavailable"}')


def system_checks(report, p):
    rc, failed = run('systemctl', 'list-units', '--failed', '--plain', '--no-legend', '--no-pager')
    report['Failed units'] = ('UNKNOWN: systemd unavailable' if rc else
                              'REVIEW: ' + ', '.join(line.split()[0] for line in failed.splitlines() if line.strip())
                              if failed else 'PASS: none')
    for unit in p['services']:
        rc, state = run('systemctl', 'is-active', '--', unit)
        report['Service ' + unit] = ('PASS: active' if not rc and state == 'active' else
                                     'REVIEW: ' + state if state else 'UNKNOWN: no status')
    rc, sync = run('timedatectl', 'show', '-p', 'NTPSynchronized', '--value')
    report['Time sync'] = ('UNKNOWN: no status' if rc or sync not in ('yes', 'no') else
                           'PASS: synchronized' if sync == 'yes' else 'REVIEW: unsynchronized')
    rc, logs = run('journalctl', '--since=-24h', '--priority=err', '--no-pager', '--quiet',
                   '--lines=101', '--output=json', '--output-fields=PRIORITY,_COMM,MESSAGE')
    report['Journal errors (24h)'] = 'UNKNOWN: journal unavailable' if rc else journal_summary(
        logs, p.get('reset_threshold', 100))
    rc, oom = run('journalctl', '--since=-24h', '--dmesg', '--no-pager', '--quiet',
                  '--lines=1', '--grep=Out of memory:|oom-kill:|Killed process', '--output=cat')
    report['Kernel OOM (current boot, 24h)'] = ('REVIEW: OOM event found' if oom else
                                                'PASS: no matches' if rc in (0, 1) else
                                                'UNKNOWN: journal unavailable')
    rc, recent = run('journalctl', '--no-pager', '--quiet', '--lines=1', '--output=json',
                     '--output-fields=PRIORITY')
    if rc or not recent:
        report['Journal errors (24h)'] = 'UNKNOWN: no readable journal'
        report['Kernel OOM (current boot, 24h)'] = 'UNKNOWN: no readable journal'
    report['Reboot marker'] = reboot_reason()
    if p['nginx']:
        rc, _ = run(p['nginx_binary'], '-t')
        report['Nginx configuration'] = ('UNKNOWN: binary unavailable' if rc == 127 else
                                         'REVIEW: validation failed' if rc else 'PASS: valid')
    for path in p['certificates']:
        rc, msg = run('openssl', 'x509', '-in', path, '-noout', '-checkend', str(p['cert_days'] * 86400))
        report['Certificate ' + path] = ('PASS: outside expiry window' if not rc else
                                         'REVIEW: expired or expiring soon' if 'will expire' in msg
                                         else 'UNKNOWN: cannot check certificate')
    if p['docker'] == 'true' or (p['docker'] == 'auto' and os.path.exists('/var/run/docker.sock')):
        docker_status(report)


def main():
    spec = {name: dict(type='int', required=True) for name in ('cpu', 'memory', 'swap', 'disk', 'inode', 'cert_days')}
    spec.update({name: dict(type='list', elements='str', required=True)
                 for name in ('mounts', 'services', 'certificates')})
    spec.update(reset_threshold=dict(type='int', default=100),
                docker=dict(choices=['auto', 'true', 'false']), nginx=dict(type='bool'),
                nginx_binary=dict(type='path'))
    module = AnsibleModule(argument_spec=spec, supports_check_mode=True)
    p = module.params
    if p['reset_threshold'] < 1:
        module.fail_json(msg='SSH reset threshold must be positive')
    if p['cert_days'] < 0 or any(not 0 < p[name] <= 100 for name in ('cpu', 'memory', 'swap', 'disk', 'inode')):
        module.fail_json(msg='Use thresholds from 1 to 100 and non-negative certificate days.')
    report = {}
    resources(report, p)
    system_checks(report, p)
    summary = {state: sum(v.startswith(state + ':') for v in report.values())
               for state in ('PASS', 'REVIEW', 'UNKNOWN')}
    module.exit_json(changed=False, report=report, summary=summary,
                     findings=[key for key, value in report.items() if not value.startswith('PASS:')])


if __name__ == '__main__':
    main()
