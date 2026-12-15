"""Offline report comparison. Only explicit passing results can resolve a finding."""
import json
import re

STAMP = re.compile(r'\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_\d{6}')
ISSUES = {'HIGH', 'WARN', 'UNKNOWN'}


def history(root, kind):
    return sorted(p for p in root.glob('*/' + kind + '.json')
                  if STAMP.fullmatch(p.parent.name) and not p.parent.is_symlink() and p.is_file())


def read(path):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or not data:
        raise ValueError(f'Invalid report: {path}')
    for host, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError(f'Invalid host entry in {path}')
        if 'error' in entry:
            continue
        report = entry.get('report')
        levels = entry.get('severity', {})
        if (not isinstance(entry.get('policy_ids', {}), dict)
                or not isinstance(report, dict) or not report or not isinstance(levels, dict)
                or not all(isinstance(v, str) for v in report.values())):
            raise ValueError(f'Invalid checks in {path}')
    return data


def level(entry, key):
    status = entry['report'][key].partition(':')[0]
    label = entry.get('severity', {}).get(key)
    if status == 'PASS':
        return 'INFO' if label == 'INFO' else 'PASS'
    if status == 'REVIEW':
        return 'HIGH' if label == 'HIGH' else 'WARN'
    return 'UNKNOWN'


def compare(before, after, issues=False):
    for host in sorted(before.keys() | after.keys()):
        old, new = before.get(host, {}), after.get(host, {})
        if not new or 'error' in new:
            yield dict(host=host, state='UNAVAILABLE' if new else 'MISSING_HOST')
            continue
        if not old or 'error' in old:
            yield dict(host=host, state='RESTORED_HOST' if old else 'NEW_HOST')
            old = {}
        previous = old.get('report', {})
        current = new['report']
        for key in sorted(previous.keys() | current.keys()):
            a = level(old, key) if key in previous else None
            b = level(new, key) if key in current else None
            if b is None:
                state = 'MISSING_CHECK'
            elif a and old.get('policy_ids', {}).get(key) != new.get('policy_ids', {}).get(key):
                state = 'POLICY_CHANGED'
            elif issues and a not in ISSUES and b not in ISSUES:
                continue
            elif a is None:
                state = 'NEW_CHECK'
            elif b == 'UNKNOWN':
                state = ('UNKNOWN' if a != b else
                         'ONGOING' if previous[key] == current[key] else 'CHANGED')
            elif a == 'UNKNOWN':
                state = 'VERIFIED'
            elif a in ISSUES and b not in ISSUES:
                state = 'RESOLVED'
            elif a not in ISSUES and b in ISSUES:
                state = 'NEW'
            elif a == 'WARN' and b == 'HIGH':
                state = 'ESCALATED'
            elif a != b or previous[key] != current[key]:
                state = 'CHANGED'
            elif b in ISSUES:
                state = 'ONGOING'
            else:
                continue
            yield dict(host=host, state=state, check=key, before=previous.get(key),
                       after=current.get(key), old_level=a, level=b)
