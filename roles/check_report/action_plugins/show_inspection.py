"""Emit report lines using Ansible's terminal colors without replacing stdout callbacks."""
from collections import Counter
from ansible.plugins.action import ActionBase
from ansible.utils.display import Display

display = Display()
STYLES = {'HIGH': ('🔴', 'red'), 'WARN': ('🟡', 'yellow'), 'UNKNOWN': ('⚪', 'dark gray'),
          'INFO': ('🔵', 'blue'), 'PASS': ('🟢', 'green')}


class ActionModule(ActionBase):
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        if self._task.no_log:
            return result
        args = self._task.args
        rows = args['rows']
        counts = Counter(row['level'] for row in rows)
        total = '  '.join(f'{level} {counts[level]}' for level in STYLES if counts[level])
        display.display(f"{task_vars['inventory_hostname']} · {args['kind']} · {total or 'No issues'}")
        for row in rows:
            icon, color = STYLES[row['level']]
            line = f"{icon} {row['level']:<7} {row['group']} | {row['name']} — {row['text']}"
            if row['details'] and (row['text'] == 'Settings differ' or args['mode'] == 'full'):
                line += ' · ' + ' / '.join(row['details'])
            display.display(''.join(c if c.isprintable() else ' ' for c in line), color=color)
        return result
