# SPDX-License-Identifier: Apache-2.0
"""Root-only status screen administration through the operator client."""
import json
import os
import sys

from boxmunge.api.local_rpc import Operator
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge import ui_config
from boxmunge.state import StateError


def _days(parsed):
    value = parsed.get('--days')
    if value is None:
        return 30
    try:
        days = int(value)
    except ValueError:
        days = None
    if days not in (7, 30, 90, 365):
        print('ERROR: --days must be 7, 30, 90 or 365 (365 only for a screen limited to your networks).', file=sys.stderr)
        raise SystemExit(2)
    return days


def run(args, paths):
    if os.geteuid() != 0:
        raise PermissionError('Status screen administration needs root. Run sudo boxmunge-server ui walls.')
    if not args:
        usage_error('ui', 'Choose status screen list, revoke, create or extend.')
    operator = Operator()
    if args[0] == 'list':
        parsed = parse_args('ui', args[1:], flags={'--json'})
        if not ui_config.configured(paths):
            raise StateError('UI is not set up.')
        records = operator.walls('list')['walls']
        print(json.dumps(records, indent=2) if parsed.has('--json') else '\n'.join(
            f"{r['id']}  {r['host']}  {r['label']}  layout={r['layout']}  seen={r['seen']}  expires={r['expires']}"
            f"  displays={len(r['devices'])}" + (f"  only-from={','.join(r['allow'])}" if r.get('allow') else '')
            for r in records) or 'No status screens.')
    elif args[0] == 'revoke':
        parsed = parse_args('ui', args[1:], max_positional=1, flags={'--all'})
        if bool(parsed.positional) == parsed.has('--all'):
            usage_error('ui', 'Revoke one status screen id or use --all.')
        operator.walls('revoke', 'all' if parsed.has('--all') else parsed.positional[0])
        print('Status screens ended.' if parsed.has('--all') else 'Status screen ended.')
    elif args[0] == 'create':
        parsed = parse_args('ui', args[1:], min_positional=1, max_positional=1,
                            options={'--layout', '--project', '--label', '--days', '--credential'})
        if not all(parsed.get(key) for key in ('--layout', '--label', '--credential')):
            usage_error('ui', 'Create needs a plugin name, --layout, --label and --credential (from ui passkeys list).')
        params = {'plugin': parsed.positional[0], 'layout': parsed.get('--layout'), 'label': parsed.get('--label'),
                  'credential': parsed.get('--credential'), 'days': _days(parsed)}
        if parsed.get('--project'):
            params['project'] = parsed.get('--project')
        print(operator.walls('create', json.dumps(params))['url'])
    elif args[0] == 'extend':
        parsed = parse_args('ui', args[1:], min_positional=1, max_positional=1, options={'--days'})
        operator.walls('extend', json.dumps({'id': parsed.positional[0], 'days': _days(parsed)}))
        print('Status screen extended.')
    else:
        usage_error('ui', 'Choose status screen list, revoke, create or extend.')
