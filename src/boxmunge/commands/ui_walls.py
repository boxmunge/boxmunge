# SPDX-License-Identifier: Apache-2.0
"""Root-only status screen administration through the operator client."""
import json
import os

from boxmunge.api.local_rpc import Operator
from boxmunge.commands.argv import parse_args, usage_error


def run(args, paths):
    if os.geteuid() != 0:
        raise PermissionError('Status screen administration needs root. Run sudo boxmunge-server ui walls.')
    if not args:
        usage_error('ui', 'Choose status screen list, revoke, create or extend.')
    operator = Operator()
    if args[0] == 'list':
        parsed = parse_args('ui', args[1:], flags={'--json'})
        records = operator.walls('list')['walls']
        print(json.dumps(records, indent=2) if parsed.has('--json') else '\n'.join(
            f"{r['id']}  {r['host']}  {r['label']}  layout={r['layout']}  seen={r['seen']}  expires={r['expires']}"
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
                  'credential': parsed.get('--credential'), 'days': int(parsed.get('--days') or 30)}
        if parsed.get('--project'):
            params['project'] = parsed.get('--project')
        print(operator.walls('create', json.dumps(params))['url'])
    elif args[0] == 'extend':
        parsed = parse_args('ui', args[1:], min_positional=1, max_positional=1, options={'--days'})
        operator.walls('extend', json.dumps({'id': parsed.positional[0], 'days': int(parsed.get('--days') or 30)}))
        print('Status screen extended.')
    else:
        usage_error('ui', 'Choose status screen list, revoke, create or extend.')
