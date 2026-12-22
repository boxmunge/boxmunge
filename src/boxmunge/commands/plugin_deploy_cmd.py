# SPDX-License-Identifier: Apache-2.0
"""Deploy-user selectors cross the root runner's bounded spool."""
import secrets
import sys
import time

from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.paths import BoxPaths, validate_project_name
from boxmunge.plugin_spool import Spool
from boxmunge.state import StateError


def cmd_plugin_deploy(args):
    _command('plugin-deploy', args, 'deploy')


def cmd_plugin_rollback(args):
    _command('plugin-rollback', args, 'rollback')


def cmd_plugin_update(args):
    _command('plugin-update', args, 'update')


def cmd_plugin_status(args):
    try:
        parsed = parse_args('plugin-status', args, min_positional=1, max_positional=1)
        name = parsed.positional[0]
        validate_project_name(name)
        result = Spool(BoxPaths()).last_result(name)
        suffix = f" (follow-up {result['id']} to {result['follow_up_to']})" if result and result.get('follow_up_to') else ''
        print(f"{name}: {result['status']}: {result['reason']}{suffix}" if result else f'{name}: no request result yet.')
        from boxmunge import plugin_redeploy as runner
        if not result or runner.SCAN_NOTICE not in result['reason']:
            from boxmunge.plugin_store import installed
            entry = installed(BoxPaths()).get(name)
            if entry and (entry.release or {}).get('kind') == 'source':
                print(runner.SCAN_NOTICE)
    except (OSError, ValueError, StateError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)


def _command(command, args, action):
    try:
        options = {'deploy': {'--ref', '--bundle'}, 'update': {'--version'}}.get(action, set())
        parsed = parse_args(command, args, min_positional=1, max_positional=1, options=options)
        if parsed.get('--ref') is not None and parsed.get('--bundle') is not None:
            usage_error(command, 'Choose --ref or --bundle.')
        if action == 'update' and parsed.get('--version') is None:
            usage_error(command, 'Name the release to install with --version X.Y.Z.')
        name = parsed.positional[0]
        validate_project_name(name)
        request = {'v': 1, 'id': secrets.token_hex(8), 'plugin': name, 'action': action}
        for option in sorted(options):
            if parsed.get(option) is not None:
                request[option[2:]] = parsed.get(option)
        spool = Spool(BoxPaths())
        spool.submit(request)
        print(f"Queued {action} for {name} ({request['id']}); waiting up to 15 minutes.", flush=True)
        status = wait_result(spool, request['id'])
    except (OSError, ValueError, StateError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
    sys.exit(0 if status == 'deployed' else 1)


def wait_result(spool, request_id):
    start, advised, last = time.monotonic(), False, None
    while time.monotonic() - start < 900:
        result = spool.result(request_id)
        if result is not None:
            print(f"{result['status']}: {result['reason']}", flush=True)
            return result['status']
        progress = spool.progress(request_id)
        if progress and progress != last:
            print(f"Runner: {progress}", flush=True)
            last = progress
        if not advised and not last and time.monotonic() - start >= 30:
            print('No runner response after 30 seconds. Check systemctl status boxmunge-plugin-runner.path', flush=True)
            advised = True
        time.sleep(1)
    print(f'Timed out waiting for {request_id}. Check systemctl status boxmunge-plugin-runner.path and plugin-status for the final result.', flush=True)
    return 'failed'
