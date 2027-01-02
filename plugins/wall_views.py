# SPDX-License-Identifier: Apache-2.0
"""Closed projections and bound panel reads for status screen serving code."""
import json
import math
import re

SAFE_SOURCES = frozenset({'status.get', 'health.get', 'jobs.list', 'job.get', 'project.get',
                          'backups.list', 'app.data', 'appearance.get', 'themes.list',
                          'metrics.get', 'traffic.get', 'usage.get'})
SAFE_PANEL_TYPES = frozenset({'stat', 'sparkline', 'heading', 'health-strip', 'table',
                              'timeline', 'status-grid', 'chart', 'feed', 'donut'})
MAX_ROWS = 50
SOURCE_PARAMS = {
    'status.get': {'project'}, 'health.get': set(), 'jobs.list': {'project', 'limit'},
    'job.get': {'id'}, 'project.get': {'project'}, 'backups.list': {'project'},
    'app.data': {'project', 'name', 'arguments'}, 'appearance.get': set(), 'themes.list': set(),
    'metrics.get': {'project', 'limit'}, 'traffic.get': {'project'}, 'usage.get': {'window'},
}
APP_DATA_NAME = re.compile(r'[a-z][a-z0-9_]{0,62}')
MAX_ARGUMENTS = 16384
USAGE_WINDOWS = ('24h', '7d', '30d')
LIMITED = frozenset({'jobs.list', 'metrics.get'})   # sources whose `limit` param is clamped to MAX_ROWS
# Owner-only panel types and sources never reach a status screen; these are the words for that.
NOT_SHOWN_TYPE = 'This panel type is not shown on a status screen.'
NOT_SHOWN_SOURCE = 'This source is not shown on a status screen; sensitive reads need a passkey each time.'
NOT_SHOWN_PARAMS = 'These read parameters are not shown on a status screen.'
NOT_SHOWN_ACTION = 'Action panels show a label and risk only on a status screen.'
# A status screen names what a check protects, never the product behind it. Every health check
# is classified here (a guard test enforces it); anything unlisted shows as GENERIC_CHECK.
GENERIC_CHECK = 'Platform check'
CHECK_LABELS = {label: tuple(names.split()) for label, names in {
    'Firewall': 'ufw crowdsec-firewall crowdsec-bouncer',
    'Intrusion blocking': 'crowdsec crowdsec-online crowdsec-sshd',
    'Login protection': 'fail2ban trusted-addresses',
    'File integrity': 'aide',
    'SSH settings': 'sshd-hardening sshd-deploy-env deploy-keys',
    'Audit log': 'audit-log auditd operational-log recent-errors',
    'Certificates': 'certificates',
    'Backups': 'backup-freshness backup-signing offsite-backup offsite-retention retention-bounds retention-holds age-key '
               'recovery-rehearsal',
    'Containers': 'docker docker-userns docker-patching system-container project-containers build-userns '
                  'security-profiles container-updates',
    'Web server': 'caddy cdn-trust reserved-hosts ipv6-edge identity',
    'Dashboard': 'gate ui-walls ui-sites caddy-ingress dashboard-version dashboard-claim appearance plugin-runner plugin-scan '
                 'plugin-storage plugin-access app-admin',
    'Projects': 'lifecycle config-drift registry overlay-regen',
    'Vulnerability scanning': 'cve-scan kev-watch cve-hardening autofix-queue',
    'Updates': 'platform-updates upgrade-probation upgrade-slot auto-updates',
    'Host settings': 'permissions host-config platform-files service-users build-account sysctl swap disk-space',
    'Background jobs': 'jobs-runner timers',
    'Alerts': 'alerts',
    'Self-test': 'self-test',
}.items()}
LABEL_OF = {name: label for label, names in CHECK_LABELS.items() for name in names}
# What a status screen says about a check that is not fine: fixed words keyed by check name, never the
# check's own detail (that can hold paths, hosts and commands). Anything unlisted gets GENERIC_REASON.
CHECK_REASONS = {
    'alerts': 'Alerts cannot be sent yet.',
}
GENERIC_REASON = 'Needs attention.'
# A warning that only says something is not set up yet is no fault, so a status screen leaves it out
# (the owner's home lists it under "to set up"). Same rule as SETUP in the starter's strings.js.
SETUP_CHECKS = {
    'alerts': re.compile(r'Pushover is not configured'),
    'offsite-backup': re.compile(r'No off-site backup is set up'),
    'platform-updates': re.compile(r'this box runs the pre-release '),
    'backup-freshness': re.compile(r'waiting for the first backup'),
    'cve-scan': re.compile(r'waiting for the first scan'),
}


def is_setup(row):
    pattern = SETUP_CHECKS.get(row.get('name')) if isinstance(row.get('name'), str) else None
    detail = row.get('detail') if isinstance(row.get('detail'), str) else ''
    return pattern is not None and row.get('status') == 'warn' and pattern.match(detail) is not None
STATUS_RANK = {'error': 0, 'warn': 1, 'ok': 2, 'skip': 3}
FAILURE_WORDS = frozenset(('fail', 'failed', 'critical'))
JOB_FIELDS = ('id', 'action', 'project', 'state', 'created_at', 'started_at', 'finished_at')


def scalar(value):
    return (isinstance(value, str) and len(value) <= 256 or type(value) in (bool, int)
            or type(value) is float and math.isfinite(value))


def pick(data, fields):
    return {key: data[key] for key in fields if key in data and (data[key] is None or scalar(data[key]))}


def job(data):
    result = pick(data, JOB_FIELDS)
    if isinstance(data.get('error'), dict):
        result['error'] = pick(data['error'], ('code',))
    elif data.get('error') is None:
        result['error'] = None
    return result


def screen_checks(rows):
    """One row per generic label, carrying the worst status of the checks that share it."""
    merged = {}
    for row in rows:
        if is_setup(row):
            continue
        name = row.get('name')
        label = LABEL_OF.get(name, GENERIC_CHECK) if isinstance(name, str) else GENERIC_CHECK
        status = row.get('status')
        # One rule with the dashboard's checkTone: failure words are errors; any other status not
        # known to be fine (missing, unknown, new, not a string) needs attention, never passing.
        if not isinstance(status, str):
            status = 'warn'
        elif status in FAILURE_WORDS:
            status = 'error'
        elif status not in STATUS_RANK:
            status = 'warn'
        if label not in merged or STATUS_RANK[status] < STATUS_RANK[merged[label]['status']]:
            merged[label] = {'name': label, 'status': status}
            if STATUS_RANK[status] < STATUS_RANK['ok']:
                reason = CHECK_REASONS.get(name) if isinstance(name, str) else None
                merged[label]['reason'] = reason or GENERIC_REASON
    return list(merged.values())


BOX_METRICS = ('cpu', 'memory', 'network', 'disk_io', 'disk_space', 'projects')
BOX_SAMPLE = ('cpu_pct', 'mem_used_bytes', 'mem_total_bytes', 'net_rx_bytes_per_s', 'net_tx_bytes_per_s',
              'disk_read_bytes_per_s', 'disk_write_bytes_per_s', 'disk_used_bytes', 'disk_total_bytes')
PROJECT_SAMPLE = ('project', 'containers', 'cpu_pct', 'mem_bytes', 'net_rx_bytes_per_s', 'net_tx_bytes_per_s',
                  'disk_read_bytes_per_s', 'disk_write_bytes_per_s')
TRAFFIC_SUMMARY = ('requests', 'rps', 'bytes_out', 'covered_s')
TRAFFIC_POINT = ('requests', '5xx', 'bytes_out')
# Why a reading is missing is never relayed (reasons can name paths, hosts and commands): two fixed words.
NOT_RUNNING_REASON, MISSING_REASON, PENDING_REASON = 'not running', 'unavailable', 'pending'
NOT_RUNNING = 'no running containers'      # host_metrics.NOT_RUNNING
PENDING = 'first reading pending'          # traffic_shield.PENDING


def _word(reason):
    if reason is None:
        return None
    return NOT_RUNNING_REASON if reason == NOT_RUNNING else PENDING_REASON if reason == PENDING else MISSING_REASON


def _even(items):
    """At most MAX_ROWS items spread evenly across the whole span, first and newest kept."""
    if len(items) <= MAX_ROWS:
        return items
    last = len(items) - 1
    return [items[round(i * last / (MAX_ROWS - 1))] for i in range(MAX_ROWS)]


def _rows(rows):
    if not isinstance(rows, list):
        raise ValueError('Expected a list of rows.')
    return rows[:MAX_ROWS]


def metrics(data):
    samples = []
    for sample in _even(data['samples']):
        samples.append({
            **pick(sample, ('seq', 'at')), 'box': pick(sample['box'], BOX_SAMPLE),
            'projects': [{**pick(row, PROJECT_SAMPLE), 'unavailable': _word(row.get('unavailable'))}
                         for row in _rows(sample['projects'])],
            'unavailable': [{'metric': row['metric'], 'reason': MISSING_REASON}
                            for row in _rows(sample['unavailable']) if row.get('metric') in BOX_METRICS]})
    return {**pick(data, ('interval_s', 'cpus')), 'samples': samples}


def _traffic_summary(row):
    return {**pick(row, TRAFFIC_SUMMARY), 'status': pick(row['status'], ('2xx', '3xx', '4xx', '5xx'))}


def traffic(data):
    """Request and byte figures only: no latency, no firewall or shield block, no staging site."""
    windows = []
    for window in _rows(data['windows']):
        if window.get('window') not in ('15m', '24h'):
            continue
        windows.append({
            **pick(window, ('window', 'seconds')), 'box': _traffic_summary(window['box']),
            'projects': [{**pick(row, ('project',)), **_traffic_summary(row)} for row in _rows(window['projects'])],
            'series': [{**pick(point, ('at', 'covered_s')), 'box': pick(point['box'], TRAFFIC_POINT),
                        'projects': [pick(row, ('project',) + TRAFFIC_POINT) for row in _rows(point['projects'])]}
                       for point in _even(window['series'])]})
    return {**pick(data, ('step_s', 'since')), 'windows': windows,
            'unavailable': [{'source': row['source'], 'reason': _word(row['reason'])}
                            for row in _rows(data['unavailable']) if row.get('source') in ('caddy', 'projects')]}


def _capped(rows, fields, others):
    """Production rows, at most MAX_ROWS. Staging rows and the rest join the section's other, so shares still add up."""
    production = [row for row in rows if row.get('env') != 'staging']
    kept = [pick(row, ('project', 'env') + fields) for row in production[:MAX_ROWS]]
    dropped = [row for row in rows if row.get('env') == 'staging'] + production[MAX_ROWS:]
    return kept, {field: round(other + sum(row[field] for row in dropped), 3) for field, other in others.items()}


def usage(data):
    cpu, web = data['cpu'], data['traffic']
    cpu_rows, cpu_other = _capped(cpu['projects'], ('cpu_seconds',), {'cpu_seconds': cpu['other_seconds']})
    web_rows, web_other = _capped(web['projects'], ('requests', 'bytes_out'),
                                  {'requests': web['other_requests'], 'bytes_out': web['other_bytes_out']})
    return {**pick(data, ('window', 'since', 'covered_s')),
            'cpu': {'projects': cpu_rows, 'other_seconds': cpu_other['cpu_seconds'],
                    **pick(cpu, ('total_busy_seconds', 'cpus', 'covered_s'))},
            'traffic': {'projects': web_rows, 'other_requests': web_other['requests'], 'other_bytes_out': web_other['bytes_out'],
                        **pick(web, ('platform_requests', 'platform_bytes_out', 'covered_s'))}}


def project(name, data, *, show=()):
    if name not in SAFE_SOURCES:
        raise ValueError(NOT_SHOWN_SOURCE)
    if name == 'metrics.get':
        return metrics(data)
    if name == 'traffic.get':
        return traffic(data)
    if name == 'usage.get':
        return usage(data)
    if name == 'job.get':
        return job(data)
    if name == 'jobs.list':
        return {'jobs': [job(row) for row in data['jobs'][:MAX_ROWS]]}
    if name == 'project.get':
        result = pick(data, ('project', 'lifecycle', 'backup_available'))
        for field, fields in (('health', ('status', 'last_check')), ('deploy', ('deployed_at',)), ('paused', ('paused_at',))):
            if field in data:
                result[field] = pick(data[field], fields) if isinstance(data[field], dict) else None
        result['quarantine'] = data.get('quarantine') is not None
        # Whether something is staged, never its release ref or id.
        result['staging'] = {'active': isinstance(data.get('staging'), dict) and data['staging'].get('active') is True}
        return result
    if name == 'backups.list':
        return {'snapshots': [pick(row, ('kind', 'taken_at', 'size', 'status')) for row in data['snapshots'][:MAX_ROWS]]}
    if name == 'status.get':
        return {'projects': [pick(row, ('project', 'status', 'last_check', 'deployed_at')) for row in data['projects'][:MAX_ROWS]]}
    if name == 'health.get':
        return {**pick(data, ('healthy', 'exit_code')), 'checks': screen_checks(data['checks'])[:MAX_ROWS]}
    if name == 'app.data':
        value = json.loads(data['json'])
        fields = ([show] if show else []) if isinstance(show, str) else list(show)
        if any(not isinstance(key, str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,128}', key) for key in fields):
            raise ValueError('Choose explicit fields from the status screen panel.')
        rows = value[:MAX_ROWS] if isinstance(value, list) else [value]
        output, omitted = [], 0
        for row in rows:
            selected = {}
            for field in fields:
                child = row
                for key in field.split('.'):
                    child = child.get(key) if isinstance(child, dict) else None
                if scalar(child):
                    selected[field] = child
                else:
                    omitted += 1
            output.append(selected)
        return {'rows': output, 'omitted_fields': omitted,
                'notice': f'{omitted} fields not shown on a status screen' if omitted else ''}
    if name == 'appearance.get':
        return pick(data, ('theme', 'mode'))
    return {'themes': [pick(row, ('id', 'name', 'version', 'licence', 'builtin'))
                       for row in data['themes'][:MAX_ROWS]]}


def _read(value):
    """The read a panel makes: (source name, params before @scope binding). Raises ValueError with the reason."""
    if value.get('type') not in SAFE_PANEL_TYPES:
        raise ValueError(NOT_SHOWN_TYPE)
    source = value.get('source', {})
    given = value.get('params', {})
    if not isinstance(given, dict):
        raise ValueError('Panel parameters must be an object.')
    if 'box' in source:
        name = source['box']
        params = dict(given)
        project_name = source.get('project')
        if project_name is not None:
            params['project'] = project_name
    elif 'app' in source:
        name = 'app.data'
        arguments = json.dumps(given, separators=(',', ':'))
        if not APP_DATA_NAME.fullmatch(str(source['data'])):
            raise ValueError('This app data name is not shown on a status screen.')
        if len(arguments.encode('utf-8')) > MAX_ARGUMENTS:
            raise ValueError('These app data arguments are too large for a status screen.')
        params = {'project': source['app'], 'name': source['data'], 'arguments': arguments}
    else:
        raise ValueError(NOT_SHOWN_ACTION)
    if name not in SAFE_SOURCES:
        raise ValueError(NOT_SHOWN_SOURCE)
    if params.keys() - SOURCE_PARAMS[name]:
        raise ValueError(NOT_SHOWN_PARAMS)
    if name in LIMITED:
        limit = params.get('limit', MAX_ROWS)
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError('Choose a valid row limit for this status screen.')
        params['limit'] = min(limit, MAX_ROWS)
    if name == 'usage.get' and params.get('window') not in USAGE_WINDOWS:
        raise ValueError('Choose a usage window of 24h, 7d or 30d for this status screen.')
    return name, params


def screen_verdict(value):
    """None when a status screen shows this panel, else the reason it does not. Same checks as panel(),
    with no data read; an action panel shows its label and risk only, so it counts as shown."""
    if value.get('type') == 'action':
        return None
    try:
        _read(value)
    except ValueError as exc:
        return str(exc)
    return None


def panel(layout, identity, bound_project, *, query=''):
    """No client parameters: action, project and arguments come from the layout."""
    if query:
        raise ValueError('Status screen panel reads take no query parameters.')
    candidates = [value for value in layout['panels'] if value['id'] == identity]
    if len(candidates) != 1:
        raise KeyError(identity)
    value = candidates[0]
    name, params = _read(value)
    if params.get('project') == '@scope':
        if bound_project is None:
            raise ValueError('This status screen needs a bound project.')
        params['project'] = bound_project
    return name, params, value.get('show', '')
