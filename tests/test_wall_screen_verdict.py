# SPDX-License-Identifier: Apache-2.0
"""screen_verdict: the same checks as the screen's reads, no data read; and the box sources' closed projections."""
import json
from pathlib import Path
import re

import pytest

from plugins import wall_views

STARTER = Path(__file__).resolve().parents[1] / 'plugins/dashboard-starter'
SECRET = '/etc/secret-path host.example.com'


def panel(source, kind='stat', **extra):
    return {'id': 'p', 'type': kind, 'title': 'P', 'at': {'x': 0, 'y': 0, 'w': 4, 'h': 2}, 'source': source, **extra}


def test_every_editor_offered_source_has_a_verdict():
    offered = set()
    for name, pattern in (('editor-strings.js', r'readNames:\s*\{([^}]*)\}'), ('layout.js', r'READ_NAMES\s*=\s*\{([^}]*)\}')):
        offered |= set(re.findall(r'"([a-z]+\.[a-z]+)"\s*:', re.search(pattern, (STARTER / name).read_text()).group(1)))
    assert offered
    for source in sorted(offered):
        verdict = wall_views.screen_verdict(panel({'box': source}))
        if source in wall_views.SAFE_SOURCES:
            assert verdict is None or 'parameters' in verdict or 'window' in verdict, (source, verdict)
        else:
            assert isinstance(verdict, str) and verdict, source


def test_every_safe_source_has_declared_params_and_a_projection_or_verdict():
    assert wall_views.SAFE_SOURCES == set(wall_views.SOURCE_PARAMS)
    assert 'shield.get' not in wall_views.SAFE_SOURCES
    assert 'donut' in wall_views.SAFE_PANEL_TYPES


def test_editor_routes_and_screen_sources_differ_only_deliberately():
    """The editor's readRoutes and the screens' SAFE_SOURCES are two lists; any difference is named here, so a
    new source is added to both or the difference is argued for."""
    routes = set(re.findall(r'"([a-z]+\.[a-z]+)"\s*:', re.search(
        r'const readRoutes = \{([^}]*)\}', (STARTER / 'layout.js').read_text()).group(1)))
    assert routes
    # The editor reads the app catalogue to offer app panels; screens read app data through app.data instead.
    assert routes - wall_views.SAFE_SOURCES == {'app.catalog'}
    # Screens may read these, but the editor offers none of them as a box source (job.get needs a job id).
    assert wall_views.SAFE_SOURCES - routes == {'job.get', 'app.data', 'appearance.get', 'themes.list'}


@pytest.mark.parametrize('value,expected', [
    (panel({'box': 'health.get'}), None),
    (panel({'box': 'status.get', 'project': 'shop'}), None),
    (panel({'box': 'project.get', 'project': '@scope'}), None),
    (panel({'app': 'shop', 'data': 'summary'}), None),
    (panel({'box': 'metrics.get', 'project': 'shop'}, 'chart', params={'limit': 20}), None),
    (panel({'box': 'traffic.get'}, 'chart'), None),
    (panel({'box': 'usage.get'}, 'donut', params={'window': '7d'}), None),
    ({'id': 'a', 'type': 'action', 'action': 'project.pause'}, None),
])
def test_shown_panels_have_no_reason(value, expected):
    assert wall_views.screen_verdict(value) is expected


@pytest.mark.parametrize('value,fragment', [
    (panel({'box': 'shield.get'}), 'passkey'),
    (panel({'box': 'project.logs', 'project': 'shop'}), 'passkey'),
    (panel({'box': 'health.get'}, 'app-panels'), 'panel type'),
    (panel({'box': 'health.get'}, 'future-widget'), 'panel type'),
    (panel({'box': 'jobs.list'}, params={'cursor': 'x'}), 'parameters'),
    (panel({'box': 'jobs.list'}, params={'limit': 500}), 'row limit'),
    (panel({'box': 'metrics.get'}, params={'after': 3}), 'parameters'),
    (panel({'box': 'metrics.get'}, params={'limit': 0}), 'row limit'),
    (panel({'box': 'usage.get'}, 'donut'), 'window'),
    (panel({'box': 'usage.get'}, 'donut', params={'window': '1y'}), 'window'),
    (panel({'box': 'usage.get', 'project': 'shop'}, 'donut', params={'window': '24h'}), 'parameters'),
    (panel({'box': 'traffic.get'}, 'chart', params={'window': '24h'}), 'parameters'),
])
def test_hidden_panels_say_why(value, fragment):
    reason = wall_views.screen_verdict(value)
    assert reason and fragment in reason


def test_verdict_and_enforcement_agree():
    for value in (panel({'box': 'shield.get'}), panel({'box': 'usage.get'}, 'donut'), panel({'box': 'health.get'}),
                  panel({'box': 'metrics.get'}, 'chart', params={'limit': 9}), panel({'box': 'health.get'}, 'app-panels')):
        try:
            wall_views.panel({'panels': [value]}, 'p', None)
            enforced = None
        except ValueError as exc:
            enforced = str(exc)
        assert wall_views.screen_verdict(value) == enforced


def test_metrics_limit_is_clamped_and_defaulted():
    assert wall_views.panel({'panels': [panel({'box': 'metrics.get'}, 'chart')]}, 'p', None)[1] == {'limit': 50}
    assert wall_views.panel({'panels': [panel({'box': 'metrics.get', 'project': 'shop'}, 'chart', params={'limit': 200})]}, 'p', None)[1] == {
        'limit': 50, 'project': 'shop'}


def _part(name='shop'):
    return {'project': name, 'containers': 2, 'cpu_pct': 1.5, 'mem_bytes': 9, 'net_rx_bytes_per_s': 1, 'net_tx_bytes_per_s': 2,
            'disk_read_bytes_per_s': 3, 'disk_write_bytes_per_s': 4, 'unavailable': None,
            'staging': {'containers': 1, 'cpu_pct': 9.0, 'unavailable': SECRET}}


def _sample(seq, rows=1):
    return {'seq': seq, 'at': '2026-12-21T00:00:00Z', 'box': {'cpu_pct': 4.0, 'mem_used_bytes': 1, 'mem_total_bytes': 2,
            'net_rx_bytes_per_s': 0, 'net_tx_bytes_per_s': 0, 'disk_read_bytes_per_s': 0, 'disk_write_bytes_per_s': 0,
            'disk_used_bytes': 5, 'disk_total_bytes': 10, 'hostname': SECRET},
            'projects': [_part(f'p{i}') for i in range(rows)],
            'unavailable': [{'metric': 'cpu', 'reason': SECRET}, {'metric': SECRET, 'reason': 'x'}]}


def test_metrics_projection_is_closed_and_leaks_nothing():
    data = {'interval_s': 2, 'window_s': 900, 'since': 'x', 'cpus': 2, 'samples': [_sample(i) for i in range(60)], 'secret': SECRET}
    result = wall_views.project('metrics.get', data)
    assert len(result['samples']) == 50 and result['samples'][-1]['seq'] == 59
    assert set(result) == {'interval_s', 'cpus', 'samples'}
    sample = result['samples'][0]
    assert set(sample) == {'seq', 'at', 'box', 'projects', 'unavailable'}
    assert 'hostname' not in sample['box'] and 'staging' not in sample['projects'][0]
    assert sample['unavailable'] == [{'metric': 'cpu', 'reason': 'unavailable'}]
    assert 'secret' not in json.dumps(result) and 'example.com' not in json.dumps(result)


def test_metrics_reasons_become_fixed_words_and_rows_are_bounded():
    row = _part()
    row['unavailable'] = 'no running containers'
    other = _part('b')
    other['unavailable'] = SECRET
    sample = {**_sample(1, 0), 'projects': [row, other] + [_part()] * 60}
    result = wall_views.project('metrics.get', {'interval_s': 2, 'cpus': 1, 'samples': [sample]})
    rows = result['samples'][0]['projects']
    assert len(rows) == 50 and (rows[0]['unavailable'], rows[1]['unavailable']) == ('not running', 'unavailable')
    assert SECRET not in json.dumps(result)


def _summary(requests=1):
    return {'requests': requests, 'rps': 0.5, 'status': {'2xx': 1, '3xx': 0, '4xx': 0, '5xx': 0, 'x': SECRET},
            'bytes_out': 10, 'p50_ms': 1.0, 'p95_ms': 2.0, 'covered_s': 60, 'host': SECRET}


def _traffic():
    point = {'at': 'a', 'covered_s': 10, 'box': {'requests': 1, '5xx': 0, 'bytes_out': 2, 'host': SECRET},
             'projects': [{'project': 'shop', 'requests': 1, '5xx': 0, 'bytes_out': 2}]}
    window = lambda name: {'window': name, 'seconds': 1, 'box': _summary(), 'series': [point] * 60,
                           'projects': [{'project': 'shop', **_summary(), 'staging': _summary()}] * 60}
    return {'step_s': 10, 'since': 'x', 'windows': [window('15m'), window('24h'), window('7d')],
            'unavailable': [{'source': 'caddy', 'reason': SECRET}, {'source': 'projects', 'reason': 'first reading pending'},
                            {'source': SECRET, 'reason': 'x'}],
            'firewall': {'ufw': {'packets_5m': 5}}, 'shield': {'bans': {'active': 3}}, 'bans': SECRET}


def test_traffic_projection_drops_firewall_shield_latency_staging_and_reasons():
    result = wall_views.project('traffic.get', _traffic())
    assert set(result) == {'step_s', 'since', 'windows', 'unavailable'}
    assert [w['window'] for w in result['windows']] == ['15m', '24h']
    window = result['windows'][0]
    assert len(window['projects']) == 50 and len(window['series']) == 50
    assert set(window['box']) == {'requests', 'rps', 'bytes_out', 'covered_s', 'status'}
    assert set(window['box']['status']) == {'2xx', '3xx', '4xx', '5xx'}
    assert set(window['projects'][0]) == {'project', 'requests', 'rps', 'bytes_out', 'covered_s', 'status'}
    assert set(window['series'][0]['box']) == {'requests', '5xx', 'bytes_out'}
    assert result['unavailable'] == [{'source': 'caddy', 'reason': 'unavailable'}, {'source': 'projects', 'reason': 'pending'}]
    text = json.dumps(result)
    for leak in (SECRET, 'firewall', 'shield', 'ufw', 'p50_ms', 'staging', 'bans'):
        assert leak not in text


def _usage():
    return {'window': '7d', 'since': 's', 'covered_s': 9, 'path': SECRET,
            'cpu': {'projects': [{'project': f'p{i}', 'env': 'production', 'cpu_seconds': 1.0, 'host': SECRET} for i in range(55)],
                    'other_seconds': 2.0, 'total_busy_seconds': 70.0, 'cpus': 2, 'covered_s': 9},
            'traffic': {'projects': [{'project': f'p{i}', 'env': 'production', 'requests': 2, 'bytes_out': 3} for i in range(55)],
                        'platform_requests': 1, 'platform_bytes_out': 2, 'other_requests': 4, 'other_bytes_out': 5, 'covered_s': 9}}


def test_usage_projection_is_bounded_keeps_totals_and_leaks_nothing():
    result = wall_views.project('usage.get', _usage())
    assert len(result['cpu']['projects']) == 50 and len(result['traffic']['projects']) == 50
    assert result['cpu']['other_seconds'] == 7.0
    assert (result['traffic']['other_requests'], result['traffic']['other_bytes_out']) == (14, 20)
    assert set(result['cpu']['projects'][0]) == {'project', 'env', 'cpu_seconds'}
    assert set(result) == {'window', 'since', 'covered_s', 'cpu', 'traffic'}
    assert SECRET not in json.dumps(result)


@pytest.mark.parametrize('name,make', [('metrics.get', lambda: {'interval_s': 2, 'cpus': 1, 'samples': [_sample(1)]}),
                                       ('traffic.get', _traffic), ('usage.get', _usage)])
def test_projected_values_are_scalars_in_closed_objects(name, make):
    def walk(value, depth=0):
        if isinstance(value, dict):
            for child in value.values():
                walk(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                walk(child, depth + 1)
        else:
            assert value is None or type(value) in (str, int, float, bool)
    walk(wall_views.project(name, make()))


def test_shield_get_is_refused():
    with pytest.raises(ValueError, match='status screen'):
        wall_views.project('shield.get', {'bans': {}})


def test_usage_staging_rows_fold_into_other():
    data = _usage()
    data['cpu']['projects'] = [{'project': 'a', 'env': 'production', 'cpu_seconds': 1.0},
                               {'project': 'a', 'env': 'staging', 'cpu_seconds': 4.0}]
    data['traffic']['projects'] = [{'project': 'a', 'env': 'staging', 'requests': 7, 'bytes_out': 9}]
    result = wall_views.project('usage.get', data)
    assert [r['env'] for r in result['cpu']['projects']] == ['production'] and result['cpu']['other_seconds'] == 6.0
    assert result['traffic']['projects'] == [] and (result['traffic']['other_requests'], result['traffic']['other_bytes_out']) == (11, 14)


def test_samples_and_series_are_spread_across_the_window_keeping_the_newest():
    data = {'interval_s': 2, 'cpus': 1, 'samples': [_sample(i) for i in range(450)]}
    seqs = [s['seq'] for s in wall_views.project('metrics.get', data)['samples']]
    assert len(seqs) == 50 and seqs[0] == 0 and seqs[-1] == 449 and seqs == sorted(set(seqs))
    assert seqs[1] > 5 and seqs[25] > 200
    traffic = _traffic()
    point = traffic['windows'][1]['series'][0]
    traffic['windows'][1]['series'] = [{**point, 'at': str(i)} for i in range(200)]
    ats = [int(p['at']) for p in wall_views.project('traffic.get', traffic)['windows'][1]['series']]
    assert len(ats) == 50 and ats[0] == 0 and ats[-1] == 199 and ats == sorted(set(ats))
    few = [_sample(i) for i in range(7)]
    assert len(wall_views.project('metrics.get', {'interval_s': 2, 'cpus': 1, 'samples': few})['samples']) == 7


@pytest.mark.parametrize('params', [5, 'x', [1], None])
def test_non_object_params_are_refused_with_fixed_text(params):
    value = panel({'box': 'health.get'}, params=params)
    assert wall_views.screen_verdict(value) == 'Panel parameters must be an object.'
    with pytest.raises(ValueError, match='must be an object'):
        wall_views.panel({'panels': [value]}, 'p', None)


def test_app_data_name_and_argument_size_are_checked_in_the_shared_read():
    assert 'app data name' in wall_views.screen_verdict(panel({'app': 'shop', 'data': 'Bad-Name'}))
    assert 'too large' in wall_views.screen_verdict(panel({'app': 'shop', 'data': 'summary'}, params={'k': 'x' * 17000}))
    assert wall_views.screen_verdict(panel({'app': 'shop', 'data': 'summary'}, params={'k': 'x' * 100})) is None
