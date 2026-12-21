# SPDX-License-Identifier: Apache-2.0
"""usage.get: a default observe read of per-project CPU and traffic totals."""
import json
import os
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api import apid
from boxmunge.api.actions import build_registry
from boxmunge.api.actions.usage import USAGE, only_projects
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.plugin_permissions import OPERATION_NEEDS
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.schema import validate
from boxmunge.api.server import ApiApp
from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics.usage_history import UsageHistory
from tests.api.fakes import StubHost

T0 = 1797595200.0


def filled_history():
    h = UsageHistory(wall=lambda: T0 + 600, since=T0)
    h.record_cpu(2.0, 6_000_000, {("shop", PRODUCTION): 2_000_000, ("shop", STAGING): 250_000,
                                  ("blog", PRODUCTION): 1_000_000, ("gone", PRODUCTION): 500_000}, 4)
    h.record_traffic(10.0, {("shop", PRODUCTION): (10, 1000), ("shop", STAGING): (1, 5),
                            ("gone", PRODUCTION): (2, 20)}, (4, 40), (3, 30))
    return h


@pytest.fixture
def installed(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    paths.audit_log.touch()
    (paths.state / 'projects.txt').write_text('blog\nshop\n')       # "gone" was deleted
    registration = {'version': 1, 'plugins': {'dashboard': {
        'revision': 'r1', 'host': 'ui.example.com', 'uid': 62000, 'grant': {}, 'release': {'role': 'ui'}}}}
    for name, doc in (('plugins.yml', registration), ('plugin-access.yml', {'version': 1, 'entries': {}})):
        (paths.config / name).write_text(yaml.safe_dump(doc))
        (paths.config / name).chmod(0o644)
    for project in ('blog', 'shop'):
        paths.project_dir(project).mkdir(parents=True)
    auth = SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid()),
                           ceremonies=SimpleNamespace(states=lambda principal, allows: []))
    invoker = Invoker(build_registry(), paths, StubHost(usage=filled_history()),
                      AuditLog(paths.audit_log, create=False), authorization=auth)
    return lambda plugin='dashboard': ApiApp(invoker, Principal.plugin(plugin), mode='installed')


def request(app, params):
    return app.handle('POST', '/v1/actions/usage.get', json.dumps({'params': params}).encode())


def test_a_registered_plugin_reads_usage_by_default_and_deleted_projects_count_as_other(installed):
    status, result = request(installed(), {'window': '7d'})
    assert status == 200, result
    data = result['data']
    assert validate(USAGE, data) == []
    assert data['window'] == '7d' and data['since'] == '2026-12-18T12:00:00Z'
    # One row per project environment with figures; staging is its project's, never "other".
    assert data['cpu']['projects'] == [{'project': 'blog', 'env': 'production', 'cpu_seconds': 1.0},
                                       {'project': 'shop', 'env': 'production', 'cpu_seconds': 2.0},
                                       {'project': 'shop', 'env': 'staging', 'cpu_seconds': 0.25}]
    assert data['cpu']['other_seconds'] == 2.75 and data['cpu']['total_busy_seconds'] == 6.0
    assert [(r['project'], r['env']) for r in data['traffic']['projects']] == [
        ('blog', 'production'), ('shop', 'production'), ('shop', 'staging')]
    assert (data['traffic']['other_requests'], data['traffic']['other_bytes_out']) == (5, 50)
    assert (data['traffic']['platform_requests'], data['traffic']['platform_bytes_out']) == (4, 40)


@pytest.mark.parametrize('params', [{}, {'window': '1h'}, {'window': '24h', 'project': 'shop'}])
def test_the_window_is_required_and_one_of_three(installed, params):
    status, result = request(installed(), params)
    assert status == 422, result


def test_box_policy_can_withhold_usage(installed, paths):
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text(yaml.safe_dump({'version': 1, 'platform_reads': ['status.get', 'metrics.get']}))
    policy.chmod(0o644)
    status, result = request(installed(), {'window': '24h'})
    assert status == 403 and 'usage.get' in result['error']['message'], result


def test_usage_is_a_box_wide_default_observe_read():
    action = build_registry()._actions['usage.get']
    assert action.tier is Tier.OBSERVE and not action.job and action.locks == ()
    assert 'usage.get' in plugin_policy.DEFAULT_READS and 'usage.get' in plugin_policy.BOX_WIDE_ACTIONS
    assert 'usage.get' in OPERATION_NEEDS


def test_hidden_projects_fold_into_other_so_shares_still_sum_to_the_box():
    data = filled_history().report('24h')
    shown = only_projects(data, {'shop'}.__contains__)
    # Whoever may see shop sees its staging copy too.
    assert [(r['project'], r['env']) for r in shown['cpu']['projects']] == [('shop', 'production'), ('shop', 'staging')]
    assert shown['cpu']['other_seconds'] == 3.75                    # 2.25 platform + 1.0 blog + 0.5 gone
    assert shown['traffic']['other_requests'] == 3 + 0 + 2
    assert validate(USAGE, shown) == []


def test_only_the_process_serving_plugin_actions_records_usage():
    host = StubHost()
    for mode, kept in (('gate', 0), ('installed', 0), ('app-worker', 1), ('dev', 1)):
        app = SimpleNamespace(_invoker=SimpleNamespace(_host=host), _mode=mode)
        before = host.usage_kept
        apid._keep_metrics(app)
        apid._flush_usage(app)
        assert host.usage_kept - before == kept, mode
    assert host.usage_flushes == 2


def test_a_history_this_process_cannot_read_is_an_error_not_empty_numbers(installed, monkeypatch):
    from boxmunge.host_metrics.usage_feed import UsageUnavailable

    def unreadable(window):
        raise UsageUnavailable("/opt/boxmunge/state/usage-history.json is not trusted")
    app = installed()
    monkeypatch.setattr(app._invoker._host, 'usage', unreadable)
    status, result = request(app, {'window': '24h'})
    assert status == 503 and result['error']['code'] == 'unavailable', result
    assert '/opt' not in json.dumps(result)                         # host paths stay in the log
