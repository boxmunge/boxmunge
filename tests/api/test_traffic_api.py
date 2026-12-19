# SPDX-License-Identifier: Apache-2.0
"""traffic.get and shield.get (observe, counts only) and the shield security view
(addresses, countries, networks: security flag plus a passkey approval)."""
import json
import os
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api.actions import build_registry
from boxmunge.api.apid import build_dev_app
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal
from boxmunge.api.server import ApiApp
from boxmunge.traffic_shield import watcher as watcher_module
from boxmunge.traffic_shield.fixture import FixtureSources
from tests.api.fakes import StubHost
from tests.api.test_security_views import permission, security_read, system as system_fixture
from tests.test_traffic_shield_watcher import Sources, watcher

system = system_fixture


def filled_watcher(mapping=None):
    clock, sources = [0.0], Sources()
    if mapping is not None:
        sources.mapping = mapping
    w = watcher(sources, clock)
    w.shield()
    for _ in range(3):
        w.tick()
        clock[0] += 10.0
    return w


@pytest.fixture
def installed(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    paths.audit_log.touch()
    registration = {'version': 1, 'plugins': {'dashboard': {
        'revision': 'r1', 'host': 'ui.example.com', 'uid': 62000, 'grant': {}, 'release': {'role': 'ui'}}}}
    for name, doc in (('plugins.yml', registration), ('plugin-access.yml', {'version': 1, 'entries': {}})):
        (paths.config / name).write_text(yaml.safe_dump(doc))
        (paths.config / name).chmod(0o644)
    for project in ('blog', 'shop'):
        paths.project_dir(project).mkdir(parents=True)
    auth = SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid()),
                           ceremonies=SimpleNamespace(states=lambda principal, allows: []))
    invoker = Invoker(build_registry(), paths, StubHost(watcher=filled_watcher()),
                      AuditLog(paths.audit_log, create=False), authorization=auth)
    return lambda plugin='dashboard': ApiApp(invoker, Principal.plugin(plugin), mode='installed')


def request(app, name, params):
    return app.handle('POST', f'/v1/actions/{name}', json.dumps({'params': params}).encode())


def test_a_registered_plugin_reads_traffic_and_shield_without_project_consent(installed):
    status, result = request(installed(), 'traffic.get', {})
    assert status == 200, result
    windows = result['data']['windows']
    assert [w['window'] for w in windows] == ['15m', '24h']
    assert [row['project'] for row in windows[0]['projects']] == ['blog', 'shop']
    status, result = request(installed(), 'shield.get', {})
    assert status == 200, result
    assert result['data']['bans']['active'] == 2
    assert result['data']['scenarios_24h'][0]['label'] == 'SSH password guessing'


def test_observe_reads_carry_no_address_country_or_network(installed):
    text = json.dumps([request(installed(), name, {})[1] for name in ('traffic.get', 'shield.get')])
    for sensitive in ('203.0.113.7', '192.0.2.44', '"NL"', 'EXAMPLE-NET'):
        assert sensitive not in text


def test_project_narrows_traffic_rows(installed):
    status, result = request(installed(), 'traffic.get', {'project': 'shop'})
    assert status == 200, result
    for window in result['data']['windows']:
        assert [row['project'] for row in window['projects']] == ['shop']
        assert all([row['project'] for row in p['projects']] == ['shop'] for p in window['series'])
    assert request(installed(), 'traffic.get', {'project': 'nosuch'})[0] == 404
    assert request(installed(), 'shield.get', {'project': 'shop'})[0] == 422


def test_box_policy_can_withhold_traffic_and_shield(installed, paths):
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text(yaml.safe_dump({'version': 1, 'platform_reads': ['status.get', 'metrics.get']}))
    policy.chmod(0o644)
    for name in ('traffic.get', 'shield.get'):
        status, result = request(installed(), name, {})
        assert status == 403 and name in result['error']['message'], result


def test_the_shield_view_needs_the_security_flag_and_a_passkey(system, paths):
    invoker, _, _, _, doc = system
    invoker._host.watcher = filled_watcher()
    app = ApiApp(invoker, Principal.plugin('dashboard'), mode='installed')
    assert app.handle('GET', '/v1/security/shield', None)[0] == 403            # no security flag
    permission(paths, doc, True)
    status, result = app.handle('GET', '/v1/security/shield', None)
    assert status in (401, 428) and result['error']['code'] == 'approval_required'
    status, result = security_read(system, app, '/v1/security/shield')
    assert status == 200, result
    assert result['data']['bans'][0]['value'] == '203.0.113.7'
    assert result['data']['alerts_24h'][0]['country'] == 'NL'
    assert security_read(system, app, '/v1/security/shield?limit=5')[0] == 404  # no pagination


def test_dev_fixture_serves_both_reads(fixture_paths, monkeypatch):
    made = []

    def one(paths):
        if not made:
            made.append(watcher_module.Watcher(FixtureSources(paths)))
        return made[0]
    monkeypatch.setattr(watcher_module, 'fixture_watcher', one)
    app = build_dev_app(fixture_paths.root, 'dashboard')
    try:
        for name in ('traffic.get', 'shield.get'):
            status, result = request(app, name, {})
            assert status == 200, result
    finally:
        for w in made:
            w.stop()
