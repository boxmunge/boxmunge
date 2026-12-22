# SPDX-License-Identifier: Apache-2.0
"""schedule.get: a default observe read of the scheduled jobs' states."""
import json
import os
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api.actions import build_registry
from boxmunge.api.actions.schedule import SCHEDULE
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.plugin_permissions import OPERATION_NEEDS
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.schema import validate
from boxmunge.api.server import ApiApp
from boxmunge.scheduled_jobs import fixture
from tests.api.fakes import StubHost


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
    auth = SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid()),
                           ceremonies=SimpleNamespace(states=lambda principal, allows: []))
    invoker = Invoker(build_registry(), paths, StubHost(schedule=fixture.schedule(1797595200.0)),
                      AuditLog(paths.audit_log, create=False), authorization=auth)
    return lambda plugin='dashboard': ApiApp(invoker, Principal.plugin(plugin), mode='installed')


def request(app, params):
    return app.handle('POST', '/v1/actions/schedule.get', json.dumps({'params': params}).encode())


def test_a_registered_plugin_reads_the_schedule_by_default(installed):
    status, result = request(installed(), {})
    assert status == 200, result
    data = result['data']
    assert validate(SCHEDULE, data) == []
    assert data['jobs'][0]['state'] == 'running' and data['as_of'] == '2026-12-18T12:00:00Z'


def test_schedule_takes_no_params(installed):
    assert request(installed(), {'project': 'shop'})[0] == 422


def test_box_policy_can_withhold_the_schedule(installed, paths):
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text(yaml.safe_dump({'version': 1, 'platform_reads': ['status.get']}))
    policy.chmod(0o644)
    status, result = request(installed(), {})
    assert status == 403 and 'schedule.get' in result['error']['message'], result


def test_schedule_is_a_box_wide_default_observe_read():
    action = build_registry()._actions['schedule.get']
    assert action.tier is Tier.OBSERVE and not action.job and action.locks == ()
    assert 'schedule.get' in plugin_policy.DEFAULT_READS and 'schedule.get' in plugin_policy.BOX_WIDE_ACTIONS
    assert 'schedule.get' in OPERATION_NEEDS
