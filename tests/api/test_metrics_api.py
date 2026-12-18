# SPDX-License-Identifier: Apache-2.0
"""metrics.get and the `metrics` messages of /v1/events?metrics=1."""
import json
import os
import time
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api import metrics_feed, sse
from boxmunge.api.actions import build_registry
from boxmunge.api.apid import build_dev_app
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.host_metrics import live
from boxmunge.host_metrics.sampler import Sampler
from tests.api.fakes import StubHost
from tests.api.test_sse import messages, open_stream
from tests.api.unix_http import serving


def reading(projects):
    return {"cpu": (100, 1000, 2), "memory": (8000, 6000), "network": (0, 0), "disk_io": (0, 0),
            "disk_space": (40, 100), "projects": projects}


def filled_sampler(projects=("blog", "shop")) -> Sampler:
    clock = [0.0]
    sampler = Sampler(lambda: reading({name: {} for name in projects}), clock=lambda: clock[0])
    for _ in range(4):
        clock[0] += 2.0
        sampler.tick()
    sampler._thread = object()   # a running sampler: reads never start a thread here
    return sampler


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
    invoker = Invoker(build_registry(), paths, StubHost(metrics=filled_sampler()),
                      AuditLog(paths.audit_log, create=False), authorization=auth)
    return lambda plugin='dashboard': ApiApp(invoker, Principal.plugin(plugin), mode='installed')


def request(app, params):
    return app.handle('POST', '/v1/actions/metrics.get', json.dumps({'params': params}).encode())


def test_a_registered_plugin_reads_metrics_without_project_consent(installed):
    status, result = request(installed(), {})
    assert status == 200, result
    data = result['data']
    assert data['interval_s'] == 2 and data['window_s'] == 900 and data['cpus'] == 2
    assert [s['seq'] for s in data['samples']] == [1, 2, 3]
    assert [row['project'] for row in data['samples'][0]['projects']] == ['blog', 'shop']


def test_after_limit_and_project_narrow_the_answer(installed):
    status, result = request(installed(), {'after': 1, 'limit': 1, 'project': 'shop'})
    assert status == 200, result
    samples = result['data']['samples']
    assert [s['seq'] for s in samples] == [3]
    assert [row['project'] for row in samples[0]['projects']] == ['shop']
    status, result = request(installed(), {'project': 'nosuch'})
    assert status == 404, result
    status, result = request(installed(), {'limit': 451})
    assert status == 422, result


def test_a_plugin_without_a_registration_is_refused(installed):
    status, result = request(installed('ghost'), {})
    assert status == 403, result


def test_box_policy_can_withhold_metrics(installed, paths):
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text(yaml.safe_dump({'version': 1, 'platform_reads': ['status.get', 'health.get', 'jobs.list']}))
    policy.chmod(0o644)
    status, result = request(installed(), {})
    assert status == 403, result
    assert 'metrics.get' in result['error']['message']
    with pytest.raises(ActionError) as refused:
        installed().event_stream('/v1/events?metrics=1', None)
    assert refused.value.code is ErrorCode.FORBIDDEN and 'metrics.get' in refused.value.message


def test_operator_reads_through_the_catalogue(paths):
    invoker = Invoker(build_registry(), paths, StubHost(metrics=filled_sampler(())),
                      AuditLog(paths.audit_log, create=True))
    result = invoker.invoke('metrics.get', {}, Principal.operator('ssh'))
    assert result.data['samples'][-1]['box']['mem_used_bytes'] == 2000


@pytest.fixture
def fast_metrics(monkeypatch):
    monkeypatch.setattr(sse, "FLEET_POLL_INTERVAL", 0.05)
    monkeypatch.setattr(sse, "HEARTBEAT_INTERVAL", 0.5)
    monkeypatch.setattr(sse, "MAX_DURATION", 0.6)
    monkeypatch.setattr(metrics_feed, "MIN_POLL", 0.03)
    samplers = {}
    def fast(paths):
        if paths.root not in samplers:
            samplers[paths.root] = Sampler(live.FixtureSources(paths).read, interval=0.03, window=3.0)
        return samplers[paths.root]
    monkeypatch.setattr(live, "fixture_sampler", fast)
    yield samplers
    for sampler in samplers.values():
        sampler.stop()


def test_the_fleet_stream_sends_metrics_only_when_asked(fixture_paths, sock_path, fast_metrics):
    app = build_dev_app(fixture_paths.root, "dashboard")
    with serving(app, sock_path):
        connection, response = open_stream(sock_path, "/v1/events?metrics=1")
        assert response.status == 200
        received = messages(response.read())
        connection.close()
        metrics = [m for m in received if m["event"] == "metrics"]
        seqs = [m["data"]["data"]["seq"] for m in metrics]
        assert len(seqs) >= 3 and seqs == sorted(set(seqs))
        assert all("id" not in m for m in metrics)
        assert metrics[-1]["data"]["data"]["projects"]   # fixture projects, per sample
        assert any(m["event"] == "snapshot" for m in received)
        connection, response = open_stream(sock_path, "/v1/events")
        plain = messages(response.read())
        connection.close()
        assert plain and not [m for m in plain if m["event"] == "metrics"]
        connection, response = open_stream(sock_path, "/v1/events?metrics=2")
        assert response.status == 422
        connection.close()
    assert len(fast_metrics) == 1   # both streams and every poll shared one sampler


def test_many_streams_share_one_sampling_thread(fixture_paths, sock_path, fast_metrics):
    app = build_dev_app(fixture_paths.root, "dashboard")
    with serving(app, sock_path):
        opened = [open_stream(sock_path, "/v1/events?metrics=1") for _ in range(3)]
        for connection, response in opened:
            assert response.status == 200
            assert [m for m in messages(response.read()) if m["event"] == "metrics"]
            connection.close()
    (sampler,) = fast_metrics.values()
    assert sampler.threads_started == 1
