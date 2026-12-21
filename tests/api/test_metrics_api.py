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
from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics import live
from boxmunge.host_metrics.sampler import Sampler
from boxmunge.traffic_shield import watcher as traffic_watcher
from boxmunge.traffic_shield.fixture import FixtureSources as FixtureTraffic
from tests.api.fakes import StubHost
from tests.api.test_sse import messages, open_stream
from tests.api.unix_http import serving


def reading(projects):
    return {"cpu": (100, 1000, 2), "memory": (8000, 6000), "network": (0, 0), "disk_io": (0, 0),
            "disk_space": (40, 100), "projects": {PRODUCTION: projects, STAGING: {}}}


def filled_sampler(projects=("blog", "shop")) -> Sampler:
    clock = [0.0]
    sampler = Sampler(lambda: reading({name: {} for name in projects}), clock=lambda: clock[0], epoch=0)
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
    watchers = {}
    def watcher(paths):   # dev apid keeps a usage recorder, so the traffic watcher too
        if paths.root not in watchers:
            watchers[paths.root] = traffic_watcher.Watcher(FixtureTraffic(paths))
        return watchers[paths.root]
    monkeypatch.setattr(traffic_watcher, "fixture_watcher", watcher)
    yield samplers
    for sampler in samplers.values():
        sampler.stop()
    for w in watchers.values():
        w.stop()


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


def test_apid_keeps_the_sampler_running_without_a_viewer(fixture_paths, fast_metrics):
    from boxmunge.api import apid
    app = build_dev_app(fixture_paths.root, "dashboard")
    apid._keep_metrics(app)
    (sampler,) = fast_metrics.values()
    deadline = time.monotonic() + 3
    while len(sampler._samples) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    status, result = request(app, {})
    assert status == 200, result
    assert len(result['data']['samples']) >= 3   # the first read already has history
    assert sampler.threads_started == 1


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


class FailingHost(StubHost):
    """A host whose sampler has failed (SamplerFailed until the backoff ends)."""

    def metrics(self, *, after, limit):
        from boxmunge.host_metrics.sampler import SamplerFailed
        raise SamplerFailed("RuntimeError: /sys/fs/cgroup/secret parser bug")


def test_a_sampler_failure_is_failed_without_host_detail(paths):
    invoker = Invoker(build_registry(), paths, FailingHost(), AuditLog(paths.audit_log, create=True))
    with pytest.raises(ActionError) as failed:
        invoker.invoke('metrics.get', {}, Principal.operator('ssh'))
    assert failed.value.code is ErrorCode.FAILED and '/sys' not in failed.value.message


def test_a_metrics_failure_ends_metrics_not_the_fleet_stream(fixture_paths, sock_path, monkeypatch):
    from boxmunge.api.dev import fixture_host
    monkeypatch.setattr(sse, "FLEET_POLL_INTERVAL", 0.05)
    monkeypatch.setattr(sse, "MAX_DURATION", 0.4)
    monkeypatch.setattr(metrics_feed, "MIN_POLL", 0.03)
    calls = []
    def metrics(self, *, after, limit):
        from boxmunge.host_metrics.sampler import SamplerFailed
        calls.append(after)
        if len(calls) > 1:
            raise SamplerFailed("RuntimeError: parser bug")
        return {"interval_s": 0, "window_s": 900, "since": None, "cpus": None, "samples": []}
    monkeypatch.setattr(fixture_host.FixtureHost, "metrics", metrics)
    app = build_dev_app(fixture_paths.root, "dashboard")
    with serving(app, sock_path):
        connection, response = open_stream(sock_path, "/v1/events?metrics=1")
        assert response.status == 200
        received = messages(response.read())
        connection.close()
    errors = [m for m in received if m["event"] == "metrics-error"]
    assert len(errors) == 1 and errors[0]["data"]["data"]["code"] == "failed"
    assert len(calls) == 2   # no metrics reads after the error
    snapshots = [i for i, m in enumerate(received) if m["event"] == "snapshot"]
    assert received[-1]["event"] == "reconnect"   # the fleet stream ran its full course
    assert snapshots


def test_a_bad_stream_query_is_refused_before_any_watcher(installed, monkeypatch):
    from boxmunge.api import state_events
    made = []
    monkeypatch.setattr(state_events, "StateEvents", lambda *args: made.append(args))
    for target in ('/v1/events?metrics=2', '/v1/events?x=1', '/v1/nope'):
        with pytest.raises(ActionError):
            installed().event_stream(target, None)
    assert made == []


def test_the_largest_answer_fits_the_host_api_response_cap(paths):
    from boxmunge.api.actions.metrics import MAX_PROJECT_ROWS
    from boxmunge.api.local_rpc import MAX_RESPONSE
    from boxmunge.host_metrics import BACKWARDS, CPU_COUNT, NO_PREVIOUS, STARTED, UNREADABLE

    class Huge:
        """450 samples of 2000 projects, every row at its largest, staging copies running."""

        def snapshot(self, *, after, limit):
            names = sorted(f"p{i:04d}-" + "x" * 57 for i in range(2000))
            reason = "; ".join((UNREADABLE, NO_PREVIOUS, BACKWARDS, STARTED, CPU_COUNT))
            part = {"containers": 999, "cpu_pct": 100.0, "mem_bytes": 2**53 - 1,
                    "net_rx_bytes_per_s": 2**53 - 1, "net_tx_bytes_per_s": 2**53 - 1,
                    "disk_read_bytes_per_s": 2**53 - 1, "disk_write_bytes_per_s": 2**53 - 1,
                    "unavailable": reason}
            rows = [{"project": name, **part, "staging": part} for name in names]
            box = dict.fromkeys(("mem_used_bytes", "mem_total_bytes", "net_rx_bytes_per_s", "net_tx_bytes_per_s",
                                 "disk_read_bytes_per_s", "disk_write_bytes_per_s", "disk_used_bytes",
                                 "disk_total_bytes"), 2**53 - 1)
            samples = [{"seq": 2**53 - 451 + i, "at": "2026-12-18T10:00:00Z", "box": {"cpu_pct": 100.0, **box},
                        "projects": rows, "unavailable": [{"metric": m, "reason": UNREADABLE}
                                                          for m in ("cpu", "memory", "network", "disk_io")]}
                       for i in range(450)]
            return {"interval_s": 2, "window_s": 900, "since": "2026-12-18T10:00:00Z", "cpus": 512,
                    "samples": samples[-limit:]}

    invoker = Invoker(build_registry(), paths, StubHost(metrics=Huge()), AuditLog(paths.audit_log, create=True))
    data = invoker.invoke('metrics.get', {'limit': 450}, Principal.operator('ssh')).data
    assert len(data['samples']) == MAX_PROJECT_ROWS // 4000
    envelope = json.dumps({"ok": True, "data": {"status": 200, "response": {"ok": True, "data": data}}})
    # About 4.3 MB at the worst row size: well inside the 8 MiB cap.
    assert len(envelope.encode()) < MAX_RESPONSE * 0.6


def test_the_default_limit_is_five_minutes(installed):
    seen = []

    class Recording:
        def snapshot(self, *, after, limit):
            seen.append(limit)
            return {"interval_s": 2, "window_s": 900, "since": None, "cpus": None, "samples": []}

    installed()._invoker._host.metrics_sampler = Recording()
    assert request(installed(), {})[0] == 200
    assert seen == [150]


def test_the_fixture_box_runs_staging_beside_production_and_alone(fixture_paths):
    from boxmunge.host_metrics.samples import build_sample
    from boxmunge.traffic_shield.fixture import FixtureSources as Traffic
    clock = [0.0]
    sources = live.FixtureSources(fixture_paths, clock=lambda: clock[0])
    first = {**sources.read(), "t": 0.0}
    clock[0] = 2.0
    rows = {r["project"]: r for r in build_sample(first, {**sources.read(), "t": 2.0}, 1, "x")["projects"]}
    # wiki: production and staging both up; blog: paused, so only its staging runs.
    assert rows["wiki"]["containers"] == 1 and rows["wiki"]["staging"]["containers"] == 1
    assert rows["blog"]["containers"] == 0 and rows["blog"]["staging"]["mem_bytes"] > 0
    assert rows["shop"]["staging"] is None
    mapped = Traffic(fixture_paths).projects()
    assert mapped[("blog", STAGING)] == ["staging.blog.example.test"] and ("shop", STAGING) not in mapped
