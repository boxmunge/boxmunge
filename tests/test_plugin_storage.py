# SPDX-License-Identifier: Apache-2.0
"""Only publisher-bound plugin data is mounted, retained, and accounted for."""
import copy
import json
from types import SimpleNamespace

import pytest

from boxmunge import plugin_storage as storage
from boxmunge.api.result import ActionError
from boxmunge.api.root_requests import RootRequests
from boxmunge.health_checks import plugin_storage as health
from boxmunge.plugin_overlay import generate

ENTRY = {"uid": 62000, "data_limit_bytes": storage.DEFAULT_LIMIT,
         "release": {"publisher": {"issuer": "https://issuer.example", "subject": "publisher"}}}


@pytest.fixture
def docker(monkeypatch):
    volumes, calls = {}, []
    def run(argv, **kwargs):
        assert kwargs == {"capture": True, "check": True, "timeout": 5}
        calls.append(argv)
        command = argv[2]
        if command == "ls":
            return SimpleNamespace(stdout="\n".join(volumes))
        if command == "create":
            labels = dict(arg.split("=", 1) for i, arg in enumerate(argv) if i and argv[i - 1] == "--label")
            volumes[argv[-1]] = {"Name": argv[-1], "Driver": "local", "Options": {}, "Labels": labels}
            return SimpleNamespace(stdout=argv[-1])
        if command == "inspect":
            return SimpleNamespace(stdout=json.dumps([volumes[argv[-1]]]))
        assert command == "rm"
        del volumes[argv[-1]]
        return SimpleNamespace(stdout="")
    monkeypatch.setattr(storage, "run", run)
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: "4\t/data\n")
    monkeypatch.setattr(storage, "run_helper", lambda *a, **kw: calls.append((a, kw)))
    storage.invalidate("dashboard")
    yield volumes, calls
    storage.invalidate("dashboard")


def test_volume_has_no_project_or_secret_bind_and_is_reused(docker):
    volumes, calls = docker
    storage.ensure("dashboard", ENTRY)
    first = copy.deepcopy(volumes)
    storage.ensure("dashboard", ENTRY)
    assert volumes == first
    assert sum(isinstance(c, list) and c[2] == "create" for c in calls) == 1
    owner = [c for c in calls if isinstance(c, tuple)][0]
    assert "62000:62000" in owner[0][2] and "chown -h" in owner[0][2]
    model = generate("dashboard", "registry.example/image@sha256:" + "a" * 64, 62000, 227536,
                     data_volume=storage.name("dashboard"))
    mounts = model["services"]["ui"]["volumes"]
    assert [m["target"] for m in mounts] == ["/run/boxmunge", "/data"]
    assert mounts[1] == {"type": "volume", "source": "data", "target": "/data", "read_only": False}
    assert model["volumes"]["data"]["external"] is True
    assert "_" not in model["volumes"]["data"]["name"]


@pytest.mark.parametrize("change", [lambda v: v.update(Driver="nfs"),
    lambda v: v.update(Options={"device": "/other/project"}), lambda v: v.update(Labels={}),
    lambda v: v["Labels"].update({storage._LABEL + ".publisher": "different publisher"})])
def test_foreign_or_differently_published_volume_is_never_adopted_or_purged(docker, change):
    volumes, _ = docker
    storage.ensure("dashboard", ENTRY)
    change(volumes[storage.name("dashboard")])
    for operation in (storage.ensure, storage.purge):
        with pytest.raises(ValueError, match="left untouched"):
            operation("dashboard", ENTRY)
    assert volumes


def test_quota_refuses_at_limit_and_operator_can_raise_it(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    used = storage.DEFAULT_LIMIT
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: f"{used // 1024}\t/data\n")
    with pytest.raises(ValueError, match="raise --data-limit-mib"):
        storage.require_room("dashboard", ENTRY, fresh=True)
    raised = {**ENTRY, "data_limit_bytes": 2 * used}
    assert storage.require_room("dashboard", raised) == used
    storage.purge("dashboard", raised)
    assert not docker[0]


def test_usage_is_cached_briefly_but_fresh_checks_remeasure(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: "8192\t/data\n")
    assert storage.usage("dashboard", ENTRY) == 4096
    assert storage.usage("dashboard", ENTRY, fresh=True) == 8192 * 1024


@pytest.mark.parametrize("used,status", [(79, "ok"), (80, "warn"), (99, "warn"), (100, "error")])
def test_health_warns_at_eighty_percent_and_errors_at_limit(paths, monkeypatch, used, status):
    (paths.config / "plugins.yml").touch()
    monkeypatch.setattr(health.PluginStore, "entries", lambda _: {"dashboard": ENTRY})
    monkeypatch.setattr(health, "usage", lambda *a, **kw: (ENTRY["data_limit_bytes"] * used + 99) // 100)
    assert health.check_plugin_storage(paths).status == status


def test_full_volume_is_explained_to_the_plugin_before_api_work(paths, monkeypatch):
    grant = SimpleNamespace(uid=62000, phase="active", name="dashboard", release=ENTRY["release"],
                            data_limit_bytes=storage.DEFAULT_LIMIT)
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=SimpleNamespace(read=lambda: {"dashboard": grant})))
    requests = RootRequests(SimpleNamespace(invoker=invoker))
    monkeypatch.setattr("boxmunge.api.root_requests.remap_offset", lambda _: 165536)
    def full(*a, **kw):
        raise ValueError("Plugin dashboard data reached its limit. Raise --data-limit-mib.")
    monkeypatch.setattr(storage, "require_room", full)
    with pytest.raises(ActionError, match="Raise --data-limit-mib") as error:
        requests.app((12, 227536, 227536))
    assert error.value.http_status == 503


def test_slow_measurement_does_not_queue_other_requests(docker, monkeypatch):
    import threading
    import time
    storage.ensure("dashboard", ENTRY)
    storage.invalidate("dashboard")
    entered, release = threading.Event(), threading.Event()
    errors = []
    def slow(*a, **kw):
        entered.set()
        assert release.wait(2)
        return "4\t/data\n"
    monkeypatch.setattr(storage, "helper_output", slow)
    def measure():
        try:
            storage.usage("dashboard", ENTRY)
        except BaseException as exc:
            errors.append(exc)
    worker = threading.Thread(target=measure)
    worker.start()
    try:
        assert entered.wait(1)
        started = time.monotonic()
        with pytest.raises(ValueError, match="already running"):
            storage.usage("dashboard", ENTRY)
        assert time.monotonic() - started < .1
    finally:
        release.set()
        worker.join(2)
    assert not worker.is_alive() and not errors
