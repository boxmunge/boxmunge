# SPDX-License-Identifier: Apache-2.0
"""Only publisher-bound plugin data is mounted, retained, and accounted for."""
import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from boxmunge import plugin_storage as storage
from boxmunge.api.result import ActionError
from boxmunge.api.root_requests import RootRequests
from boxmunge.health_checks import plugin_storage as health
from boxmunge.plugin_overlay import generate
from tests.userns_helpers import S, ready_box

ENTRY = {"uid": 62000, "data_limit_bytes": storage.DEFAULT_LIMIT,
         "release": {"publisher": {"issuer": "https://issuer.example", "subject": "publisher"}}}


@pytest.fixture(autouse=True)
def isolated_refresher(monkeypatch):
    initial_wait = getattr(storage, 'FIRST_SAMPLE_SECONDS', None)
    monkeypatch.setattr(storage, "_start_refresher_locked", lambda: None)
    monkeypatch.setattr(storage, "MEASUREMENT_SECONDS", .02)
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", .02, raising=False)
    with storage._guard:
        storage._cache.clear()
        storage._watched.clear()
    yield initial_wait
    with storage._guard:
        storage._cache.clear()
        storage._watched.clear()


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
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: "4\t/data\n1\n")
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
    model = generate("dashboard", "registry.example/image@sha256:" + "a" * 64, 62000, S + 62000,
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
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: f"{used // 1024}\t/data\n1\n")
    with pytest.raises(ValueError, match="raise --data-limit-mib"):
        storage.require_room("dashboard", ENTRY, fresh=True)
    raised = {**ENTRY, "data_limit_bytes": 2 * used}
    assert storage.require_room("dashboard", raised, fresh=True) == used
    storage.purge("dashboard", raised)
    assert not docker[0]


def test_usage_is_cached_briefly_but_fresh_checks_remeasure(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: "8192\t/data\n1\n")
    assert storage.usage("dashboard", ENTRY) == 4096
    assert storage.usage("dashboard", ENTRY, fresh=True) == 8192 * 1024


@pytest.mark.parametrize("used,status", [(79, "ok"), (80, "warn"), (99, "warn"), (100, "warn")])
def test_health_warns_at_eighty_percent_including_the_limit(paths, monkeypatch, used, status):
    (paths.config / "plugins.yml").touch()
    monkeypatch.setattr(health.PluginStore, "entries", lambda _: {"dashboard": ENTRY})
    monkeypatch.setattr(health, "measurement", lambda *a, **kw: ((ENTRY["data_limit_bytes"] * used + 99) // 100, 1))
    assert health.check_plugin_storage(paths).status == status


def test_full_volume_is_explained_to_the_plugin_before_api_work(paths, monkeypatch):
    grant = SimpleNamespace(uid=62000, phase="active", name="dashboard", release=ENTRY["release"],
                            data_limit_bytes=storage.DEFAULT_LIMIT)
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=SimpleNamespace(read=lambda: {"dashboard": grant})))
    requests = RootRequests(SimpleNamespace(invoker=invoker))
    ready_box(paths, monkeypatch)
    def full(*a, **kw):
        raise ValueError("Plugin dashboard data reached its limit. Raise --data-limit-mib.")
    monkeypatch.setattr(storage, "require_room", full)
    with pytest.raises(ActionError, match="Raise --data-limit-mib") as error:
        requests.app((12, S + 62000, S + 62000))
    assert error.value.http_status == 503


def test_parallel_admission_uses_last_measurement_during_refresh(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    entered, release = threading.Event(), threading.Event()
    def slow(*a, **kw):
        entered.set()
        assert release.wait(2)
        return "8\t/data\n2\n"
    monkeypatch.setattr(storage, "helper_output", slow)
    token = storage._track("dashboard", ENTRY)
    with ThreadPoolExecutor(max_workers=9) as pool:
        refreshing = pool.submit(storage._refresh, "dashboard", ENTRY, token)
        try:
            assert entered.wait(1)
            requests = [pool.submit(storage.require_room, "dashboard", ENTRY) for _ in range(8)]
            assert [request.result(timeout=.5) for request in requests] == [4096] * 8
        finally:
            release.set()
        assert refreshing.result(timeout=1) == (8192, 2)
    assert storage.usage("dashboard", ENTRY) == 8192


def test_admission_never_runs_a_helper_for_missing_or_stale_measurement(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    def forbidden(*a, **kw):
        pytest.fail("admission started a helper")
    monkeypatch.setattr(storage, "helper_output", forbidden)
    # An exact sample time: with the real clock's reading, (t + 120) - t can
    # round above 120 and fail the boundary check on its own.
    token, _, measured = storage._cache["dashboard"]
    measured_at = 1000.0
    storage._cache["dashboard"] = (token, measured_at, measured)
    monkeypatch.setattr(storage.time, "monotonic", lambda: measured_at + 120)
    assert storage.require_room("dashboard", ENTRY) == 4096
    monkeypatch.setattr(storage.time, "monotonic", lambda: measured_at + 120.001)
    with pytest.raises(ValueError, match="older than 120"):
        storage.require_room("dashboard", ENTRY)
    storage.invalidate("dashboard")
    with pytest.raises(ValueError, match="has not been measured yet"):
        storage.require_room("dashboard", ENTRY)


def test_failed_refresh_keeps_previous_sample_and_retries_later(docker, monkeypatch, caplog):
    storage.ensure("dashboard", ENTRY)
    old = storage._cache["dashboard"]
    def fail(*a, **kw):
        raise storage.DockerError("temporary failure")
    monkeypatch.setattr(storage, "helper_output", fail)
    token = storage._track("dashboard", ENTRY)
    with pytest.raises(ValueError, match="within thirty seconds"):
        storage._refresh("dashboard", ENTRY, token)
    assert storage._cache["dashboard"] == old
    assert storage.require_room("dashboard", ENTRY) == 4096


def test_invalidation_during_measurement_does_not_publish_old_sample(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    def invalidate(*a, **kw):
        storage.invalidate("dashboard")
        return "4\t/data\n1\n"
    monkeypatch.setattr(storage, "helper_output", invalidate)
    token = storage._track("dashboard", ENTRY)
    assert storage._refresh("dashboard", ENTRY, token) is None
    assert "dashboard" not in storage._cache


@pytest.mark.parametrize("files,refused", [(100_000, False), (100_001, True)])
def test_entry_limit_checks_empty_files_independently_of_bytes(docker, monkeypatch, files, refused):
    storage.ensure("dashboard", ENTRY)
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: f"4\t/data\n{files}\n")
    if refused:
        with pytest.raises(ValueError, match="100000-entry limit"):
            storage.require_room("dashboard", ENTRY, fresh=True)
    else:
        assert storage.require_room("dashboard", ENTRY, fresh=True) == 4096


@pytest.mark.parametrize("files,status", [(79_999, "ok"), (80_000, "warn"), (100_000, "warn"), (100_001, "warn")])
def test_health_reports_entry_limit(paths, monkeypatch, files, status):
    (paths.config / "plugins.yml").touch()
    monkeypatch.setattr(health.PluginStore, "entries", lambda _: {"dashboard": ENTRY})
    monkeypatch.setattr(health, "measurement", lambda *a, **kw: (4096, files))
    assert health.check_plugin_storage(paths).status == status


@pytest.mark.parametrize('used,files,limit,remedy', [
    (storage.DEFAULT_LIMIT, 1, str(storage.DEFAULT_LIMIT), 'Raise'),
    (4096, 100_001, '100000', 'Free'),
    (storage.DEFAULT_LIMIT, 100_001, '100000', 'Free'),
])
def test_full_plugin_warns_without_rollback_and_admission_still_refuses(paths, monkeypatch, used, files, limit, remedy):
    from boxmunge.commands.health_cmd import HealthReport
    (paths.config / 'plugins.yml').touch()
    monkeypatch.setattr(health.PluginStore, 'entries', lambda _: {'dashboard': ENTRY})
    monkeypatch.setattr(health, 'measurement', lambda *a, **kw: (used, files))
    monkeypatch.setattr(storage, 'measurement', lambda *a, **kw: (used, files))
    check = health.check_plugin_storage(paths)
    assert HealthReport(checks=[check]).exit_code == 1
    assert check.status == 'warn'
    assert all(text in check.detail for text in ('dashboard', limit, remedy, 'API and starts refused'))
    with pytest.raises(ValueError, match='limit'):
        storage.require_room('dashboard', ENTRY)


def test_correct_large_volume_heal_skips_chown_and_short_deadline(docker, monkeypatch):
    def ownership(label, mounts, script, *, timeout):
        # Simulate a correctly owned volume whose metadata traversal takes 20 s.
        assert timeout > 20
        assert r"\( ! -user 62000 -o ! -group 62000 \) -exec chown -h 62000:62000" in script
    monkeypatch.setattr(storage, "run_helper", ownership)
    storage.ensure("dashboard", ENTRY)


def test_over_entry_limit_refuses_before_ownership_repair(docker, monkeypatch):
    def ownership(*a, **kw):
        pytest.fail("ownership repair ran before checking entry limit")
    monkeypatch.setattr(storage, "run_helper", ownership)
    monkeypatch.setattr(storage, "helper_output", lambda *a, **kw: "4\t/data\n100001\n")
    with pytest.raises(ValueError, match="entry limit"):
        storage.ensure("dashboard", ENTRY)


def test_entry_counter_handles_newlines_and_hard_links(docker, monkeypatch, tmp_path):
    import shlex
    import subprocess
    (tmp_path / "file\nwith-newline").touch()
    (tmp_path / "subdir").mkdir()
    (tmp_path / "link").symlink_to("subdir")
    (tmp_path / "hardlink").hardlink_to(tmp_path / "file\nwith-newline")
    scripts = []
    monkeypatch.setattr(storage, "helper_output", lambda label, mounts, script, **kw: scripts.append(script) or "4\t/data\n1\n")
    storage.ensure("dashboard", ENTRY)
    output = subprocess.run(["sh", "-c", scripts[0].replace("/data", shlex.quote(str(tmp_path)))],
                            capture_output=True, text=True, check=True).stdout
    assert output.splitlines()[-1] == "5"


def test_registry_of_watched_plugins_is_uid_bounded():
    for number in range(129):
        storage._track(f"plugin{number}", {**ENTRY, "uid": 62000 + number % 128})
    assert len(storage._watched) == 128
    assert "plugin0" not in storage._watched


def test_refresher_logs_failure_and_waits_thirty_seconds_before_retry(paths, monkeypatch, caplog):
    class StopWorker(BaseException):
        pass
    monkeypatch.setattr(storage.time, "monotonic", lambda: 10)
    storage._track("dashboard", ENTRY, paths=paths)
    attempts, waits = [], []
    def fail(project, entry, token):
        attempts.append(project)
        raise ValueError("temporary measurement error")
    def stop_waiting(delay):
        waits.append(delay)
        raise StopWorker()
    monkeypatch.setattr(storage, "_refresh", fail)
    monkeypatch.setattr(storage._changed, "wait", stop_waiting)
    with pytest.raises(StopWorker):
        storage._refresher()
    assert attempts == ["dashboard"] and waits == [30]
    assert not storage._inflight
    assert "storage refresh failed" in caplog.text
    assert "temporary measurement error" in caplog.text


def test_missing_sample_schedules_background_refresh_without_helper(paths, docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    storage.invalidate("dashboard")
    starts = []
    monkeypatch.setattr(storage, "_start_refresher_locked", lambda: starts.append(True))
    monkeypatch.setattr(storage.time, "monotonic", lambda: 17)
    with pytest.raises(ValueError, match="has not been measured yet"):
        storage.require_room("dashboard", ENTRY, paths=paths)
    assert starts == [True]
    assert storage._watched["dashboard"][3] == 17


@pytest.fixture
def registered(paths, monkeypatch):
    import os
    import yaml
    from boxmunge.api import plugin_grants
    from boxmunge import plugin_store
    checked = plugin_grants.PluginGrants(paths, owner=os.getuid())
    monkeypatch.setattr(plugin_store, "installed", lambda _: checked.read())
    doc = {"version": 1, "plugins": {"dashboard": {**copy.deepcopy(ENTRY), "phase": "active",
           "revision": "r1", "grant": {"myapp": "observe"}, "host": "ui.example.com"}}}
    def publish():
        checked.path.write_text(yaml.safe_dump(doc))
    publish()
    return doc, publish, checked


@pytest.mark.parametrize("change", ["removed", "inactive", "uid", "publisher", "no-storage"])
def test_background_reconciliation_stops_retired_or_replaced_registration(paths, docker, registered, monkeypatch, change):
    storage.ensure("dashboard", ENTRY)
    token = storage._track("dashboard", ENTRY, paths=paths)
    doc, publish, _ = registered
    if change == "removed":
        del doc["plugins"]["dashboard"]
    elif change == "inactive":
        doc["plugins"]["dashboard"]["phase"] = "removing"
    elif change == "uid":
        doc["plugins"]["dashboard"]["uid"] = 62001
    elif change == "publisher":
        doc["plugins"]["dashboard"]["release"]["publisher"]["subject"] = "new-publisher"
    else:
        del doc["plugins"]["dashboard"]["data_limit_bytes"]
    publish()
    _, calls = docker
    before = len(calls)
    storage._watched["dashboard"][3] = 0
    class StopWorker(BaseException):
        pass
    def stop_waiting(delay):
        assert delay is None
        raise StopWorker()
    monkeypatch.setattr(storage._changed, "wait", stop_waiting)
    with pytest.raises(StopWorker):
        storage._refresher()
    assert len(calls) == before  # no volume inspection or helper after removal
    assert "dashboard" not in storage._watched and "dashboard" not in storage._cache
    assert storage.name("dashboard") in docker[0]  # retained data was untouched
    assert token not in storage._inflight


def test_transient_unreadable_registry_does_not_renew_sample_and_recovers(paths, docker, registered, monkeypatch):
    import errno
    from boxmunge.state import StateError
    storage.ensure("dashboard", ENTRY)
    token = storage._track("dashboard", ENTRY, paths=paths)
    _, _, checked = registered
    read, attempts = checked.read, []
    def flaky_read():
        attempts.append(True)
        if len(attempts) == 1:
            raise StateError("temporary registry read failure") from OSError(errno.EMFILE, "too many open files")
        return read()
    monkeypatch.setattr(checked, "read", flaky_read)
    old = storage._cache["dashboard"]
    before = len(docker[1])
    with pytest.raises(ValueError, match="Cannot verify active"):
        storage._refresh("dashboard", ENTRY, token)
    assert len(docker[1]) == before and storage._cache["dashboard"] == old
    assert storage.require_room("dashboard", ENTRY, paths=paths) == 4096
    assert len(attempts) == 1  # cached admission does not read the registry
    monkeypatch.setattr(storage.time, "monotonic", lambda: old[1] + 120.001)
    with pytest.raises(ValueError, match="older than 120"):
        storage.require_room("dashboard", ENTRY, paths=paths)
    assert storage._refresh("dashboard", ENTRY, token) == (4096, 1)
    assert storage.require_room("dashboard", ENTRY, paths=paths) == 4096
    assert len(attempts) == 3  # registry checked before Docker and before publication


def test_registration_removed_during_scan_cannot_publish_fresh_sample(paths, docker, registered, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    token = storage._track("dashboard", ENTRY, paths=paths)
    doc, publish, _ = registered
    def remove_during_scan(*a, **kw):
        doc["plugins"].clear()
        publish()
        return "8\t/data\n2\n"
    monkeypatch.setattr(storage, "helper_output", remove_during_scan)
    assert storage._refresh("dashboard", ENTRY, token) is None
    assert "dashboard" not in storage._watched and "dashboard" not in storage._cache


def test_old_registry_read_cannot_discard_new_watch_generation(paths, docker, registered, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    token = storage._track("dashboard", ENTRY, paths=paths)
    _, _, checked = registered
    replacement = {**ENTRY, "uid": 62001}
    newer = []
    def replace_during_read():
        newer.append(storage._track("dashboard", replacement, paths=paths))
        return {}
    monkeypatch.setattr(checked, "read", replace_during_read)
    assert storage._refresh("dashboard", ENTRY, token) is None
    assert storage._watched["dashboard"][2] is newer[0]
    assert storage._watched["dashboard"][1]["uid"] == 62001


def test_supervisor_measurements_do_not_start_persistent_background_watches(docker, monkeypatch):
    starts = []
    monkeypatch.setattr(storage, "_start_refresher_locked", lambda: starts.append(True))
    storage.ensure("dashboard", ENTRY)
    assert storage.usage("dashboard", ENTRY, fresh=True) == 4096
    assert not starts
    assert storage._watched["dashboard"][4] is None


def test_first_request_waits_for_the_initial_background_measurement(monkeypatch):
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", 1)
    waiting = threading.Event()
    wait = storage._changed.wait
    def signal_wait(timeout):
        waiting.set()
        return wait(timeout)
    monkeypatch.setattr(storage._changed, "wait", signal_wait)
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(storage.require_room, "dashboard", ENTRY)
        assert waiting.wait(.5)
        with storage._changed:
            token = storage._watched["dashboard"][2]
            storage._cache["dashboard"] = (token, storage.time.monotonic(), (4096, 1))
            storage._changed.notify_all()
        assert request.result(timeout=.5) == 4096


def test_missing_initial_sample_waits_only_for_the_measurement_bound(monkeypatch):
    import time
    monkeypatch.setattr(storage, "MEASUREMENT_SECONDS", .02)
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", .02, raising=False)
    waits, wait = [], storage._changed.wait
    def counted(timeout):
        waits.append(timeout)
        return wait(timeout)
    monkeypatch.setattr(storage._changed, "wait", counted)
    started = time.monotonic()
    with pytest.raises(ValueError, match="has not been measured yet: the first measurement did not finish within"):
        storage.require_room("dashboard", ENTRY)
    assert waits and 0 < waits[0] <= .02
    assert time.monotonic() - started < .5


def test_stale_measurement_refuses_without_waiting(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    token, measured_at, measured = storage._cache["dashboard"]
    monkeypatch.setattr(storage.time, "monotonic", lambda: measured_at + 120.001)
    monkeypatch.setattr(storage._changed, "wait", lambda *a: pytest.fail("stale sample waited"))
    with pytest.raises(ValueError, match="older than 120 seconds"):
        storage.require_room("dashboard", ENTRY)


@pytest.fixture
def short_sock():
    """A socket path short enough for AF_UNIX (104 bytes on macOS)."""
    import shutil
    import tempfile
    from pathlib import Path
    directory = Path(tempfile.mkdtemp(prefix="bm-", dir="/tmp"))
    yield directory / "api.sock"
    shutil.rmtree(directory, ignore_errors=True)


def test_initial_measurement_wait_does_not_block_the_accept_thread(paths, monkeypatch, short_sock):
    from tests.api.test_worker_capacity import worker_server
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", 3)
    waiting, threads = threading.Event(), []
    wait = storage._changed.wait
    def signal_wait(timeout):
        threads.append(threading.current_thread().name)
        waiting.set()
        return wait(timeout)
    monkeypatch.setattr(storage._changed, "wait", signal_wait)
    class Requests:
        def __init__(self, service):
            pass
        def call(self, operation, doc, peer):
            return {"used": storage.require_room("dashboard", ENTRY)} if peer[1] == S + 62000 else {}
    with worker_server(short_sock, paths, monkeypatch, 1) as worker:
        monkeypatch.setattr("boxmunge.api.root_requests.RootRequests", Requests)
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(worker.request, S + 62000, "/v1/local/plugin", {})
            assert waiting.wait(1)
            assert worker.request(0, "/v1/local/operator", {})[0] == 200
            assert not first.done()
            with storage._changed:
                token = storage._watched["dashboard"][2]
                storage._cache["dashboard"] = (token, storage.time.monotonic(), (4096, 1))
                storage._changed.notify_all()
            status, body = first.result(timeout=1)
            assert status == 200 and body["data"]["used"] == 4096
        assert threads and all("process_request_thread" in name for name in threads)


@pytest.mark.parametrize('failure,reason', [('docker', 'Cannot inspect plugin data storage'),
                                           ('missing', 'data volume is missing'),
                                           ('unexpected', 'an unexpected error; see the apid-worker journal')])
def test_first_sample_failure_wakes_waiter_with_its_cause(paths, docker, registered, monkeypatch, failure, reason):
    storage.ensure("dashboard", ENTRY)
    storage.invalidate("dashboard")
    monkeypatch.setattr(storage, "MEASUREMENT_SECONDS", 1)
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", 1, raising=False)
    original_run, volumes = storage.run, copy.deepcopy(docker[0])
    token = storage._track("dashboard", ENTRY, paths=paths)
    if failure == "docker":
        def offline(*args, **kwargs):
            raise storage.DockerError("Docker unavailable")
        monkeypatch.setattr(storage, "run", offline)
    elif failure == "unexpected":
        def malformed(*args, **kwargs):
            raise KeyError("unexpected inspect shape")
        monkeypatch.setattr(storage, "run", malformed)
    else:
        docker[0].clear()
    class StopWorker(BaseException):
        pass
    waiting = threading.Event()
    real_wait = storage._changed.wait
    main = threading.current_thread()
    def wait(timeout):
        if threading.current_thread() is main:
            raise StopWorker()
        waiting.set()
        return real_wait(timeout)
    monkeypatch.setattr(storage._changed, "wait", wait)
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(storage.require_room, "dashboard", ENTRY, paths=paths)
        assert waiting.wait(.5)
        with pytest.raises(StopWorker):
            storage._refresher()
        with pytest.raises(ValueError, match=reason) as refused:
            request.result(timeout=.25)
    assert "not been measured yet" not in str(refused.value)
    assert "inspect shape" not in str(refused.value)  # raw unexpected text stays in the journal
    assert token not in storage._inflight
    # Successful retry clears the old error; it cannot explain a later stale sample.
    monkeypatch.setattr(storage, 'run', original_run)
    docker[0].update(volumes)
    assert storage._refresh('dashboard', ENTRY, token) == (4096, 1)
    assert storage.require_room('dashboard', ENTRY) == 4096
    measured_at = storage._cache['dashboard'][1]
    monkeypatch.setattr(storage, 'time', SimpleNamespace(monotonic=lambda: measured_at + 121))
    with pytest.raises(ValueError, match='measurement is older than 120 seconds'):
        storage.require_room('dashboard', ENTRY)


def test_initial_wait_covers_both_inspects_and_the_usage_helper(monkeypatch, isolated_refresher):
    waits = []
    assert isolated_refresher == 40
    monkeypatch.setattr(storage, "FIRST_SAMPLE_SECONDS", isolated_refresher)
    def wait_for(predicate, timeout):
        waits.append(timeout)
        return False
    monkeypatch.setattr(storage._changed, "wait_for", wait_for)
    with pytest.raises(ValueError, match="has not been measured yet"):
        storage.require_room("dashboard", ENTRY)
    assert waits == [40]


def test_a_watch_replaced_during_the_first_wait_says_so(docker, monkeypatch):
    storage.ensure("dashboard", ENTRY)
    storage.invalidate("dashboard")
    def replaced(predicate, timeout):
        storage._watched.pop("dashboard", None)
        return predicate()
    monkeypatch.setattr(storage._changed, "wait_for", replaced)
    with pytest.raises(ValueError, match="registration changed during measurement"):
        storage.require_room("dashboard", ENTRY)
