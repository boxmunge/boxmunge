# SPDX-License-Identifier: Apache-2.0
"""Read-only event sharing, bounded replay and current per-provider scope."""
import copy
import json
import asyncio
import threading
import time

import pytest

from boxmunge.admin_manifest import contract
from boxmunge.api.result import ActionError
from boxmunge.app_event_hub import AppEventHub
from boxmunge.app_event_parser import EventParser
from tests.test_app_bridge import MANIFEST
from tests.userns_helpers import ready_dev_box

SPEC = {"path": "/admin/events", "max_event_bytes": 4096, "max_rate": 10}


def messages(frames):
    output = []
    for raw in frames:
        fields = dict(line.split(": ", 1) for line in raw.decode().splitlines() if ": " in line)
        output.append((fields["event"], json.loads(fields["data"])["data"], fields.get("id")))
    return output


class Source:
    def __init__(self):
        self.loop, self.items = asyncio.get_running_loop(), asyncio.Queue()
        self.queue, self.closed = self, threading.Event()

    def put(self, value):
        self.loop.call_soon_threadsafe(self.items.put_nowait, value)

    async def chunks(self):
        while not self.closed.is_set():
            chunk = await self.items.get()
            if chunk is None:
                return
            yield chunk

    def close(self):
        self.closed.set()
        self.queue.put(None)


class Relay:
    def __init__(self, paths):
        self.paths, self.sources, self.calls, self.thread_ids = paths, {}, [], []
        self.specs = {"shop": SPEC, "uptime": SPEC}

    def event_specs(self, allowed):
        return {name: self.specs[name] for name in sorted(allowed) if name in self.specs}

    async def open_events(self, project, specification):
        source = Source()
        self.sources.setdefault(project, []).append(source)
        self.calls.append(project)
        self.thread_ids.append(threading.get_ident())
        return source


@pytest.fixture
def hub(paths):
    instance = AppEventHub(Relay(paths))
    yield instance
    instance.close()


def wait_for(predicate, timeout=1):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return
        threading.Event().wait(.002)
    assert predicate()


def send(hub, project, index=1, name="changed"):
    hub.relay.sources[project][-1].queue.put(f"event: {name}\ndata: {{\"index\":{index}}}\n\n".encode())


def test_shared_source_filters_projects_and_keeps_last_upstream_for_rotation(hub):
    one = hub.subscribe(lambda: {"shop"})
    two = hub.subscribe(lambda: {"shop", "uptime"})
    try:
        wait_for(lambda: hub.sequence == 2)
        one.poll(), two.poll()  # initial snapshot markers
        send(hub, "shop")
        send(hub, "uptime")
        wait_for(lambda: hub.sequence == 4)
        assert [event[0] for event in messages(one.poll())] == ["app.shop.changed"]
        assert {event[0] for event in messages(two.poll())} == {"app.shop.changed", "app.uptime.changed"}
        one.close()
        assert not hub.relay.sources["shop"][0].closed.is_set()
        two.close()
        assert all(not source.closed.is_set() for sources in hub.relay.sources.values() for source in sources)
        assert hub.relay.calls.count("shop") == 1
        assert len(set(hub.relay.thread_ids)) == 1
        assert hub.io_thread.name == "app-events-io"
    finally:
        one.close(), two.close()


def test_grant_removal_blocks_pending_payload_and_closes_source(hub):
    scope = {"shop"}
    sub = hub.subscribe(lambda: set(scope))
    sub.poll()
    wait_for(lambda: "shop" in hub.relay.sources)
    send(hub, "shop")
    wait_for(lambda: hub.sequence == 2)
    scope.clear()
    assert sub.poll() == []
    assert hub.relay.sources["shop"][0].closed.is_set()
    sub.close()


def test_resume_keeps_per_project_order_and_fleet_has_a_single_cursor(hub):
    sub = hub.subscribe(lambda: {"shop", "uptime"})
    keep_alive = hub.subscribe(lambda: {"shop", "uptime"})
    sub.poll()
    wait_for(lambda: hub.sequence == 2)
    sub.poll()  # upstream connection snapshot markers
    for project in ("shop", "uptime"):
        for index in (1, 2, 3):
            send(hub, project, index)
    wait_for(lambda: hub.sequence == 8)
    events = messages(sub.poll())
    sub.close()
    resumed = hub.subscribe(lambda: {"shop", "uptime"}, [events[1][2]])
    try:
        replay = messages(resumed.poll())
        assert replay == events[2:]
        for project in ("shop", "uptime"):
            indices = [body["index"] for name, body, _ in replay if name == f"app.{project}.changed"]
            assert indices == sorted(indices)
    finally:
        resumed.close()
        keep_alive.close()


def test_overflow_and_old_epoch_request_a_snapshot(hub, monkeypatch):
    monkeypatch.setattr("boxmunge.app_event_hub.RING_SIZE", 2)
    sub = hub.subscribe(lambda: {"shop"})
    sub.poll()
    wait_for(lambda: "shop" in hub.relay.sources)
    for index in range(4):
        send(hub, "shop", index)
    wait_for(lambda: hub.sequence == 5)
    assert messages(sub.poll())[0][0] == "app.shop.snapshot"
    sub.close()
    replay = hub.subscribe(lambda: {"shop"}, ["app1." + "a" * 16 + ".1"])
    try:
        assert messages(replay.poll())[0][1]["reload"] is True
    finally:
        replay.close()


def test_rate_drops_are_counted_without_closing_or_merging(hub):
    hub.relay.specs["shop"] = {**SPEC, "max_rate": 1}
    sub = hub.subscribe(lambda: {"shop"})
    sub.poll()
    wait_for(lambda: "shop" in hub.relay.sources)
    sub.poll()  # connection snapshot marker
    for index in range(5):
        send(hub, "shop", index)
    wait_for(lambda: hub.providers["shop"].drops == 3)
    first = messages(sub.poll())
    assert [event[0] for event in first] == ["app.shop.changed", "app.shop.dropped"]
    assert first[0][1] == {"index": 0}
    assert first[1][1]["count"] == 1
    assert not hub.relay.sources["shop"][0].closed.is_set()
    hub.providers["shop"].warned -= 1.1
    sub.next_due = 0
    second = messages(sub.poll())
    assert second[0][1]["count"] == 3
    sub.close()


@pytest.mark.parametrize("raw,valid", [(b'event: update\ndata: {"x":1}\n\n', True),
    (b'event: update\r\ndata: {"x":1}\r\n\r\n', True),
    (b'event: update\rdata: {"x":1}\r\r', True),
    (b'\xef\xbb\xbfevent: update\ndata: {"x":1}\n\n', True),
    (b'event: update\ndata: {\ndata: "x":1}\n\n', True),
    (b'event: Update\ndata: {}\n\n', False), (b'event: x.y\ndata: {}\n\n', False),
    (b'event: update\ndata: {"x":1,"x":2}\n\n', False),
    (b'event: update\ndata: {"x":1e999}\n\n', False),
    (b'event: update\ndata: {"x":"\xff"}\n\n', False),
    (b'event: update\nevent: other\ndata: {}\n\n', True),
    (b'event: update\ndata: ' + b'x' * 512 + b'\n\n', False)])
def test_input_is_validated_even_when_split_at_every_byte(raw, valid):
    parser, result = EventParser(128), []
    for byte in raw:
        result.extend(parser.feed(bytes([byte])))
    assert len(result) == 1
    assert (result[0][2] is None) is valid


def test_ids_and_comments_never_replace_the_platform_cursor():
    parser = EventParser(4096)
    assert list(parser.feed(b': heartbeat\nid: injected\nretry: 0\nevent: ok\ndata: true\n\n')) == [("ok", True, None)]


@pytest.mark.parametrize("field,value", [("max_event_bytes", 16385), ("max_event_bytes", True),
    ("max_rate", 51), ("max_rate", False), ("path", "/events?url=other")])
def test_manifest_refuses_invalid_stream_limits(field, value):
    doc = copy.deepcopy(MANIFEST)
    doc["admin"]["events"] = {**SPEC, field: value}
    with pytest.raises(ValueError):
        contract(doc)


def test_provider_capacity_refuses_before_any_partial_subscription(hub, monkeypatch):
    monkeypatch.setattr("boxmunge.app_event_hub.MAX_PROVIDERS", 1)
    one = hub.subscribe(lambda: {"shop"})
    try:
        with pytest.raises(ActionError, match="provider limit"):
            hub.subscribe(lambda: {"shop", "uptime"})
        assert set(hub.providers) == {"shop"}
        assert hub.providers["shop"].subscribers == {one}
    finally:
        one.close()


def test_memory_pressure_retires_old_records_and_keeps_existing_stream_open(hub, monkeypatch):
    monkeypatch.setattr("boxmunge.app_event_hub.MAX_RING_BYTES", 512)
    sub = hub.subscribe(lambda: {"shop"})
    sub.poll()
    wait_for(lambda: "shop" in hub.relay.sources)
    for index in range(5):
        send(hub, "shop", index)
    wait_for(lambda: hub.sequence == 6)
    assert hub.buffered <= 512
    assert not hub.relay.sources["shop"][0].closed.is_set()
    assert hub.providers["shop"].floor > 0
    assert hub.providers["shop"].drops == 0
    sub.close()


def test_fixture_events_travel_over_the_existing_api_stream_under_250ms(tmp_path, capsys, monkeypatch):
    import statistics
    import tempfile
    from pathlib import Path
    from boxmunge.api.apid import build_dev_app
    from boxmunge.api.dev.fixture import make_fixture
    from tests.api.test_sse import next_message, open_stream
    from tests.api.unix_http import serving
    fixture = make_fixture(tmp_path / "fixture")
    ready_dev_box(fixture, monkeypatch)
    app = build_dev_app(fixture.root, "dashboard", controls=True)
    with tempfile.TemporaryDirectory(prefix="bm-event-", dir="/tmp") as directory:
        path = Path(directory) / "api.sock"
        with serving(app, path):
            connection, response = open_stream(path, "/v1/events")
            delays = []
            try:
                assert response.status == 200
                while len(delays) < 5:
                    event = next_message(response)
                    if event["event"] == "app.shop.changed":
                        delays.append((time.monotonic() - event["data"]["data"]["emitted_monotonic"]) * 1000)
                assert max(delays) < 250, delays
            finally:
                connection.close()
                response.close()
    with capsys.disabled():
        print(f"App event relay: n={len(delays)}, median={statistics.median(delays):.3f}ms, max={max(delays):.3f}ms")


def test_signed_app_socket_to_plugin_stream_latency(tmp_path, monkeypatch, capsys):
    import os
    import socket
    import statistics
    import tempfile
    import types
    from pathlib import Path
    from boxmunge.api.apid import build_dev_app
    from boxmunge.api.dev.fixture import make_fixture
    from boxmunge.app_bridge import AppRelay
    from tests.api.test_sse import next_message, open_stream
    from tests.api.unix_http import serving
    from boxmunge_admin import event_bytes, SSE_HEADERS, SQLiteReplay, load_project_keys, verify_request
    from boxmunge_admin.listen import _Server, _Handler
    fixture = make_fixture(tmp_path / "fixture")
    ready_dev_box(fixture, monkeypatch)
    app = build_dev_app(fixture.root, "dashboard", controls=True)
    relay = app._invoker._app_relay
    relay.open_events = types.MethodType(AppRelay.open_events, relay)
    relay.event_specs = lambda allowed: {"shop": SPEC} if "shop" in allowed else {}
    with tempfile.TemporaryDirectory(prefix="bm-signed-event-", dir="/tmp") as directory:
        root = Path(directory)
        admin_path, api_path = root / "admin.sock", root / "api.sock"
        replay = SQLiteReplay(root / "replay.sqlite")
        def provider(environ, start):
            identity = verify_request("GET", environ["boxmunge.raw_target"], b"", environ["boxmunge.headers"],
                                      **load_project_keys(relay.keys.public_dir("shop") / "keys.json"), claim_nonce=replay)
            assert identity["principal"] == "project:shop"
            start("200 OK", list(SSE_HEADERS))
            for index in range(10):
                yield event_bytes("changed", {"index": index, "emitted_monotonic": time.monotonic()})
                time.sleep(.1)
        server = _Server(str(admin_path), _Handler)
        server.set_app(provider)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        worker.start()
        monkeypatch.setattr(relay.keys, "socket_dir", lambda project: root)
        if not hasattr(os, "O_PATH") or not hasattr(socket, "SO_PEERCRED"):
            def local_connect(path, *, uid, gid, timeout):
                assert (uid, gid) == (os.getuid(), os.getgid())
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                peer.settimeout(timeout)
                peer.connect(str(path))
                return peer
            monkeypatch.setattr("boxmunge.app_event_transport.connect", local_connect)
        try:
            with serving(app, api_path):
                connection, response = open_stream(api_path, "/v1/events")
                delays = []
                try:
                    assert response.status == 200
                    while len(delays) < 5:
                        event = next_message(response)
                        if event["event"] == "app.shop.changed":
                            delays.append((time.monotonic() - event["data"]["data"]["emitted_monotonic"]) * 1000)
                    assert max(delays) < 250, delays
                finally:
                    connection.close()
                    response.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(2)
        assert not worker.is_alive()
    with capsys.disabled():
        print(f"Signed Unix app → plugin API: n={len(delays)}, median={statistics.median(delays):.3f}ms, max={max(delays):.3f}ms")


def test_idle_api_disconnect_releases_the_last_upstream_after_grace(tmp_path, monkeypatch):
    import tempfile
    from pathlib import Path
    from boxmunge.api.apid import build_dev_app
    from boxmunge.api.dev.fixture import make_fixture
    from tests.api.test_sse import next_message, open_stream
    from tests.api.unix_http import serving
    fixture = make_fixture(tmp_path / "fixture")
    ready_dev_box(fixture, monkeypatch)
    app = build_dev_app(fixture.root, "dashboard", controls=True)
    relay = Relay(app._invoker.paths)
    relay.specs = {"shop": SPEC}
    # Reuse the real API's current grant callback, with an idle app source.
    app._invoker._app_relay._event_hub = hub = AppEventHub(relay)
    monkeypatch.setattr("boxmunge.api.sse.HEARTBEAT_INTERVAL", 60)
    monkeypatch.setattr("boxmunge.app_event_hub.IDLE_GRACE", .1)
    with tempfile.TemporaryDirectory(prefix="bm-idle-event-", dir="/tmp") as directory:
        with serving(app, Path(directory) / "api.sock"):
            connection, response = open_stream(Path(directory) / "api.sock", "/v1/events")
            assert response.status == 200
            assert next_message(response)["event"] == "snapshot"
            wait_for(lambda: len(relay.calls) == 1)  # only shop is in both fixture and fake provider set
            started = time.monotonic()
            connection.close()
            response.close()
            wait_for(lambda: relay.sources["shop"][0].closed.is_set(), timeout=1)
            assert time.monotonic() - started < 1
    assert hub.closed
