# SPDX-License-Identifier: Apache-2.0
"""Reconnect, replay and framing boundary regressions."""
import asyncio
from types import SimpleNamespace

import pytest

from boxmunge.app_event_hub import AppEventHub, Provider
from boxmunge.app_event_parser import EventParser
from boxmunge.app_event_transport import EventConnection
from boxmunge.app_transport import TransportError
from tests.test_app_events import SPEC, hub as hub_fixture, messages, wait_for

hub = hub_fixture


@pytest.mark.parametrize("stage", ["line", "trailer", "chunk", "ending", "length"])
@pytest.mark.parametrize("failure", ["eof", "oserror"])
@pytest.mark.parametrize("deliberate", [True, False])
def test_close_is_clean_at_each_pending_chunk_boundary(stage, failure, deliberate):
    async def scenario():
        reader = asyncio.StreamReader()
        prefix = {"line": b"", "trailer": b"0\r\n", "chunk": b"2\r\n",
                  "ending": b"1\r\nx", "length": b""}[stage]
        reader.feed_data(prefix)
        class Writer:
            def close(self):
                pass
            async def wait_closed(self):
                pass
        connection = EventConnection(reader, Writer(), chunked=stage != "length", length=2)
        async def consume():
            return [chunk async for chunk in connection.chunks()]
        pending = asyncio.create_task(consume())
        # Let chunks reach the incomplete boundary before interrupting it.
        for _ in range(10):
            await asyncio.sleep(0)
        assert not pending.done()
        if deliberate:
            connection.close()
        if failure == "eof":
            reader.feed_eof()
        else:
            reader.set_exception(OSError("peer gone"))
        if deliberate:
            await pending
        else:
            with pytest.raises(TransportError):
                await pending
    asyncio.run(scenario())


def test_cr_before_partial_data_line_does_not_eat_the_next_newline():
    first = b'event: a\rdata: {"n":1}'
    second = b'\n\nevent: b\ndata: {"n":2}\n\n'
    expected = [("a", {"n": 1}, None), ("b", {"n": 2}, None)]
    assert list(EventParser(4096).feed(first + second)) == expected
    parser = EventParser(4096)
    assert list(parser.feed(first)) + list(parser.feed(second)) == expected


@pytest.mark.parametrize("name", ["dropped", "snapshot"])
def test_app_cannot_impersonate_relay_markers(name):
    result = list(EventParser(4096).feed(f"event: {name}\ndata: {{}}\n\n".encode()))
    assert result == [(None, None, "event_name_or_data")]


def test_last_detach_keeps_the_upstream_for_reconnect_and_then_closes(hub, monkeypatch):
    monkeypatch.setattr("boxmunge.app_event_hub.IDLE_GRACE", 10)
    one = hub.subscribe(lambda: {"shop"})
    wait_for(lambda: hub.sequence == 1)
    source = hub.relay.sources["shop"][0]
    cursor = hub.identifier(hub.sequence)
    one.close()
    wait_for(lambda: hub.providers["shop"].idle_stop is not None)
    pending_stop = hub.providers["shop"].idle_stop
    assert not source.closed.is_set()
    source.put(b'event: changed\ndata: {"during_gap":true}\n\n')
    wait_for(lambda: hub.sequence == 2)
    two = hub.subscribe(lambda: {"shop"}, [cursor])
    assert [(name, body) for name, body, _ in messages(two.poll())] == [
        ("app.shop.changed", {"during_gap": True})]
    wait_for(pending_stop.cancelled)
    assert not source.closed.is_set()
    assert hub.relay.calls == ["shop"]
    monkeypatch.setattr("boxmunge.app_event_hub.IDLE_GRACE", .05)
    two.close()
    wait_for(source.closed.is_set)


def test_reconnect_snapshot_replays_between_events_in_cursor_order(hub):
    one = hub.subscribe(lambda: {"shop"})
    wait_for(lambda: hub.sequence == 1)
    provider = hub.providers["shop"]
    with hub.lock:
        provider.publish("changed", {"n": 1})
        cursor = hub.identifier(hub.sequence)
    one.close()
    source = hub.relay.sources["shop"][0]
    source.put(None)
    wait_for(lambda: len(hub.relay.sources["shop"]) == 2)
    wait_for(lambda: hub.sequence == 3)
    with hub.lock:
        provider.publish("changed", {"n": 2})
    resumed = hub.subscribe(lambda: {"shop"}, [cursor])
    try:
        events = messages(resumed.poll())
        assert [event[0] for event in events] == ["app.shop.snapshot", "app.shop.changed"]
        assert events[0][1]["reason"] == "connected"
        assert [event[2] for event in events] == [hub.identifier(3), hub.identifier(4)]
    finally:
        resumed.close()


def test_quiet_project_can_evict_the_globally_oldest_busy_record(paths, monkeypatch):
    hub = AppEventHub(SimpleNamespace(paths=paths))
    busy, quiet = Provider(hub, "busy", SPEC), Provider(hub, "quiet", SPEC)
    hub.providers = {"busy": busy, "quiet": quiet}
    monkeypatch.setattr("boxmunge.app_event_hub.MAX_RING_BYTES", 800)
    with hub.lock:
        for n in range(6):
            busy.publish("changed", {"n": n, "text": "x" * 60})
        old_floor = busy.floor
        for n in range(4):
            quiet.publish("changed", {"n": n})
    assert quiet.drops == 0
    assert all(name == "app.quiet.changed" for name, _, _ in messages([raw for _, _, raw in quiet.ring]))
    assert len(quiet.ring) == 4
    assert busy.floor > old_floor
    assert hub.buffered <= 800


def test_healthy_upstream_resets_reconnect_backoff(paths, monkeypatch):
    async def scenario():
        clock, delays = [0.0], []
        hub = AppEventHub(SimpleNamespace(paths=paths), clock=lambda: clock[0])
        provider = Provider(hub, "shop", SPEC)
        attempts = [0]
        class Connection:
            async def chunks(self):
                clock[0] += 6
                if False:
                    yield b""
            def close(self):
                pass
        async def connect(*args):
            attempts[0] += 1
            if attempts[0] < 3:
                raise OSError("unavailable")
            return Connection()
        async def sleep(delay):
            if delay >= .25:
                delays.append(delay)
                if len(delays) == 3:
                    provider.stop_event.set()
        hub.relay.open_events = connect
        monkeypatch.setattr("boxmunge.app_event_hub.asyncio.sleep", sleep)
        await provider._run()
        assert delays == [.25, .5, .25]
    asyncio.run(scenario())


def test_drop_logging_releases_the_hub_lock(hub, monkeypatch):
    sub = hub.subscribe(lambda: {"shop"})
    wait_for(lambda: hub.sequence == 1)
    provider = hub.providers["shop"]
    provider.drops = 3
    sub.ready.set()
    locks = []
    monkeypatch.setattr("boxmunge.app_event_hub.log_warning", lambda *a, **k: locks.append(hub.lock._is_owned()))
    sub.poll()
    assert locks == [False]
    sub.close()


def test_one_chunk_then_close_keeps_exponential_reconnect_backoff(paths, monkeypatch):
    async def scenario():
        delays = []
        hub = AppEventHub(SimpleNamespace(paths=paths), clock=lambda: 0)
        provider = Provider(hub, "shop", SPEC)
        class Connection:
            async def chunks(self):
                yield b": heartbeat\n\n"
            def close(self):
                pass
        async def connect(*args):
            return Connection()
        async def sleep(delay):
            if delay >= .25:
                delays.append(delay)
                if len(delays) == 5:
                    provider.stop_event.set()
        hub.relay.open_events = connect
        monkeypatch.setattr("boxmunge.app_event_hub.asyncio.sleep", sleep)
        await provider._run()
        assert delays == [.25, .5, 1, 2, 4]
    asyncio.run(scenario())
