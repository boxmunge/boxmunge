# SPDX-License-Identifier: Apache-2.0
import json
import threading
from datetime import datetime, timezone

import pytest

from boxmunge.api import sse
from boxmunge.api.apid import build_dev_app
from boxmunge.api.job_events import EventLog
from boxmunge.api.job_writer import new_record, publish
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.ulid import generate_ulid
from tests.api.fakes import make_invoker
from tests.api.unix_http import UnixHTTPConnection, call, serving


@pytest.fixture(autouse=True)
def fast_streams(monkeypatch):
    monkeypatch.setattr(sse, "POLL_INTERVAL", 0.01)
    monkeypatch.setattr(sse, "FLEET_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(sse, "HEARTBEAT_INTERVAL", 0.03)
    monkeypatch.setattr(sse, "MAX_DURATION", 0.2)


def messages(raw):
    result = []
    for chunk in raw.decode().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in chunk.splitlines() if ": " in line and not line.startswith(":"))
        if "data" in fields:
            fields["data"] = json.loads(fields["data"])
            result.append(fields)
    return result


def open_stream(path, target, headers=None):
    connection = UnixHTTPConnection(path)
    connection.request("GET", target, headers=headers or {})
    return connection, connection.getresponse()


def next_message(response):
    lines = []
    while line := response.readline():
        lines.append(line)
        if line == b"\n":
            parsed = messages(b"".join(lines))
            if parsed:
                return parsed[0]
            lines = []
    raise AssertionError("stream ended before expected event")


def test_terminal_job_stream_and_resume_replay(fixture_paths, sock_path):
    app = build_dev_app(fixture_paths.root, "dashboard")
    jobs = app.handle("POST", "/v1/actions/jobs.list", b'{"params":{}}')[1]["data"]["jobs"]
    job = jobs[0]
    with serving(app, sock_path):
        connection, response = open_stream(sock_path, f"/v1/jobs/{job['id']}/events")
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/event-stream"
        all_events = messages(response.read())
        connection.close()
        replayable = [event for event in all_events if event["event"] == "job"]
        assert replayable and all_events[-1]["event"] == "complete"
        cursor = replayable[0]["id"]
        connection, response = open_stream(sock_path, f"/v1/jobs/{job['id']}/events", {"Last-Event-ID": cursor})
        resumed = messages(response.read())
        connection.close()
        assert [event["id"] for event in resumed if event["event"] == "job"] == [
            event["id"] for event in replayable[1:]]
        assert resumed[-1]["data"]["data"]["id"] == job["id"]


def test_new_durable_events_arrive_without_reopening(fixture_paths, sock_path):
    identifier = generate_ulid()
    publish(fixture_paths, new_record(identifier, "project.backup", {"project": "shop"},
                                      "operator:ssh", "shop", datetime.now(timezone.utc)))
    log = EventLog(fixture_paths, identifier)
    log.state("queued")
    try:
        with serving(build_dev_app(fixture_paths.root, "dashboard"), sock_path):
            connection, response = open_stream(sock_path, f"/v1/jobs/{identifier}/events")
            assert next_message(response)["id"] == "1"
            log.log("new progress\n<script>not HTML</script>")
            event = next_message(response)
            assert event["id"] == "2"
            assert event["data"]["data"]["event"]["message"].startswith("new progress\n")
            connection.close()
    finally:
        log.close()


@pytest.mark.parametrize("value", ["-1", "01", "1\n2", "9007199254740992", "hello"])
def test_invalid_resume_cursor_is_refused(value):
    with pytest.raises(ActionError):
        sse.cursor([value])
    with pytest.raises(ActionError):
        sse.cursor(["1", "2"])


def test_authorization_is_rechecked_after_stream_opens():
    calls = []
    def read(name, params):
        calls.append(name)
        if len(calls) > 3:
            raise ActionError(ErrorCode.FORBIDDEN, "Grant revoked; inspect plugin grants over SSH.")
        return {"checks": []}
    stream = sse.EventStream("/v1/events", None, read)
    iterator = stream.frames(threading.Event())
    assert next(iterator).startswith(b"retry:")
    assert b"snapshot" in next(iterator)
    with pytest.raises(ActionError, match="revoked"):
        next(iterator)


def test_fleet_sends_snapshots_heartbeats_and_bounds_lifetime(fixture_paths, sock_path):
    with serving(build_dev_app(fixture_paths.root, "dashboard"), sock_path) as server:
        connection, response = open_stream(sock_path, "/v1/events")
        data = response.read()
        connection.close()
        snapshots = messages(data)
        assert [event["event"] for event in snapshots] == ["snapshot", "reconnect"]
        assert len(snapshots[0]["data"]["data"]["status"]["projects"]) == 5
        assert b": heartbeat" in data and b"retry: 2000" in data
    server.drain(timeout=1)


def test_bad_target_and_unknown_job_fail_before_stream_headers(fixture_paths, sock_path):
    with serving(build_dev_app(fixture_paths.root, "dashboard"), sock_path):
        for target, status in (("/v1/jobs/bad/events", 404), ("/v1/events?url=bad", 422),
                               ("/v1/jobs/01J00000000000000000000000/events", 404)):
            got, body = call(sock_path, "GET", target)
            assert got == status and body["ok"] is False


def test_gate_cannot_open_observe_event_stream(paths, sock_path):
    app = ApiApp(make_invoker(paths), Principal.gate(), mode="test")
    with serving(app, sock_path):
        status, body = call(sock_path, "GET", "/v1/events")
        assert status == 403 and body["error"]["code"] == "forbidden"


def test_stream_limit_keeps_other_api_connections_available(fixture_paths, sock_path, monkeypatch):
    monkeypatch.setattr(sse, "MAX_DURATION", 10)
    opened = []
    with serving(build_dev_app(fixture_paths.root, "dashboard"), sock_path) as server:
        try:
            for _ in range(sse.MAX_STREAMS):
                connection, response = open_stream(sock_path, "/v1/events")
                assert response.status == 200
                opened.append((connection, response))
            assert call(sock_path, "GET", "/v1/events")[0] == 503
            assert call(sock_path, "GET", "/v1/actions")[0] == 200
        finally:
            for connection, response in opened:
                response.close()
                connection.close()
    server.drain(timeout=1)
