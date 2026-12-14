# SPDX-License-Identifier: Apache-2.0
"""Relay errors retain their display context without changing stored jobs."""
import json
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.api.actions.jobs import WIRE_JOB_SCHEMA, wire_job
from boxmunge.api.jobs import JOB_SCHEMA
from boxmunge.api.result import AppError, ErrorCode, remote_error
from boxmunge.api.schema import validate
from boxmunge.app_bridge import AppRelay
from boxmunge.app_transport import TransportError
from boxmunge.commands.check import collect_check
from tests.test_app_bridge import MANIFEST, keys as keys_fixture
from tests.userns_helpers import S, ready_box
from tests.api.test_plugin_authorization import PLUGIN

keys = keys_fixture


@pytest.mark.parametrize("code", ["app_timeout", "app_unreachable", "app_too_large", "app_bad_response", "app_rejected"])
def test_relay_failure_has_display_context(paths, keys, code):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    class Transport:
        def request(self, *args):
            raise TransportError("The listener refused this request.", code=code)
    relay = AppRelay(paths, S, keys=keys, transport=Transport())
    with pytest.raises(AppError) as exc:
        relay.data({"project": "myapp", "name": "stats"}, PLUGIN)
    body = exc.value.to_dict()
    assert body["code"] == code and body["project"] == "myapp" and body["endpoint"] == "stats"
    assert set(body) == {"code", "project", "endpoint", "message"}
    assert remote_error(body, "fallback").to_dict() == body


def test_absent_endpoint_and_key_file_have_context(paths, keys):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    relay = AppRelay(paths, S, keys=keys)
    for name, code in (("absent", "app_not_declared"), ("stats", "app_unreachable")):
        if name == "stats":
            keys.public_dir("myapp").joinpath("keys.json").unlink()
        with pytest.raises(AppError) as exc:
            relay.data({"project": "myapp", "name": name}, PLUGIN)
        assert exc.value.to_dict()["code"] == code
        assert exc.value.endpoint == name


def test_invalid_app_json_has_response_code(paths, keys):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    relay = AppRelay(paths, S, keys=keys, transport=SimpleNamespace(request=lambda *a: b'{"broken":'))
    with pytest.raises(AppError) as exc:
        relay.data({"project": "myapp", "name": "stats"}, PLUGIN)
    assert exc.value.code == ErrorCode.APP_BAD_RESPONSE


@pytest.mark.parametrize("started", [False, True])
def test_read_refusal_does_not_claim_a_received_request_was_undelivered(paths, keys, started):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    class Transport:
        def request(self, *args):
            raise TransportError("App returned HTTP 403.", code="app_rejected", request_started=started)
    relay = AppRelay(paths, 0, keys=keys, transport=Transport())
    with pytest.raises(AppError) as exc:
        relay.data({"project": "myapp", "name": "stats"}, PLUGIN)
    assert ("No request was delivered" in str(exc.value)) is (not started)
    if started:
        assert "private admin service logs" in str(exc.value)


def test_job_projection_leaves_stored_error_compatible():
    stored = {"action": "app.action", "project": "myapp", "params": json.dumps({"name": "erase"}),
              "error": {"code": "app_timeout", "message": "Inspect the app before retrying."}}
    wire = wire_job(stored)
    assert wire["error"] == {**stored["error"], "project": "myapp", "endpoint": "erase"}
    assert set(stored["error"]) == {"code", "message"}
    assert not validate(JOB_SCHEMA["properties"]["error"], stored["error"])
    assert not validate(WIRE_JOB_SCHEMA["properties"]["error"], wire["error"])
    assert validate(JOB_SCHEMA["properties"]["error"], wire["error"])


@pytest.mark.parametrize("project", ["myapp", "boxmunge-web"])
def test_project_health_warns_when_admin_connection_is_refused(paths, monkeypatch, project):
    from boxmunge import app_health
    ready_box(paths, monkeypatch)
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir(exist_ok=True)
    paths.project_manifest(project).write_text(yaml.safe_dump(MANIFEST))
    monkeypatch.setattr(paths, "is_project_pre_registered", lambda p: False)
    monkeypatch.setattr(app_health.os, "geteuid", lambda: 0)
    monkeypatch.setattr(app_health, "AppKeys", lambda p: SimpleNamespace(
        binding=lambda p: {"uid": 1000, "gid": 1000}, socket_dir=lambda p: paths.root))
    monkeypatch.setattr("boxmunge.userns.offset.required_offset", lambda p: S)
    seen = []
    def refused(path, **kwargs):
        seen.append((path, kwargs))
        raise ConnectionRefusedError("No listener")
    monkeypatch.setattr(app_health, "connect", refused)
    result = collect_check(project, paths)
    assert result["status"] == "warning" and result["exit_code"] == 1
    assert "BOXMUNGE_ADMIN_SOCKET" in result["admin"]["message"]
    assert f"ui app-keys provision {project}" in result["admin"]["message"]
    assert seen[0][1] == {"uid": S + 1000, "gid": S + 1000, "timeout": 1}


@pytest.mark.parametrize("code", [ErrorCode.FAILED, ErrorCode.UNAVAILABLE, ErrorCode.FORBIDDEN])
def test_worker_relay_preserves_nontransport_failure_codes(monkeypatch, code):
    from boxmunge.api.app_worker import WorkerClient
    from boxmunge.api.result import ActionError
    client = WorkerClient()
    error = ActionError(code, "The host worker refused its current state.")
    def refused(_):
        raise error
    monkeypatch.setattr(client, "run", refused)
    with pytest.raises(ActionError) as exc:
        client.relay("job", project="myapp", endpoint="reset")
    assert exc.value is error


def test_worker_relay_adds_context_to_transport_failure(tmp_path):
    from boxmunge.api.app_worker import WorkerClient
    client = WorkerClient(tmp_path / "absent.sock")
    with pytest.raises(AppError) as exc:
        client.relay("job", project="myapp", endpoint="reset")
    assert exc.value.code is ErrorCode.APP_UNREACHABLE
    assert exc.value.project == "myapp" and exc.value.endpoint == "reset"
