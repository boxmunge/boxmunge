# SPDX-License-Identifier: Apache-2.0
import json
import time

import pytest

from boxmunge.api.apid import build_dev_app
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.dev.fixture import FixtureError, make_fixture
from tests.userns_helpers import ready_dev_box


def test_controls_are_explicit_and_require_a_fixture(tmp_path):
    with pytest.raises(FixtureError):
        build_dev_app(tmp_path, "dashboard", controls=True)
    paths = make_fixture(tmp_path / "box")
    app = build_dev_app(paths.root, "dashboard")
    assert app.handle("POST", "/v1/dev/approval", b'{}')[0] == 404
    assert all(a["name"] != "app.action" for a in app.handle("GET", "/v1/actions", None)[1]["data"]["actions"])


def test_dev_apps_approval_job_and_events(tmp_path, monkeypatch):
    paths = make_fixture(tmp_path / "box")
    ready_dev_box(paths, monkeypatch)
    app = build_dev_app(paths.root, "dashboard", controls=True)
    def call(method, target, body=None):
        status, response = app.handle(method, target, json.dumps(body).encode() if body is not None else None)
        assert status in (200, 202), response
        return response["data"]
    assert call("GET", "/v1/ui")["fixture"]
    catalog = call("GET", "/v1/apps/shop/catalog")
    assert {a["name"]: a["risk"] for a in catalog["actions"]} == {"increment": "low", "reset": "high"}
    params = {"project": "shop", "name": "increment", "arguments": '{"amount":3}'}
    for name in ("increment", "reset"):
        params["name"] = name
        body = {"params": params.copy()}
        if name == "reset":
            assert app.handle("POST", "/v1/actions/app.action", json.dumps(body).encode())[0] == 401
            request = call("POST", "/v1/approvals", {"action": "app.action", "params": params})
            approval = {"approval_id": request["approval_id"]}
            plan = call("GET", "/v1/dev/approval/" + request["approval_id"])
            assert 'reset' in plan["plan"] and 'shop' in plan["plan"]
            call("POST", "/v1/dev/approval", approval)
            body["approval"] = approval
        job = call("POST", "/v1/actions/app.action", body)
        until = time.monotonic() + 2
        while time.monotonic() < until:
            result = call("GET", "/v1/jobs/" + job["id"])
            if result["state"] in ("succeeded", "failed"):
                break
            time.sleep(.01)
        assert result["state"] == "succeeded", result
        events = [json.loads(line) for line in (
            paths.jobs_dir / (job["id"] + ".events.jsonl")).read_text().splitlines()]
        assert any(event.get("message") == "Calling the synthetic app; no real app is changed" for event in events)
        assert json.loads(result["result"]["json"])["count"] == (15 if name == "increment" else 0)
        with pytest.raises(ActionError) as refused:
            app.event_stream("/v1/jobs/" + job["id"] + "/events", None)
        assert refused.value.code is ErrorCode.FORBIDDEN
        assert "job.events is unavailable to plugins" in str(refused.value)
        assert call("GET", "/v1/jobs/" + job["id"])["state"] == "succeeded"
        assert (paths.jobs_dir / (job["id"] + ".admission.json")).is_file()
    assert json.loads(call("GET", "/v1/apps/shop/data/stats")["json"])["count"] == 0
