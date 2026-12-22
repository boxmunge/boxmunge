# SPDX-License-Identifier: Apache-2.0
"""A project with no production app to read says why, typed, never as a fault."""
import json

import pytest
import yaml

from boxmunge.api.result import AppError, ErrorCode, remote_error
from boxmunge.app_bridge import AppRelay
from boxmunge.app_transport import TransportError
from tests.api.test_plugin_authorization import PLUGIN
from tests.test_app_bridge import MANIFEST, keys as keys_fixture
from tests.userns_helpers import S

keys = keys_fixture


class Unreachable:
    def request(self, *args):
        raise TransportError("No such file or directory: /run/x/admin.sock", code="app_unreachable")


def _refused(call) -> dict:
    with pytest.raises(AppError) as exc:
        call()
    assert exc.value.code is ErrorCode.CONFLICT and exc.value.http_status == 409
    body = exc.value.to_dict()
    assert remote_error(body, "fallback").to_dict() == body      # the state survives the host API hop
    assert "/" not in body["message"] and "SSH" not in body["message"]
    return body


@pytest.mark.parametrize("staged,state", [(True, "staged"), (False, "not_deployed")])
def test_a_project_never_made_live_has_no_production_app(paths, keys, staged, state):
    paths.project_dir("myapp").mkdir(exist_ok=True)       # registered; no production manifest
    if staged:
        from boxmunge.staged_release import slot_dir
        slot_dir(paths, "myapp").mkdir(parents=True)
        (slot_dir(paths, "myapp") / "meta.json").write_text("{}")
    relay = AppRelay(paths, S, keys=keys, transport=Unreachable())
    body = _refused(lambda: relay.catalog("myapp"))
    assert body["details"] == {"state": state} and body["endpoint"] == "catalog"
    if staged:
        assert body["message"].startswith("myapp isn't live yet, so there's no production app to read from.")
    assert _refused(lambda: relay.data({"project": "myapp", "name": "stats"}, PLUGIN))["details"] == {"state": state}


def test_a_deployed_project_whose_manifest_is_gone_is_a_fault_not_undeployed(paths, keys):
    from boxmunge.state import write_state
    paths.project_dir("myapp").mkdir(exist_ok=True)
    write_state(paths.project_deploy_state("myapp"), {"current_ref": "abc123"})
    relay = AppRelay(paths, S, keys=keys, transport=Unreachable())
    with pytest.raises(AppError) as exc:
        relay.catalog("myapp")
    assert exc.value.code is ErrorCode.APP_NOT_DECLARED
    assert "manifest.yml is missing" in exc.value.to_dict()["message"] and "deployed yet" not in exc.value.to_dict()["message"]


@pytest.mark.parametrize("state_file,state,words", [
    ("project_paused_state", "paused", "is paused"),
    ("project_quarantine_state", "quarantined", "offline (quarantined)"),
])
def test_a_stopped_production_app_says_why_it_cannot_answer(paths, keys, state_file, state, words):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    getattr(paths, state_file)("myapp").write_text(json.dumps({}))
    relay = AppRelay(paths, S, keys=keys, transport=Unreachable())
    assert relay.catalog("myapp")["data"]                         # the declaration still reads
    body = _refused(lambda: relay.data({"project": "myapp", "name": "stats"}, PLUGIN))
    assert body["details"] == {"state": state} and words in body["message"] and body["endpoint"] == "stats"


def test_a_stopped_app_is_refused_before_anything_is_audited(paths, keys):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    paths.project_paused_state("myapp").write_text(json.dumps({}))
    before = paths.audit_log.read_bytes() if paths.audit_log.exists() else b""
    relay = AppRelay(paths, S, keys=keys, transport=Unreachable())
    _refused(lambda: relay.data({"project": "myapp", "name": "stats"}, PLUGIN))
    action = next(iter(yaml.safe_load(yaml.safe_dump(MANIFEST))["admin"]["actions"]))
    with pytest.raises(AppError) as exc:
        relay.action({"project": "myapp", "name": action}, PLUGIN, {"targets": None}, "job")
    assert exc.value.details == {"state": "paused"}
    after = paths.audit_log.read_bytes() if paths.audit_log.exists() else b""
    assert after == before


def test_an_unreachable_app_that_should_run_keeps_its_own_error(paths, keys):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    relay = AppRelay(paths, S, keys=keys, transport=Unreachable())
    with pytest.raises(AppError) as exc:
        relay.data({"project": "myapp", "name": "stats"}, PLUGIN)
    assert exc.value.code is ErrorCode.APP_UNREACHABLE and exc.value.details is None
