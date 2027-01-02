# SPDX-License-Identifier: Apache-2.0
"""A queued job of a session with an identity is checked again when it runs."""
from __future__ import annotations

import pytest

from boxmunge.access.tombstones import GENESIS
from boxmunge.api import job_writer
from boxmunge.api.admission import write as write_admission
from boxmunge.api.job_worker import run_job
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, OWNER, OWNER_KEY, SHOP, make_chain, make_document, make_view,
)
from tests.api.fakes import StubHost
from tests.api.test_job_worker import (
    JOB_ID, NOW, Handler, _outcomes, _publish, _record, _registry, _run, box as box_fixture,
)

box = box_fixture

# --- a session with an identity ---------------------------------------------

def _identity_job(paths, principal=AGENT, credential=AGENT_KEY, plan=None, action="project.backup") -> None:
    record = job_writer.new_record(JOB_ID, action, {"project": "myapp"}, principal, "myapp", NOW)
    record |= {"via": "ssh", "credential": credential, "client": "ci"}
    if principal != OWNER:
        write_admission(paths, record, plan or {})
    assert job_writer.publish(paths, record)


def _view(*revoked, preset="maintain"):
    document = make_document()
    document["projects"] = {"myapp": document["projects"]["shop"], "blog": document["projects"]["blog"]}
    document["grants"][0]["preset"] = preset
    data, entries = make_chain(*revoked)
    return make_view(data, entries[-1].hash if entries else GENESIS, document)


REVOKED = {"kind": "credential", "id": AGENT_KEY, "reason": "lost laptop"}


def _run_as(paths, handler, *views) -> dict:
    views = list(views)
    access = lambda: views.pop(0) if len(views) > 1 else views[0]  # noqa: E731
    assert run_job(paths, JOB_ID, _registry(handler), StubHost(), proc=paths.proc, access=access) == 0
    return _record(paths)


@pytest.mark.parametrize("principal,credential", [(AGENT, AGENT_KEY), (OWNER, OWNER_KEY)])
def test_an_identity_job_runs_and_its_outcome_names_the_key_and_executor(box, principal, credential):
    _identity_job(box, principal, credential)
    handler = Handler()
    assert _run_as(box, handler, _view())["state"] == "succeeded"
    assert handler.ctxs[0].principal.id == principal
    line = _outcomes(box)[0]
    assert line | {"principal": principal, "credential": credential, "via": "ssh", "client": "ci",
                   "executor": "svc:job-worker", "project": {"id": SHOP, "name": "myapp"}} == line


def test_a_queued_job_of_a_revoked_key_is_refused(box):
    _identity_job(box)
    handler = Handler()
    error = _run_as(box, handler, _view(REVOKED))["error"]
    assert error["code"] == "forbidden" and not handler.calls
    assert error["message"].startswith("Nothing was run; the key was revoked at 2026-06-01T12:00:00Z")
    assert _outcomes(box)[0]["credential"] == AGENT_KEY


def test_a_key_revoked_while_its_job_waits_for_the_lock_is_refused(box):
    _identity_job(box)
    handler = Handler()
    # rebuild, the first check, then the one under the lock.
    record = _run_as(box, handler, _view(), _view(), _view(REVOKED))
    assert record["error"]["code"] == "forbidden" and not handler.calls


@pytest.mark.parametrize("view", [
    lambda: _view({"kind": "grant", "id": AGENT_GRANT}), lambda: _view(preset="observe"), lambda: None])
def test_a_queued_job_whose_access_is_gone_is_refused(box, view):
    _identity_job(box)
    handler = Handler()
    assert _run_as(box, handler, view())["error"]["code"] == "forbidden" and not handler.calls


def test_an_identity_job_without_an_access_source_is_refused(box):
    _identity_job(box)
    handler = Handler()
    assert _run(box, handler) == 0
    assert _record(box)["error"]["code"] == "forbidden" and not handler.calls


def test_an_mcp_agents_outcome_line_keeps_its_shape(box):
    _publish(box)
    _run(box, Handler())
    assert set(_outcomes(box)[0]) == {"ts", "principal", "action", "outcome", "params", "job"}
