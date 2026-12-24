# SPDX-License-Identifier: Apache-2.0
"""The access actions through the invoker: a key about itself, and the supervisor's approval."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from boxmunge import access_client
from boxmunge.access import approving, asking, store
from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.commands import access_helper_cmd
from tests.access_helpers import AGENT, AGENT_KEY, OWNER, OWNER_KEY
from tests.access_p5_helpers import agent as asker, make_box, written_keys
from tests.api.fakes import StubHost

VALUES = {"project": "blog", "preset": "observe"}
OWNER_SSH = Principal.owner(OWNER, "ssh", OWNER_KEY)
SUPERVISOR = Principal.operator("supervisor")


@pytest.fixture
def box(paths, monkeypatch):
    make_box(paths)
    written_keys(monkeypatch)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)

    def sudo(argv, **options):
        try:
            return SimpleNamespace(returncode=0, stdout=json.dumps(access_helper_cmd.run(paths, *argv[3:])), stderr="")
        except ValueError as exc:
            return SimpleNamespace(returncode=1, stdout="", stderr=f"ERROR: {exc}\n")
    monkeypatch.setattr(access_client.subprocess, "run", sudo)
    return paths


def call(paths, principal, name, params=None):
    invoker = Invoker(build_registry(), paths, StubHost(), AuditLog(paths.audit_log, create=True), jobs=False,
                      access=lambda: store.load_view(paths))
    return invoker.invoke(name, params or {}, principal).data


def agent(paths):
    grants = store.load_view(paths).grants_for(AGENT, store.now())
    return Principal.project_agent(AGENT, "ssh", AGENT_KEY, grants)


def ask(paths, principal=None):
    return call(paths, principal or agent(paths), "access.request", {"change": "project", "values": VALUES})


def test_a_key_sees_itself_and_asks_and_reads_its_requests(box):
    me = call(box, agent(box), "access.whoami")
    assert (me["principal"], me["type"], me["key"], me["holders"]) == (AGENT, "project_key", AGENT_KEY, [])
    assert [grant["project"] for grant in me["projects"]] == ["shop"]
    asked = ask(box)
    assert asked["state"] == "pending" and asked["change"]["project"] == "blog"
    assert call(box, agent(box), "access.requests") == {"requests": [asked]}
    assert "blog" not in json.dumps(call(box, agent(box), "access.whoami"))


def test_the_owner_sees_every_key_and_every_request(box):
    asked = ask(box)
    assert {row["principal"] for row in call(box, OWNER_SSH, "access.whoami")["holders"]} >= {AGENT}
    assert [row["id"] for row in call(box, OWNER_SSH, "access.requests")["requests"]] == [asked["id"]]


@pytest.mark.parametrize("change,values,said", [
    ("key", {"project": "blog", "preset": "maintain", "label": "ci", "public_key": "ssh-ed25519 nonsense"},
     "not a valid ssh-ed25519"),
    ("project", {"project": "blog"}, "needs exactly: expires_at, preset, project"),
    ("plugin", {"project": "blog", "plugin": "starter", "level": "observe", "label": "x"},
     "needs exactly: level, plugin, project")])
def test_roots_refusal_of_a_request_reaches_the_caller(box, change, values, said):
    with pytest.raises(ActionError) as refused:
        call(box, agent(box), "access.request", {"change": change, "values": values})
    assert refused.value.code is ErrorCode.FAILED, refused.value.message
    assert said in refused.value.message
    assert asking.seen(box, asker(box)) == []


def test_a_session_without_a_key_is_told_so(box):
    for name in ("access.whoami", "access.requests"):
        with pytest.raises(ActionError, match="no key of its own"):
            call(box, Principal.operator("ssh"), name)


def bound(paths, id):
    shown = approving.show(paths, id)
    return {"id": id, "hash": shown.hash, "revision": shown.revision}


def test_only_the_supervisor_approves(box):
    params = bound(box, ask(box)["id"])
    for principal in (agent(box), OWNER_SSH, Principal.operator("ssh"), Principal.plugin("dashboard")):
        with pytest.raises(ActionError) as refused:
            call(box, principal, "access.approve", params)
        assert refused.value.code in (ErrorCode.FORBIDDEN, ErrorCode.NOT_FOUND)
    assert "blog" not in [grant["project"] for grant in call(box, agent(box), "access.whoami")["projects"]]
    assert call(box, SUPERVISOR, "access.approve", params)["state"] == "used"
    assert "blog" in [grant["project"] for grant in call(box, agent(box), "access.whoami")["projects"]]
    with pytest.raises(ActionError, match="is used"):
        call(box, SUPERVISOR, "access.approve", params)
