# SPDX-License-Identifier: Apache-2.0
"""What a project key may run through the API, and what it sees of the box."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from boxmunge.access.presets import ACTION_SCOPES, CLASSES, PRESETS, SCOPE_BOX, SCOPE_FILTERED
from boxmunge.access.tombstones import GENESIS
from boxmunge.api import project_scope
from boxmunge.api.actions import build_registry
from boxmunge.api.actions.jobs import WIRE_JOB_SCHEMA
from boxmunge.api.admission import read as read_admission
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.jobs import IDENTITY_FIELDS
from boxmunge.api.principal import Principal, PrincipalKind
from boxmunge.api.result import ActionError, ErrorCode
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, BLOG, OWNER, OWNER_KEY, SHOP, changed, make_chain,
    make_document, make_view, parse_document,
)
from tests.access_p5_helpers import make_box
from tests.api.fakes import StubHost, read_audit

REGISTRY = build_registry()
OPERATOR = Principal.operator()
OWNER_SSH = Principal.owner(OWNER, "ssh", OWNER_KEY)
IDENTITY = {"via": "ssh", "credential": AGENT_KEY, "client": "ci"}


def agent(document=None) -> Principal:
    grants = [g for g in parse_document(document or make_document()).grants if g.principal == AGENT]
    return Principal.project_agent(AGENT, "ssh", AGENT_KEY, grants, client="ci")


def source(document=None, *revoked):
    data, entries = make_chain(*revoked)
    view = make_view(data, entries[-1].hash if entries else GENESIS, document)
    return lambda: view


def invoker(paths, access=None, *, registry=REGISTRY, host=None, jobs=False) -> Invoker:
    return Invoker(registry, paths, host or StubHost(), AuditLog(paths.audit_log, create=True),
                   jobs=jobs, access=access)


def refused(call, *args) -> ActionError:
    with pytest.raises(ActionError) as caught:
        call(*args)
    return caught.value


def preset(name):
    return changed(("grants", 0, "preset"), name)


# --- which actions ----------------------------------------------------------

@pytest.mark.parametrize("name", sorted(PRESETS))
def test_the_catalog_is_exactly_the_presets_actions(name):
    principal = agent(preset(name))
    offered = {a.name for a in REGISTRY.available_to(principal)}
    assert offered == {a.name for a in REGISTRY.actions() if PRESETS[name].allows_action(a.name)}
    assert not [a for a in REGISTRY.actions() if a.name in offered and a.scope == SCOPE_BOX]


def test_a_key_without_grants_is_offered_only_session_actions():
    principal = Principal.project_agent(AGENT, "ssh", AGENT_KEY, ())
    assert {a.name for a in REGISTRY.available_to(principal)} <= set(CLASSES["session"].actions)


def test_every_action_outside_the_preset_is_refused_before_its_parameters(fixture_paths):
    api, principal = invoker(fixture_paths, source()), agent()
    for action in REGISTRY.actions():
        if not PRESETS["maintain"].allows_action(action.name):
            error = refused(api.invoke, action.name, {"junk": 1}, principal)
            assert error.code is ErrorCode.FORBIDDEN, action.name


def test_every_filtered_action_has_a_reader():
    filtered = {a.name for a in REGISTRY.actions() if a.scope == SCOPE_FILTERED}
    assert filtered <= set(project_scope.READERS)
    assert SCOPE_FILTERED in ACTION_SCOPES


def test_an_observe_key_may_not_run_a_release(fixture_paths):
    document = preset("observe")
    error = refused(invoker(fixture_paths, source(document), jobs=True).invoke,
                    "project.backup", {"project": "shop"}, agent(document))
    assert error.code is ErrorCode.FORBIDDEN


def test_a_govern_parameter_stays_the_owners(fixture_paths):
    error = refused(invoker(fixture_paths, source(), jobs=True).invoke, "project.deploy",
                    {"project": "shop", "allow_security_regression": "please"}, agent())
    assert error.code is ErrorCode.FORBIDDEN and "allow_security_regression" in error.message


def test_identity_actions_follow_the_preset(fixture_paths, monkeypatch):
    from boxmunge.api.actions import identity
    asked = []

    def helper(paths, verb, args):
        asked.append(args)
        raise ActionError(ErrorCode.UNAVAILABLE, "not installed")
    monkeypatch.setattr(identity, "helper_call", helper)
    api = invoker(fixture_paths, source())
    assert refused(api.invoke, "identity.status", {"project": "shop"}, agent()).message == "not installed"
    assert refused(api.invoke, "identity.status", {"project": "blog"}, agent()).code is ErrorCode.FORBIDDEN
    assert len(asked) == 1


# --- which projects ---------------------------------------------------------

def test_another_project_and_a_missing_one_read_the_same(fixture_paths):
    api = invoker(fixture_paths, source())
    assert api.invoke("project.get", {"project": "shop"}, agent()).data["project"] == "shop"
    texts = {name: refused(api.invoke, "project.get", {"project": name}, agent())
             for name in ("blog", "nosuch")}
    assert {e.code for e in texts.values()} == {ErrorCode.FORBIDDEN}
    assert texts["blog"].message.replace("blog", "X") == texts["nosuch"].message.replace("nosuch", "X")


def test_a_project_named_to_a_filtered_action_must_be_the_keys(fixture_paths):
    api = invoker(fixture_paths, source())
    for name in ("jobs.list", "oplog.query", "status.get", "domains.list"):
        assert api.invoke(name, {"project": "shop"}, agent()).data
        assert refused(api.invoke, name, {"project": "blog"}, agent()).code is ErrorCode.FORBIDDEN


# --- the live access file ---------------------------------------------------

def _boom():
    raise RuntimeError("disk on fire")


@pytest.mark.parametrize("access", [None, _boom, lambda: None])
@pytest.mark.parametrize("principal", [agent(), OWNER_SSH], ids=["agent", "owner"])
def test_a_check_that_cannot_finish_is_a_refusal(fixture_paths, access, principal):
    error = refused(invoker(fixture_paths, access).invoke, "projects.list", {}, principal)
    assert error.code is ErrorCode.FORBIDDEN and "could not be checked" in error.message
    assert "fire" not in error.message


def test_the_owner_as_root_needs_no_access_file(fixture_paths):
    root = Principal.owner(OWNER, "supervisor", None)
    assert invoker(fixture_paths).invoke("projects.list", {}, root).data == \
        invoker(fixture_paths).invoke("projects.list", {}, OPERATOR).data


def test_a_revoked_key_is_refused_with_the_time_and_reason(fixture_paths):
    access = source(None, {"kind": "credential", "id": AGENT_KEY, "reason": "lost laptop"})
    error = refused(invoker(fixture_paths, access).invoke, "projects.list", {}, agent())
    assert error.code is ErrorCode.FORBIDDEN
    assert error.message.startswith("Nothing was run; the key was revoked at 2026-06-01T12:00:00Z")
    assert "lost laptop" in error.message


@pytest.mark.parametrize("revocation", [{"kind": "principal", "id": AGENT},
                                        {"kind": "grant", "id": AGENT_GRANT},
                                        {"kind": "project", "id": SHOP}])
def test_a_revoked_principal_grant_or_project_is_refused(fixture_paths, revocation):
    api = invoker(fixture_paths, source(None, revocation))
    assert refused(api.invoke, "project.get", {"project": "shop"}, agent()).code is ErrorCode.FORBIDDEN


def test_an_expired_key_is_refused(fixture_paths):
    access = source(changed(("credentials", AGENT_KEY, "expires_at"), "2026-02-01T00:00:00Z"))
    error = refused(invoker(fixture_paths, access).invoke, "projects.list", {}, agent())
    assert "expired" in error.message


def test_the_credential_must_be_the_principals_own(fixture_paths):
    grants = agent().grants
    borrowed = Principal.project_agent(AGENT, "ssh", OWNER_KEY, grants)
    assert "does not belong" in refused(invoker(fixture_paths, source()).invoke,
                                        "projects.list", {}, borrowed).message


def test_an_owner_id_never_makes_a_project_agent_the_owner(fixture_paths):
    posing = Principal(PrincipalKind.PROJECT_AGENT, "ssh", pid=OWNER, credential=OWNER_KEY)
    demoted = Principal.owner(AGENT, "ssh", AGENT_KEY)
    for principal in (posing, demoted):
        assert refused(invoker(fixture_paths, source()).invoke, "platform.info", {},
                       principal).code is ErrorCode.FORBIDDEN


def test_a_grant_the_session_did_not_start_with_adds_nothing(fixture_paths):
    principal = replace(agent(), grants=())
    error = refused(invoker(fixture_paths, source()).invoke, "project.get", {"project": "shop"}, principal)
    assert error.code is ErrorCode.FORBIDDEN


def test_access_is_checked_again_before_the_handler(fixture_paths):
    views = [source()(), source(None, {"kind": "credential", "id": AGENT_KEY})()]
    called = []
    registry = build_registry()
    registry._actions["project.get"] = replace(registry.get("project.get"),
                                               handler=lambda *a: called.append(a))
    error = refused(invoker(fixture_paths, lambda: views.pop(0), registry=registry).invoke,
                    "project.get", {"project": "shop"}, agent())
    assert error.code is ErrorCode.FORBIDDEN and "revoked" in error.message
    assert not called and not views


# --- narrowed answers -------------------------------------------------------

@pytest.fixture
def both(fixture_paths):
    make_box(fixture_paths)
    api = invoker(fixture_paths, source())
    return (lambda name, params=None: api.invoke(name, params or {}, agent()).data,
            lambda name, params=None: api.invoke(name, params or {}, OPERATOR).data)


def test_lists_hold_only_the_keys_projects(both):
    mine, all_ = both
    assert mine("projects.list") == {"projects": ["shop"]}
    for name, key in (("status.get", "projects"), ("domains.list", "projects"), ("inbox.list", "bundles"),
                      ("jobs.list", "jobs"), ("oplog.query", "entries")):
        rows, everything = mine(name)[key], all_(name)[key]
        assert rows and {row["project"] for row in rows} == {"shop"}, name
        assert rows == [row for row in everything if row["project"] == "shop"], name
        assert len(everything) > len(rows), name


def test_no_filtered_answer_names_another_project(both):
    mine, _ = both
    for action in REGISTRY.actions():
        if action.scope == SCOPE_FILTERED and not action.params.get("required"):
            text = json.dumps(mine(action.name))
            assert not [other for other in ("billing", "wiki", "newapp", "blog") if other in text], action.name


def test_the_newest_of_the_keys_own_rows_fill_the_limit(both):
    mine, all_ = both
    own = [e for e in all_("oplog.query", {"tail": 200})["entries"] if e["project"] == "shop"]
    assert mine("oplog.query", {"tail": 1})["entries"] == own[-1:]
    assert mine("jobs.list", {"limit": 1})["jobs"] == all_("jobs.list", {"project": "shop", "limit": 1})["jobs"]


def test_another_projects_job_answers_as_one_that_does_not_exist(both):
    mine, all_ = both
    jobs = {job["project"]: job["id"] for job in all_("jobs.list")["jobs"]}
    missing = "01J" + "A" * 23
    for name in ("job.get", "job.events"):
        assert mine(name, {"id": jobs["shop"]})["id"] == jobs["shop"]
        texts = {refused(mine, name, {"id": id}).message.replace(id, "ID") for id in (jobs["wiki"], missing)}
        assert len(texts) == 1


def test_an_app_job_is_not_shown_to_a_key(both, fixture_paths):
    mine, all_ = both
    job = next(j for j in all_("jobs.list")["jobs"] if j["project"] == "shop")
    path = fixture_paths.jobs_dir / f"{job['id']}.json"
    path.write_text(json.dumps(json.loads(path.read_text()) | {"action": "app.action"}))
    assert mine("jobs.list")["jobs"] == []
    assert refused(mine, "job.get", {"id": job["id"]}).code is ErrorCode.NOT_FOUND


def test_another_projects_domain_answers_as_one_nobody_serves(both):
    mine, _ = both
    assert mine("domain.lookup", {"domain": "SHOP.example.test"})["matches"][0]["project"] == "shop"
    texts = {refused(mine, "domain.lookup", {"domain": d}).message.replace(d, "D")
             for d in ("wiki.example.test", "nobody.example.test")}
    assert texts == {"No project on this box serves D."}


def test_domain_lookup_never_names_an_unreadable_project(both, fixture_paths):
    mine, all_ = both
    fixture_paths.project_manifest("wiki").write_text("{not yaml")
    assert "wiki" in refused(all_, "domain.lookup", {"domain": "nobody.example.test"}).message
    assert "wiki" not in refused(mine, "domain.lookup", {"domain": "nobody.example.test"}).message
    assert mine("domain.lookup", {"domain": "shop.example.test"})["unreadable"] == []


def test_security_and_supply_chain_totals_cover_the_keys_projects(both):
    mine, all_ = both
    security = mine("security.summary")
    assert security["projects_count"] == 1 and security["quarantined"] == []
    assert sum(security["posture_distribution"].values()) == 1
    assert security["kev"] == all_("security.summary")["kev"]
    chain = mine("supply_chain.summary")
    assert [t["target"] for t in chain["targets"]] == ["shop"]
    assert security["tier_counts"] == chain["counts"]
    assert sum(v for v in chain["counts"].values() if isinstance(v, int)) == len(chain["targets"][0]["services"])


def test_a_box_wide_fault_is_reported_without_its_text(both, fixture_paths):
    mine, all_ = both
    fixture_paths.host_suppressions.parent.mkdir(parents=True, exist_ok=True)
    fixture_paths.host_suppressions.write_text("{not yaml")
    assert str(fixture_paths.host_suppressions) in json.dumps(all_("security.summary")["unreadable"])
    rows = mine("security.summary")["unreadable"]
    assert [row["project"] for row in rows] == [None]
    assert str(fixture_paths.host_suppressions) not in rows[0]["error"]


def test_a_torn_log_line_is_not_quoted_to_a_key(both, fixture_paths):
    mine, all_ = both
    with fixture_paths.log_file.open("a") as log:
        log.write('{"wiki secret plan\n')
    assert refused(all_, "oplog.query").code is ErrorCode.FAILED
    error = refused(mine, "oplog.query")
    assert error.code is ErrorCode.FAILED and "wiki" not in error.message


def test_the_owners_answers_are_whole(fixture_paths):
    api = invoker(fixture_paths, source())
    for name in ("projects.list", "domains.list", "jobs.list", "supply_chain.summary"):
        assert api.invoke(name, {}, OWNER_SSH).data == api.invoke(name, {}, OPERATOR).data


# --- queued jobs and the audit log ------------------------------------------

def _releases(name="project.backup", resolve=lambda params, paths: {"pinned": 1}):
    registry = build_registry()
    registry._actions[name] = replace(registry.get(name), resolve=resolve, state_check=None)
    return registry


def test_a_queued_job_carries_the_session_and_a_plan(fixture_paths):
    api = invoker(fixture_paths, source(), registry=_releases(), jobs=True)
    record = api.invoke("project.backup", {"project": "shop"}, agent()).data
    assert record["principal"] == AGENT and {k: record[k] for k in IDENTITY_FIELDS} == IDENTITY
    assert read_admission(fixture_paths, record)["plan"] == {"pinned": 1}
    line = read_audit(fixture_paths)[-1]
    assert line | IDENTITY | {"principal": AGENT, "outcome": "accepted", "job": record["id"],
                              "project": {"id": SHOP, "name": "shop"}} == line
    shown = api.invoke("job.get", {"id": record["id"]}, OPERATOR).data
    assert not set(IDENTITY_FIELDS) & (set(shown) | set(WIRE_JOB_SCHEMA["properties"]))


@pytest.mark.parametrize("name", sorted(CLASSES["release"].actions))
def test_a_release_by_a_key_needs_a_pinned_plan(fixture_paths, name):
    api = invoker(fixture_paths, source(), registry=_releases(name, None), jobs=True)
    error = refused(api.invoke, name, {"project": "shop"}, agent())
    assert error.code is ErrorCode.UNAVAILABLE and "pinned" in error.message
    assert error.message.endswith("Ask the box's owner to run it.") and "SSH" not in error.message
    assert not list(fixture_paths.jobs_queue.glob("*.json"))


def test_the_owners_job_needs_no_plan(fixture_paths):
    api = invoker(fixture_paths, source(), registry=_releases("project.stage", None), jobs=True)
    record = api.invoke("project.stage", {"project": "shop"}, OWNER_SSH).data
    assert (record["principal"], record["credential"]) == (OWNER, OWNER_KEY)
    assert "client" not in record
    assert read_audit(fixture_paths)[-1]["project"] == {"id": SHOP, "name": "shop"}


def test_a_refusal_names_the_key_and_a_plain_operators_line_keeps_its_shape(fixture_paths):
    api = invoker(fixture_paths, source(), registry=_releases(), jobs=True)
    refused(api.invoke, "project.backup", {"project": "blog"}, agent())
    line = read_audit(fixture_paths)[-1]
    assert line["outcome"] == "refused" and line | IDENTITY == line and "project" not in line
    api.invoke("project.backup", {"project": "shop"}, OPERATOR)
    assert set(read_audit(fixture_paths)[-1]) == {"ts", "principal", "action", "outcome", "params", "job"}
    assert BLOG != SHOP
