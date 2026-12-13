# SPDX-License-Identifier: Apache-2.0
"""Mixed project tiers narrow pointwise and are checked on every route."""
import copy

import pytest
import yaml

from boxmunge.api.authorization import verify_worker
from boxmunge.api.principal import Principal, PrincipalKind, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sessions import make_proof
from boxmunge.plugin_grant_map import intersection, registration, request
from boxmunge.plugin_manifest import validate
from boxmunge.state import StateError
from tests.api.test_plugin_authorization import KEY, PLUGIN, consent, system as system_fixture
from tests.test_plugin_lifecycle import manager as manager_fixture, install

system, manager = system_fixture, manager_fixture


def test_absent_request_is_empty_but_explicit_empty_request_is_refused():
    assert request(None) == {"grant": {}}
    assert registration({}) == {"grant": {}}
    with pytest.raises(ValueError):
        request({})


@pytest.mark.parametrize("kept,requested", [
    ({"grant": {}}, {"grant": {}}),
    ({"grant": {"myapp": "operate"}}, {"grant": {}}),
    ({"grant": {}}, {"grant": {}, "all": "observe"}),
])
def test_intersection_with_no_access_stays_empty(kept, requested):
    assert intersection(kept, requested) == {"grant": {}}


@pytest.mark.parametrize("raw", [{}, {"govern": ["myapp"]}, {"operate": "all", "observe": "all"},
    {"operate": ["myapp"], "observe": ["myapp"]}, {"observe": []}, {"observe": ["../other"]},
    {"observe": ["myapp", "myapp"]}, "operate", {"observe": None}])
def test_malformed_requests_are_refused(raw):
    with pytest.raises(ValueError):
        request(raw)


def test_mixed_declaration_and_named_project_all_are_unambiguous():
    assert request({"operate": ["myapp"], "observe": "all"}) == {"grant": {"myapp": "operate"}, "all": "observe"}
    assert request({"operate": ["all"], "observe": "all"}) == {"grant": {"all": "operate"}, "all": "observe"}
    with pytest.raises(ValueError, match="Assistant"):
        request({"operate": ["myapp"], "observe": "all"}, role="assistant")
    with pytest.raises(ValueError):
        validate({"name": "dashboard", "api": ">=1.0,<2.0", "grant": "observe", "projects": "all",
                  "role": "ui", "routes": {"host": "ui"}})


@pytest.mark.parametrize("kept,new,expected", [
    ({"grant": {"myapp": "operate"}, "all": "observe"}, {"grant": {"other": "operate"}, "all": "observe"}, {"grant": {}, "all": "observe"}),
    ({"grant": {}, "all": "operate"}, {"grant": {"myapp": "observe"}}, {"grant": {"myapp": "observe"}}),
    ({"grant": {"myapp": "operate"}}, {"grant": {}, "all": "observe"}, {"grant": {"myapp": "observe"}}),
    ({"grant": {"myapp": "operate", "other": "observe"}}, {"grant": {"myapp": "observe", "third": "operate"}}, {"grant": {"myapp": "observe"}}),
    ({"grant": {"myapp": "observe"}, "all": "operate"}, {"grant": {"other": "observe"}, "all": "operate"}, {"grant": {"myapp": "observe", "other": "observe"}, "all": "operate"}),
])
def test_update_intersection_is_pointwise_minimum(kept, new, expected):
    assert intersection(kept, new) == expected


def mixed(paths, doc):
    entry = doc["plugins"]["dashboard"]
    entry.update(grant={"myapp": "operate", "other": "observe"}, security_view=True)
    entry.pop("all", None)
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    consent(paths, {"myapp": {"dashboard": "operate"}, "other": {"dashboard": "observe"}})


def test_plugin_identity_carries_no_fixed_tier():
    assert Principal.plugin("dashboard").grant is None
    with pytest.raises(ValueError):
        Principal(PrincipalKind.PLUGIN, "dashboard", Tier.OPERATE)


@pytest.mark.parametrize("action,params", [
    ("project.pause", {"project": "other"}),
    ("project.backup", {"project": "other"}),
    ("project.pause", {"project": "unlisted"}),
    ("sessions.end", {"id": "a" * 64}),
    ("app.action", {"project": "other", "name": "reset", "arguments": "{}"}),
])
def test_operate_on_one_project_never_authorizes_another_or_a_global_call(system, paths, action, params, monkeypatch):
    invoker, auth, _, session, doc = system
    mixed(paths, doc)
    monkeypatch.setattr(auth.sessions, "consume", lambda *a, **k: pytest.fail("refused call consumed a gate proof"))
    with pytest.raises(ActionError) as exc:
        invoker.invoke(action, params, PLUGIN, session_proof=make_proof(KEY, session, "dashboard"))
    assert exc.value.code is ErrorCode.FORBIDDEN


@pytest.mark.parametrize("project", ["other", "unlisted"])
def test_approval_creation_checks_the_named_project_tier(system, paths, project):
    _, auth, _, _, doc = system
    mixed(paths, doc)
    with pytest.raises(ActionError, match="does not allow"):
        auth.ceremonies.request_approval(PLUGIN, "project.pause", {"project": project})


def test_worker_rechecks_project_tier_even_when_revision_was_not_changed(system, paths):
    invoker, auth, _, session, doc = system
    mixed(paths, doc)
    job = invoker.invoke("project.backup", {"project": "myapp"}, PLUGIN,
                         session_proof=make_proof(KEY, session, "dashboard")).data
    from boxmunge.api.admission import read
    admission = read(paths, job)
    consent(paths, {"myapp": {"dashboard": "observe"}})
    with pytest.raises(StateError, match="does not allow"):
        verify_worker(paths, job, admission["plan"], invoker._registry.get("project.backup"),
                      grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)


@pytest.mark.parametrize("change", [lambda e: e.update(grant="operate"),
    lambda e: e.update(grant=[]), lambda e: e.update(grant={"myapp": "govern"}),
    lambda e: e.update(grant={"../other": "observe"}), lambda e: e.update(all=True)])
def test_legacy_grant_fields_are_ignored_for_access(system, paths, change):
    invoker, auth, _, _, doc = system
    entry = copy.deepcopy(doc["plugins"]["dashboard"])
    change(entry)
    doc["plugins"]["dashboard"] = entry
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    assert auth.grants.get("dashboard").principal == PLUGIN
    consent(paths, {})
    with pytest.raises(ActionError) as caught:
        invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN)
    assert caught.value.code is ErrorCode.FORBIDDEN


def test_registration_still_refuses_unrecognized_identity_fields(system, paths):
    _, auth, _, _, doc = system
    doc["plugins"]["dashboard"]["projects"] = ["myapp"]
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    with pytest.raises(StateError):
        auth.grants.read()


def test_catalog_reports_consent_for_actions_and_default_reads_for_every_project(system, paths):
    invoker, _, _, _, doc = system
    mixed(paths, doc)
    (paths.state / "projects.txt").write_text("myapp\nother\nunlisted\n")
    entries = {entry["name"]: entry for entry in invoker.catalog(PLUGIN)}
    assert entries["project.pause"]["project_tiers"] == {"myapp": "operate"}
    assert set(entries["project.get"]["project_tiers"]) == {"myapp", "other", "unlisted"}
    assert "sessions.end" not in entries and "health.get" in entries


def test_empty_consent_keeps_default_reads_and_refuses_custom_actions(system, paths):
    invoker, _, _, _, doc = system
    doc["plugins"]["dashboard"]["grant"] = {}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    consent(paths, {})
    entries = {entry["name"] for entry in invoker.catalog(PLUGIN)}
    assert "project.get" in entries and "health.get" in entries
    assert "project.pause" not in entries and "app.catalog" not in entries
    with pytest.raises(ActionError) as caught:
        invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN)
    assert caught.value.code is ErrorCode.FORBIDDEN


def test_unclassified_project_enumeration_stays_refused(system, paths):
    invoker, _, _, _, doc = system
    mixed(paths, doc)
    with pytest.raises(ActionError) as caught:
        invoker.invoke("projects.list", {}, PLUGIN)
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert invoker.invoke("project.get", {"project": "myapp"}, PLUGIN).data["project"] == "myapp"


def test_mixed_install_update_and_explicit_override_never_widen_implicitly(manager):
    manager.backend.block["grant"] = {"operate": ["myapp"], "observe": "all"}
    first = install(manager)
    assert first["grant"] == {"myapp": "operate"} and first["all"] == "observe"
    assert manager.store.entries()["dashboard"]["all"] == "observe"
    manager.backend.block["grant"] = {"operate": ["other"], "observe": "all"}
    second = install(manager)
    assert second["grant"] == {} and second["all"] == "observe"
    third = install(manager, operate=["myapp"], observe=["other"])
    assert third["grant"] == {"myapp": "observe", "other": "observe"} and "all" not in third
    fourth = install(manager, operate=["myapp"], observe=["other"], accept_requested_grant=True)
    assert fourth["grant"] == {"myapp": "operate", "other": "observe"}


def test_operator_cli_accepts_the_two_tiers_and_prints_each_project(manager, monkeypatch, capsys):
    from boxmunge.commands import plugin_cmd
    install(manager)
    from types import SimpleNamespace
    monkeypatch.setattr(plugin_cmd, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a, **k: manager)
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: SimpleNamespace(offset=1048576))
    plugin_cmd.run(["grants", "dashboard", "--operate", "myapp", "--observe", "all", "--security-view"], manager.paths)
    entry = manager.store.entries()["dashboard"]
    assert entry["grant"] == {"myapp": "operate"} and entry["all"] == "observe" and entry["security_view"]
    monkeypatch.setattr(plugin_cmd, "PluginStore", lambda p: manager.store)
    plugin_cmd.run(["list"], manager.paths)
    printed = capsys.readouterr().out
    assert "myapp: operate" in printed and "all other projects: observe" in printed and "security_view" in printed


def test_default_fleet_events_read_all_projects_and_keep_approval_push(system, paths, monkeypatch):
    from boxmunge.api.server import ApiApp
    invoker, auth, _, _, doc = system
    mixed(paths, doc)
    original, seen = invoker.invoke, []
    def invoked(name, params, *args, **kwargs):
        if name in {"status.get", "health.get", "jobs.list"}:
            seen.append((name, params.get("project")))
        return original(name, params, *args, **kwargs)
    monkeypatch.setattr(invoker, "invoke", invoked)
    request = auth.ceremonies.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    app = ApiApp(invoker, PLUGIN, mode="installed")
    stream = app.event_stream("/v1/events", None)
    try:
        assert b'"status":"pending"' in b"".join(stream.initial)
        assert request["approval_id"].encode() in b"".join(stream.initial)
        assert ("status.get", None) in seen and ("jobs.list", None) in seen
    finally:
        stream.close()


def test_http_approval_refuses_observe_project_before_spending_a_proof(system, paths, monkeypatch):
    import json
    from boxmunge.api.server import ApiApp
    invoker, auth, _, _, doc = system
    mixed(paths, doc)
    monkeypatch.setattr(auth.sessions, "consume", lambda *a, **k: pytest.fail("observe approval consumed proof"))
    app = ApiApp(invoker, PLUGIN, mode="installed")
    status, body = app.handle("POST", "/v1/approvals", json.dumps({"action": "project.pause",
        "params": {"project": "other"}, "session_proof": "unspent"}).encode())
    assert status == 403 and body["error"]["code"] == "forbidden"
