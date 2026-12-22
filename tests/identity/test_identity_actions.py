# SPDX-License-Identifier: Apache-2.0
"""The identity.* actions, over a stub of the deploy-side identity client.

No fake IdP exists on this base, so a local stub stands in for the helper.
"""
from __future__ import annotations

import json

import pytest

from boxmunge.api.actions import build_registry, identity
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from tests.api.fakes import make_invoker, read_audit
from tests.test_domain_index import deploy

URL = "https://auth.example.com/r/shop/invite#nbmiv_" + "A" * 43
USER = "0" * 26
REGISTRY = build_registry()
NAMES = ("realms", "status", "rotate_secret", "invite", "members", "disable", "enable", "reinvite")


class Helper:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.answers: dict[str, dict] = {}

    def __call__(self, paths, verb, args):
        self.calls.append((verb, args))
        return self.answers[verb]


class IdentityHelperError(Exception):
    """Stands in for identity_client.IdentityHelperError (P4)."""

    def __init__(self, message, kind="refused"):
        super().__init__(message)
        self.kind = kind


@pytest.mark.parametrize("kind, code", [
    ("refused", ErrorCode.INVALID_PARAMS), ("missing", ErrorCode.NOT_FOUND),
    ("transport", ErrorCode.FAILED)])
def test_a_helper_refusal_maps_by_kind_and_keeps_its_text(box, monkeypatch, kind, code) -> None:
    import sys
    import types

    def refuse(paths, verb, args):
        raise IdentityHelperError("Realm shop is retired. Fix: remove identity: and deploy.", kind)
    stub = types.SimpleNamespace(call=refuse, IdentityHelperError=IdentityHelperError)
    monkeypatch.setitem(sys.modules, "boxmunge.identity_client", stub)
    monkeypatch.setattr("boxmunge.identity_client", stub, raising=False)
    with pytest.raises(ActionError) as e:
        run(box, "realms", {})
    assert e.value.code is code and "Fix: remove identity:" in e.value.message


def test_a_missing_identity_client_is_a_clear_failure(box, monkeypatch) -> None:
    import sys
    monkeypatch.setitem(sys.modules, "boxmunge.identity_client", None)
    monkeypatch.delattr("boxmunge.identity_client", raising=False)
    with pytest.raises(ActionError) as e:
        run(box, "realms", {})
    assert e.value.code is ErrorCode.FAILED and "not installed" in e.value.message


@pytest.mark.parametrize("kind", [None, "novel"])
def test_an_unclassified_helper_error_is_a_failure(box, monkeypatch, kind) -> None:
    import sys
    import types

    class Plain(Exception):
        pass

    def refuse(paths, verb, args):
        err = Plain("It broke. Fix: retry.")
        if kind:
            err.kind = kind
        raise err
    stub = types.SimpleNamespace(call=refuse, IdentityHelperError=Plain)
    monkeypatch.setitem(sys.modules, "boxmunge.identity_client", stub)
    monkeypatch.setattr("boxmunge.identity_client", stub, raising=False)
    with pytest.raises(ActionError) as e:
        run(box, "realms", {})
    assert e.value.code is ErrorCode.FAILED
    assert e.value.message == "It broke. Fix: retry. (unclassified helper error)"


def test_another_import_error_propagates(box, monkeypatch) -> None:
    import builtins
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "boxmunge" and a and a[2] and "identity_client" in a[2]:
            raise ModuleNotFoundError("No module named 'zlib_missing'", name="zlib_missing")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(ModuleNotFoundError):
        identity.helper_call(box, "realms", {})


def test_a_nested_secret_fails_the_call(box, helper) -> None:
    helper.answers["realms"] = {"realms": [{"realm": "shop", "x": [{"client_secret": "s3cret"}]}]}
    with pytest.raises(ActionError) as e:
        run(box, "realms", {})
    assert "s3cret" not in e.value.message and "client_secret" in e.value.message


def test_the_invitee_name_is_not_audited(box, helper) -> None:
    helper.answers["invite"] = {"invite_id": "inv_x", "url": URL, "expires_at": "2026-12-25T00:00:00Z"}
    run(box, "invite", {"realm": "shop", "name_hint": "Ada Lovelace"})
    assert "Ada" not in json.dumps(read_audit(box))
    assert helper.calls[0][1]["name_hint"] == "Ada Lovelace"


@pytest.fixture
def helper(monkeypatch) -> Helper:
    stub = Helper()
    monkeypatch.setattr(identity, "helper_call", stub)
    return stub


@pytest.fixture
def box(paths):
    deploy(paths, "shop", ["shop.example.com"])
    return paths


def run(paths, name, params, principal=None):
    return make_invoker(paths).invoke(
        f"identity.{name}", params, principal or Principal.operator("ssh")).data


def test_every_action_is_operator_govern_and_scoped() -> None:
    got = {a.name for a in REGISTRY.actions() if a.name.startswith("identity.")}
    assert got == {f"identity.{n}" for n in NAMES}
    assert got == identity.PROJECT_SCOPED | identity.REALM_SCOPED
    for name in got:
        action = REGISTRY.get(name)
        assert action.tier is Tier.GOVERN and not action.supervisor_only and not action.job
        assert (name in identity.PROJECT_SCOPED) == ("project" in action.locks)
        assert ("project" in action.params["properties"]) == (name in identity.PROJECT_SCOPED)
        assert (name in identity.REALM_SCOPED - {"identity.realms"}) == ("realm" in action.params["properties"])


def test_root_commands_are_not_actions() -> None:
    for verb in ("retire", "reconcile", "prune", "restore"):
        assert f"identity.{verb}" not in {a.name for a in REGISTRY.actions()}


def test_only_realms_and_status_are_open_to_agents() -> None:
    agent = Principal.agent("mcp-serve")
    open_ = {a.name for a in REGISTRY.available_to(agent) if a.name.startswith("identity.")}
    assert open_ == {"identity.realms", "identity.status"}
    mcp = {a.name for a in REGISTRY.actions() if a.name.startswith("identity.") and a.mcp}
    assert mcp == open_


@pytest.mark.parametrize("principal", [
    Principal.plugin("starter"), Principal.timer("boxmunge-auto-update", Tier.OPERATE),
    Principal.assistant("helper"), Principal.gate()])
def test_no_other_principal_sees_or_runs_them(box, helper, principal) -> None:
    assert not [a for a in REGISTRY.available_to(principal) if a.name.startswith("identity.")]
    with pytest.raises(ActionError):
        run(box, "realms", {}, principal)
    assert helper.calls == []


def test_a_handler_reached_off_ssh_is_unavailable(box, helper) -> None:
    from boxmunge.api.context import ActionContext
    ctx = ActionContext(principal=Principal.plugin("starter"), paths=box, host=None,
                        result_schemas=lambda n: None)
    with pytest.raises(ActionError) as e:
        REGISTRY.get("identity.realms").handler({}, ctx)
    assert e.value.code is ErrorCode.UNAVAILABLE and "boxmunge identity" in e.value.message
    assert helper.calls == []


def test_invite_is_refused_to_agents(box, helper) -> None:
    with pytest.raises(ActionError) as e:
        run(box, "invite", {"realm": "shop"}, Principal.agent("mcp-serve"))
    assert e.value.code is ErrorCode.FORBIDDEN and helper.calls == []


def test_invite_returns_the_link_once_and_keeps_the_fragment(box, helper) -> None:
    helper.answers["invite"] = {"invite_id": "inv_x", "url": URL, "expires_at": "2026-12-25T00:00:00Z"}
    data = run(box, "invite", {"realm": "shop", "roles": ["admin"], "realm_admin": True,
                               "ttl_seconds": 600})
    assert data["url"] == URL and data["realm_admin"] and data["roles"] == ["admin"]
    assert helper.calls == [("invite", {"roles": ["admin"], "realm_admin": True, "realm": "shop",
                                        "ttl_seconds": 600})]
    assert URL not in json.dumps(read_audit(box))


def test_invite_defaults(box, helper) -> None:
    helper.answers["invite"] = {"invite_id": "inv_x", "url": URL, "expires_at": "2026-12-25T00:00:00Z"}
    data = run(box, "invite", {"realm": "shop"})
    assert data["roles"] == [] and data["realm_admin"] is False


@pytest.mark.parametrize("params", [
    {"realm": "shop", "ttl_seconds": 599}, {"realm": "shop", "ttl_seconds": 1_209_601},
    {"realm": "Shop"}, {"realm": "shop", "roles": ["Admin"]}, {"realm": "shop", "name_hint": ""}])
def test_invite_params_are_checked(box, helper, params) -> None:
    with pytest.raises(ActionError) as e:
        run(box, "invite", params)
    assert e.value.code is ErrorCode.INVALID_PARAMS and helper.calls == []


def test_rotate_never_carries_a_secret(box, helper) -> None:
    answer = {"label": "shop", "client_id": "cl_x", "delivered": True,
              "previous_secret_valid_until": None, "families_revoked": 2, "realm": "shop"}
    helper.answers["rotate"] = answer
    data = run(box, "rotate_secret", {"project": "shop", "revoke_previous": True})
    assert data["project"] == "shop" and data["families_revoked"] == 2
    assert helper.calls[0] == ("rotate", {"staging": False, "revoke_previous": True,
                                          "revoke_sessions": False, "project": "shop"})
    run(box, "rotate_secret", {"project": "shop", "staging": True})
    assert helper.calls[1][1]["staging"] is True
    helper.answers["rotate"] = {**answer, "client_secret": "s3cret"}
    with pytest.raises(ActionError) as e:
        run(box, "rotate_secret", {"project": "shop"})
    assert "s3cret" not in e.value.message and "client_secret" in e.value.message


def test_project_actions_refuse_an_undeployed_project(paths, helper) -> None:
    with pytest.raises(ActionError) as e:
        run(paths, "status", {"project": "ghost"})
    assert e.value.code is ErrorCode.NOT_FOUND and helper.calls == []


def test_status_and_realms_are_projected(box, helper) -> None:
    helper.answers["realms"] = {"realms": [{
        "realm": "shop", "auth_host": "auth.example.com", "state": "ready", "revision": 3,
        "clients": 1, "users_active": 2, "members": ["shop"], "display_name": "x"}]}
    assert run(box, "realms", {}, Principal.agent("mcp-serve"))["realms"][0]["members"] == ["shop"]
    client = {"label": "shop", "client_id": "cl_x", "has_secret": True,
              "secret_rotated_at": None, "previous_secret_valid_until": None}
    helper.answers["status"] = {
        "project": "shop", "realm": "shop", "auth_host": "auth.example.com",
        "issuer": "https://auth.example.com/r/shop", "state": "ready", "membership": "active",
        "revision": 3, "roles": ["admin"], "client": client, "staging_client": None,
        "brand": None, "low_contrast": [], "open_intent": False}
    assert run(box, "status", {"project": "shop"})["client"]["client_id"] == "cl_x"


def test_a_realm_that_is_not_ready_has_null_counts(box, helper) -> None:
    helper.answers["realms"] = {"realms": [{
        "realm": "shop", "auth_host": "auth.example.com", "state": "awaiting_finalise",
        "revision": None, "clients": None, "users_active": None, "members": ["shop"]}]}
    row = run(box, "realms", {})["realms"][0]
    assert row["clients"] is None and row["revision"] is None
    helper.answers["realms"]["realms"][0]["state"] = "ready"
    helper.answers["realms"]["realms"][0]["clients"] = "1"
    with pytest.raises(ActionError):
        run(box, "realms", {})


def test_a_helper_answer_missing_a_field_fails_loudly(box, helper) -> None:
    helper.answers["realms"] = {"realms": [{"realm": "shop"}]}
    with pytest.raises(ActionError) as e:
        run(box, "realms", {})
    assert e.value.code is ErrorCode.FAILED


def test_members_never_reach_the_audit_log(box, helper) -> None:
    helper.answers["members"] = {"members": [{
        "user_id": USER, "display_name": "Ada Lovelace", "state": "active", "roles": [],
        "realm_admin": True, "passkeys": 1, "last_sign_in_at": None,
        "created_at": "2026-12-01T00:00:00Z"}], "pending_invites": []}
    data = run(box, "members", {"realm": "shop"})
    assert data["members"][0]["display_name"] == "Ada Lovelace"
    assert "Ada" not in json.dumps(read_audit(box))


def test_member_changes_pass_realm_and_user(box, helper) -> None:
    changed = {"user_id": USER, "state": "disabled", "sessions_ended": 1,
               "families_revoked": 0, "invites_voided": 0}
    helper.answers["disable"] = changed
    helper.answers["enable"] = {**changed, "state": "active"}
    assert run(box, "disable", {"realm": "shop", "user_id": USER})["state"] == "disabled"
    assert run(box, "enable", {"realm": "shop", "user_id": USER})["realm"] == "shop"
    assert helper.calls[0] == ("disable", {"realm": "shop", "user_id": USER})
    with pytest.raises(ActionError):
        run(box, "disable", {"realm": "shop", "user_id": "not-a-user"})


def test_reinvite_returns_a_link(box, helper) -> None:
    helper.answers["reinvite"] = {
        "invite_id": "inv_y", "url": URL, "expires_at": "2026-12-25T00:00:00Z",
        "passkeys_removed": 1, "sessions_ended": 1, "families_revoked": 0}
    assert run(box, "reinvite", {"realm": "shop", "user_id": USER})["url"] == URL


def test_a_bad_link_is_refused(box, helper) -> None:
    helper.answers["invite"] = {"invite_id": "i", "url": "https://x/r/s/invite",
                                "expires_at": "2026-12-25T00:00:00Z"}
    with pytest.raises(ActionError) as e:
        run(box, "invite", {"realm": "shop"})
    assert e.value.code is ErrorCode.FAILED
