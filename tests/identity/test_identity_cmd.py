# SPDX-License-Identifier: Apache-2.0
"""`boxmunge identity`: argument shapes into actions, owner steps, the shell and MCP surface."""
from __future__ import annotations

import pytest

from boxmunge import shell
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.commands import identity_cmd, identity_render
from boxmunge.commands.usage import USAGE
from boxmunge.mcp_server import _TOOL_DEFS

pytestmark = pytest.mark.usefixtures("owner_session")

URL = "https://auth.example.com/r/shop/invite#nbmiv_" + "A" * 43
USER = "0" * 26
OWNER = ("reconcile", "retire", "prune", "restore", "offbox-adopt", "keys-rotate", "brand",
         "journal-quota", "retry-start-up")


class Calls(list):
    """The (action, params) calls made; `answers` holds what each action returns."""

    def __init__(self) -> None:
        super().__init__()
        self.answers: dict[str, dict] = {}


@pytest.fixture
def calls(monkeypatch, tmp_path):
    seen = Calls()

    def fake(name, params, paths, principal):
        seen.append((name, params))
        return seen.answers[name]
    monkeypatch.setattr(identity_cmd, "call_action", fake)
    monkeypatch.setattr(identity_cmd, "BoxPaths", lambda: __import__("boxmunge.paths").paths.BoxPaths(tmp_path))
    monkeypatch.setattr(identity_cmd, "require_project_name", lambda cmd, name, paths=None: name)
    return seen


def test_invite_passes_roles_ttl_and_realm_admin_and_prints_the_link_once(calls, capsys) -> None:
    calls.answers["identity.invite"] = {"realm": "shop", "invite_id": "i", "url": URL, "expires_at": "2026-12-30T00:00:00Z",
                                        "roles": ["admin", "editor"], "realm_admin": True}
    identity_cmd.cmd_identity(["invite", "shop", "--role", "admin", "--role", "editor", "--realm-admin", "--ttl", "900"])
    assert calls == [("identity.invite", {"realm": "shop", "ttl_seconds": 900, "roles": ["admin", "editor"],
                                          "realm_admin": True})]
    out = capsys.readouterr().out
    assert out.count(URL) == 1 and "#nbmiv_" in out
    assert "Expires: 2026-12-30T00:00:00Z" in out and "Roles: admin, editor; realm admin" in out


@pytest.mark.parametrize("args, message", [
    (["invite", "shop", "--ttl", "5"], "--ttl"),
    (["invite", "shop", "--role", "Admin"], "--role"),
    (["invite", "shop", "--role", "a", "--role", "a"], "twice"),
    (["disable", "shop", "sam@example.com"], "not a user id"),
    (["members"], "missing required argument"),
    (["nonsense"], "unknown subcommand"),
    ([], "subcommand is required"),
])
def test_bad_arguments_are_refused_before_any_call(calls, capsys, args, message) -> None:
    with pytest.raises(SystemExit) as e:
        identity_cmd.cmd_identity(args)
    assert e.value.code == 2 and message in capsys.readouterr().err and calls == []


@pytest.mark.parametrize("verb", ["disable", "enable"])
def test_disable_and_enable_take_a_realm_and_a_user_id(calls, capsys, verb) -> None:
    calls.answers[f"identity.{verb}"] = {"realm": "shop", "user_id": USER, "state": "x", "sessions_ended": 2,
                                         "families_revoked": 1, "invites_voided": 0}
    identity_cmd.cmd_identity([verb, "shop", USER])
    assert calls == [(f"identity.{verb}", {"realm": "shop", "user_id": USER})]
    assert USER in capsys.readouterr().out


def test_reinvite_prints_the_new_link_and_what_was_removed(calls, capsys) -> None:
    calls.answers["identity.reinvite"] = {"realm": "shop", "user_id": USER, "invite_id": "i", "url": URL,
                                          "expires_at": "2026-12-30T00:00:00Z", "passkeys_removed": 2,
                                          "sessions_ended": 1, "families_revoked": 0}
    identity_cmd.cmd_identity(["reinvite", "shop", USER, "--ttl", "3600"])
    assert calls == [("identity.reinvite", {"realm": "shop", "user_id": USER, "ttl_seconds": 3600})]
    out = capsys.readouterr().out
    assert URL in out and "Removed 2 passkeys" in out


def test_rotate_secret_maps_its_flags_and_never_prints_a_secret(calls, capsys) -> None:
    calls.answers["identity.rotate_secret"] = {"project": "shop", "realm": "shop", "label": "shop-staging",
                                               "client_id": "cid", "delivered": True,
                                               "previous_secret_valid_until": None, "families_revoked": 4}
    identity_cmd.cmd_identity(["rotate-secret", "shop", "--staging", "--revoke-previous", "--revoke-sessions"])
    assert calls == [("identity.rotate_secret", {"project": "shop", "staging": True, "revoke_previous": True,
                                                 "revoke_sessions": True})]
    out = capsys.readouterr().out
    assert "no longer works" in out and "4 sign-in families" in out and "boxmunge prod-deploy shop" in out


def test_the_deploy_shell_hint_is_bare(calls, capsys, monkeypatch) -> None:
    from boxmunge.cmd_hint import DEPLOY_SHELL_ENV
    monkeypatch.setenv(DEPLOY_SHELL_ENV, "1")
    calls.answers["identity.rotate_secret"] = {"project": "shop", "realm": "shop", "label": "shop",
                                               "client_id": "c", "delivered": True,
                                               "previous_secret_valid_until": "t", "families_revoked": 0}
    identity_cmd.cmd_identity(["rotate-secret", "shop"])
    out = capsys.readouterr().out
    assert "`prod-deploy shop" in out and "boxmunge prod-deploy" not in out


def test_an_action_refusal_is_printed_and_exits(calls, monkeypatch, capsys) -> None:
    def refuse(*a):
        raise ActionError(ErrorCode.NOT_FOUND, "Realm shop is unknown.")
    monkeypatch.setattr(identity_cmd, "call_action", refuse)
    with pytest.raises(SystemExit) as e:
        identity_cmd.cmd_identity(["members", "shop"])
    assert e.value.code == 1 and "Realm shop is unknown." in capsys.readouterr().err


def test_status_names_what_to_do_for_a_realm_that_failed_its_data_upgrade(calls, capsys, monkeypatch) -> None:
    from boxmunge.cmd_hint import DEPLOY_SHELL_ENV
    monkeypatch.setenv(DEPLOY_SHELL_ENV, "1")
    calls.answers["identity.status"] = {
        "project": "shop", "realm": "shop", "auth_host": "auth.example.com", "issuer": "https://auth.example.com/r/shop",
        "state": "store_not_migrated", "membership": "active", "revision": None, "roles": ["admin"], "client": None,
        "staging_client": None, "brand": "colours", "low_contrast": ["muted_text on surface is 3.1:1"],
        "open_intent": False}
    identity_cmd.cmd_identity(["status", "shop"])
    out = capsys.readouterr().out
    assert "store_not_migrated" in out and "migration_failed" in out and "`identity realms`" in out
    assert "sudo boxmunge-server identity restore shop --pre-upgrade" in out
    assert "Contrast advice: muted_text on surface is 3.1:1" in out and "Brand: colours" in out


def test_realms_lists_each_realm_and_its_state(calls, capsys) -> None:
    calls.answers["identity.realms"] = {"realms": [
        {"realm": "shop", "auth_host": "auth.example.com", "state": "ready", "revision": 3, "clients": 2,
         "users_active": 7, "members": ["shop", "blog"]},
        {"realm": "old", "auth_host": "auth.example.com", "state": "store_too_new", "revision": None,
         "clients": None, "users_active": None, "members": []}]}
    identity_cmd.cmd_identity(["realms"])
    out = capsys.readouterr().out
    assert "shop" in out and "shop, blog" in out and "Sign-in for realm old is paused" in out


@pytest.mark.parametrize("state", ["awaiting_finalise", "store_too_new", "store_not_migrated", "journal_too_new"])
def test_every_state_that_is_not_ready_has_a_note(state) -> None:
    assert identity_render.state_note("shop", state).startswith("Sign-in for realm shop is paused")
    assert identity_render.state_note("shop", "ready") is None


def test_the_note_for_a_waiting_realm_gives_both_causes_and_the_command() -> None:
    note = identity_render.state_note("shop", "awaiting_finalise")
    assert "the restore is not finished, or its data doesn't match its journal" in note
    assert "sudo boxmunge-server identity restore shop <snapshot>" in note


# ---- owner steps ------------------------------------------------------------

@pytest.mark.parametrize("sub", OWNER)
def test_an_owner_step_is_refused_off_root_with_the_sudo_command(sub, monkeypatch, capsys) -> None:
    monkeypatch.setattr(identity_cmd, "running_as_root", lambda: False)
    with pytest.raises(SystemExit) as e:
        identity_cmd.cmd_identity([sub, "shop"])
    assert e.value.code == 1
    assert f"sudo boxmunge-server identity {sub} shop" in capsys.readouterr().err


def test_owner_steps_reach_the_helper_and_the_restore_as_root(monkeypatch) -> None:
    ran: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(identity_cmd, "running_as_root", lambda: True)
    monkeypatch.setattr("boxmunge.commands.identity_ensure.main", lambda argv: ran.append(("helper", argv)) or 0)
    monkeypatch.setattr("boxmunge.commands.identity_restore.main", lambda argv: ran.append(("restore", argv)) or 0)
    for args in (["retire", "shop"], ["keys-rotate", "shop", "--retire-previous-now"], ["brand", "clear", "shop"],
                 ["journal-quota", "shop", "2048"], ["retry-start-up"], ["restore", "shop", "--pre-upgrade"]):
        with pytest.raises(SystemExit) as e:
            identity_cmd.cmd_identity(args)
        assert e.value.code == 0
    assert ran == [("helper", ["retire", "shop"]), ("helper", ["keys-rotate", "shop", "--retire-previous-now"]),
                   ("helper", ["brand-clear", "shop"]), ("helper", ["journal-quota", "shop", "2048"]),
                   ("helper", ["retry-start-up"]),
                   ("restore", ["shop", "--pre-upgrade"])]


def test_brand_takes_only_clear(monkeypatch, capsys) -> None:
    monkeypatch.setattr(identity_cmd, "running_as_root", lambda: True)
    with pytest.raises(SystemExit) as e:
        identity_cmd.cmd_identity(["brand", "set", "shop"])
    assert e.value.code == 2 and "clear <realm>" in capsys.readouterr().err


# ---- the surfaces -----------------------------------------------------------

def test_the_deploy_shell_allows_identity_and_refuses_the_owner_steps() -> None:
    assert "identity" in shell.ALLOWED_COMMANDS
    for sub in identity_cmd.DEPLOY_SUBCOMMANDS:
        assert shell.operator_only_reason("identity", [sub, "shop"]) is None
    for sub in OWNER:
        assert sub in identity_cmd.ROOT_SUBCOMMANDS
        why = shell.operator_only_reason("identity", [sub, "shop"])
        assert why and f"sudo boxmunge-server identity {sub} shop" in why


def test_every_identity_subcommand_is_in_the_usage() -> None:
    for sub in (*identity_cmd.DEPLOY_SUBCOMMANDS, *OWNER):
        assert f"boxmunge identity {sub}" in USAGE["identity"]
    assert "--leave-realm" in USAGE["rollback"]


def test_mcp_has_identity_realms_and_status_only() -> None:
    from boxmunge.api.actions import build_registry
    names = {d["name"] for d in _TOOL_DEFS}
    assert {n for n in names if n.startswith("identity")} == {"identity_realms", "identity_status"}
    assert not names & {"invite", "members", "identity_invite", "identity_members"}
    registry = build_registry()
    exposed = {a.name for a in registry.actions() if a.name.startswith("identity.") and a.mcp}
    assert exposed == {"identity.realms", "identity.status"}
    assert {a.cli for a in registry.actions() if a.name.startswith("identity.")} == {"identity"}
