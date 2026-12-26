# SPDX-License-Identifier: Apache-2.0
"""The root identity helper: its sudo wrapper and its verbs, against the fake IdP."""
import json
import logging
import os
import stat
import subprocess
from pathlib import Path

import pytest

from boxmunge.commands import identity_ensure as helper
from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient, UnixSocketTransport
from tests.identity.test_reconcile import Box, manifest

REPO = Path(__file__).resolve().parents[2]
USER = "01hzzzzzzzzzzzzzzzzzzzzzzz"

STATUS_KEYS = {"project", "realm", "auth_host", "issuer", "state", "membership", "revision", "roles", "client",
               "staging_client", "brand", "low_contrast", "open_intent"}
CLIENT_KEYS = {"label", "client_id", "has_secret", "secret_rotated_at", "previous_secret_valid_until"}
REALM_ROW_KEYS = {"realm", "auth_host", "state", "revision", "clients", "users_active", "members"}


# ---- the wrapper ----------------------------------------------------------------

@pytest.fixture
def wrapper(tmp_path):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    subprocess.run(["bash", str(REPO / "bootstrap/identity-ensure.sh")],
                   env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root)}, check=True)
    return root / "bin/boxmunge-identity"


@pytest.fixture
def stubbed(wrapper, tmp_path):
    fake = tmp_path / "python"
    fake.write_text('#!/bin/sh\necho "args=$*"\nif [ -t 0 ]; then echo stdin=tty; else echo "stdin=$(cat)"; fi\n')
    fake.chmod(0o755)
    local = tmp_path / "wrapper"
    local.write_text(wrapper.read_text().replace("/opt/boxmunge/env-active/bin/python", str(fake)))
    return local


def _run(script, args, sudo_user="deploy", stdin="secret input"):
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": "/evil"}
    if sudo_user:
        env["SUDO_USER"] = sudo_user
    return subprocess.run(["sh", str(script), *args], input=stdin, env=env, capture_output=True, text=True)


def test_wrapper_installed_atomically(wrapper):
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    assert [p.name for p in wrapper.parent.iterdir()] == ["boxmunge-identity"]


@pytest.mark.parametrize("args", [[], ["nope"], ["keys-rotate"], ["keys-rotate", "shop", "x"], ["keys-rotate", "Shop"], ["realms", "x"], ["retry-start-up", "shop"], ["ensure"],
                                  ["ensure", "-shop"], ["ensure", "../shop"], ["ensure", "Shop"],
                                  ["invite", "a/b"], ["status", ""]])
def test_wrapper_refuses_verbs_and_shapes(wrapper, args):
    result = _run(wrapper, args)
    assert result.returncode == 64 and result.stdout == ""
    assert result.stderr.startswith("boxmunge-identity: ")


@pytest.mark.parametrize("verb", ["reconcile", "retire", "prune", "offbox-adopt"])
def test_wrapper_refuses_root_verbs_for_deploy(wrapper, verb):
    result = _run(wrapper, [verb, "shop"])
    assert result.returncode == 64 and "owner's step" in result.stderr


def test_wrapper_runs_helper_with_clean_env_and_closed_stdin(stubbed):
    result = _run(stubbed, ["ensure", "shop", "--staging"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["args=-I -m boxmunge.commands.identity_ensure ensure shop --staging",
                                          "stdin="]


def test_wrapper_keeps_stdin_only_for_typed_verbs(stubbed):
    result = _run(stubbed, ["retire", "shop"], sudo_user="admin")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1] == "stdin=secret input"
    assert _run(stubbed, ["prune", "shop"], sudo_user="admin").stdout.splitlines()[1] == "stdin="
    adopt = _run(stubbed, ["offbox-adopt", "shop"], sudo_user="admin")
    assert adopt.returncode == 0 and adopt.stdout.splitlines()[1] == "stdin=secret input"   # the typed name


# ---- argument validation in Python ---------------------------------------------------

@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


@pytest.mark.parametrize("args", [["ensure", "shop", "--realm", "evil"], ["ensure", "shop", '{"identity":{}}'],
                                  ["invite", "shop", "--ttl", "599"], ["invite", "shop", "--ttl", "1209601"],
                                  ["invite", "shop", "--role", "Admin"], ["disable", "shop", "not-a-ulid"],
                                  ["invite", "admin"], ["commit", "shop", "--staging"], ["realms", "shop"]])
def test_helper_refuses_bad_arguments(box, capsys, args):
    assert box.run(*args) == 64
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and " Fix: " in err


def test_helper_refuses_root_verbs_for_deploy_and_non_root(box, monkeypatch, capsys):
    monkeypatch.setenv("SUDO_USER", "deploy")
    assert box.run("prune", "shop") == 64
    monkeypatch.setattr(helper, "_euid", lambda: 1000)
    assert box.run("realms") == 65


def test_identity_block_comes_from_the_release_on_disk(box, monkeypatch):
    monkeypatch.setattr("sys.stdin", None)       # never read
    box.deploy("shop", manifest("shop", roles=("admin", "member")))
    box.deploy("shop", manifest("shop", roles=("admin", "member", "editor")), ref="r2")
    assert box.fake.realms["shop"].roles["editor"]["state"] == "active"
    applied = [a for op, a in box.fake.calls if op == "realm.apply"]
    assert all(a["spec"]["auth_host"] == "auth.example.com" for a in applied)


# ---- deploy verbs ----------------------------------------------------------------------

def test_ensure_prints_lines_and_delivers_join_notices(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.fake.add_user("shop", roles=["admin"], realm_admin=True)
    capsys.readouterr()
    box.deploy("blog", manifest("blog", realm="shop"))
    out = capsys.readouterr().out
    assert "blog joined realm shop." in out
    secret = env_files.read(box.paths, "blog", False)["OIDC_CLIENT_SECRET"]
    assert secret not in out
    audit = [json.loads(x) for x in box.paths.audit_log.read_text().splitlines()]
    assert {"blog joined realm shop."} <= {a["message"] for a in audit}
    assert "blog joined realm shop." in box.sent
    assert secret not in box.paths.audit_log.read_text()


def test_ensure_without_identity_is_a_no_op_when_identity_is_unused(box, capsys):
    assert box.run("ensure", "forum") == 0
    assert box.run("commit", "forum") == 0
    assert box.fake.calls == [] and capsys.readouterr().out == ""


def test_membership_is_committed_membership_only(box, capsys):
    box.write("shop", manifest("shop"))
    assert box.run("ensure", "shop") == 0
    capsys.readouterr()
    box.run("membership", "shop")
    assert capsys.readouterr().out == '{"realm":null}\n'
    box.set_ref("shop", "r1")
    box.run("commit", "shop")
    capsys.readouterr()
    box.run("membership", "shop")
    assert capsys.readouterr().out == '{"realm":"shop"}\n'


def test_leave_refuses_last_member_and_removes_others(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    assert box.run("leave", "blog") == 0
    assert "blog" not in box.fake.realms["shop"].clients
    assert env_files.read(box.paths, "blog", False) is None
    capsys.readouterr()
    assert box.run("leave", "shop") == 65
    assert "identity retire shop" in capsys.readouterr().err


@pytest.mark.parametrize("live, kept", [(True, True), (False, False)])
def test_crash_recovery_commits_or_reverts_the_earlier_intent(box, live, kept):
    box.deploy("shop", manifest("shop"))
    box.write("blog", manifest("blog", realm="shop"))
    assert box.run("ensure", "blog") == 0           # release r1 staged; the deploy then crashed
    box.set_ref("blog", "r1" if live else "r0")
    box.write("blog", manifest("blog", realm="shop", roles=("admin",)))
    box.paths.project_releases("blog").mkdir(parents=True, exist_ok=True)
    (box.paths.project_releases("blog") / "live.json").write_text(json.dumps({"ref": "r2"}))
    assert box.run("ensure", "blog") == 0
    intent = realms.load(box.paths)["realms"]["shop"]["intent"]
    assert intent["release"] == "r2"
    assert (intent["op"] == "update") is kept


def test_auth_host_served_by_a_project_is_refused(box, capsys):
    box.write("blog", {**manifest("blog", identity=False), "hosts": ["blog.example.com", "auth.example.com"]})
    box.write("shop", manifest("shop"))
    assert box.run("ensure", "shop") == 65
    err = capsys.readouterr().err
    assert "served by project blog" in err and box.fake.calls == []
    box.write("blog", {**manifest("blog", identity=False), "hosts": ["example.com"]})
    box.write("shop", manifest("shop", auth="staging.example.com"))
    assert box.run("ensure", "shop") == 65
    assert "staging form" in capsys.readouterr().err


def test_auth_host_reserved_by_the_platform_is_refused(box, capsys, monkeypatch):
    from boxmunge import reserved_hosts
    monkeypatch.setattr(reserved_hosts, "held", lambda paths: {"auth.example.com": reserved_hosts.Holder(
        "this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "move it first")})
    box.write("shop", manifest("shop"))
    assert box.run("ensure", "shop") == 65
    assert "passkey sign-in host" in capsys.readouterr().err


# ---- data verbs --------------------------------------------------------------------------

def _json(capsys):
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    return json.loads(out)


def test_status_and_realms_shapes(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    capsys.readouterr()
    assert box.run("status", "blog") == 0
    st = _json(capsys)
    assert set(st) == STATUS_KEYS and set(st["client"]) == CLIENT_KEYS and st["staging_client"] is None
    assert (st["realm"], st["membership"], st["open_intent"]) == ("shop", "active", False)
    assert box.run("realms") == 0
    rows = _json(capsys)["realms"]
    assert set(rows[0]) == REALM_ROW_KEYS and rows[0]["members"] == ["blog", "shop"]


def test_status_reports_brand_contrast(box):
    from boxmunge.identity.helper_views import describe_brand, low_contrast
    brand = {"colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#ffffff",
                        "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#eeeeee"},
             "text": {"en": {"tab_title": "Shop"}}, "logo": {"sha256": "a" * 64, "alt": "Shop"}}
    assert describe_brand(brand) == "title 'Shop', logo, light colours"
    assert [x.split(" is ")[0] for x in low_contrast(brand)] == ["colors.muted_text on colors.surface"]
    assert describe_brand(None) is None and low_contrast(None) == []


def test_unknown_project_and_realm_are_missing(box, capsys):
    assert box.run("status", "forum") == 66
    box.deploy("shop", manifest("shop"))
    assert box.run("members", "nosuch") == 66


@pytest.mark.parametrize("verb", ["disable", "enable", "reinvite"])
def test_a_change_to_an_unknown_user_or_realm_is_missing(box, capsys, verb):
    """The op itself says so: no member list is read first."""
    box.deploy("shop", manifest("shop"))
    capsys.readouterr()
    assert box.run(verb, "shop", USER) == 66
    err = capsys.readouterr().err
    assert f"Realm shop has no user {USER}." in err and "boxmunge identity members shop" in err
    assert box.run(verb, "nosuch", USER) == 66
    assert "nosuch" in capsys.readouterr().err
    assert "member.list" not in [op for op, _ in box.fake.calls]


@pytest.mark.parametrize("code, field", [("invalid_value", "/args/realm"), ("invalid_value", None),
                                         ("conflict", "/args/user_id")])
def test_another_refusal_of_a_member_change_stands_as_it_is(box, capsys, code, field):
    box.deploy("shop", manifest("shop"))
    capsys.readouterr()
    box.fake.refuse_next["member.disable"] = (code, field, "Something else is wrong.", "Do that.")
    assert box.run("disable", "shop", USER) == 65
    err = capsys.readouterr().err
    assert "Something else is wrong." in err and "has no user" not in err


def test_a_member_list_too_large_to_show_says_so(box, capsys):
    box.deploy("shop", manifest("shop"))
    capsys.readouterr()
    box.fake.refuse_next["member.list"] = ("cap_exceeded", None, "The answer is over 523,264 bytes.", "None.")
    assert box.run("members", "shop") == 65
    captured = capsys.readouterr()
    assert captured.out == "" and "too large to show" in captured.err


def test_rotate_writes_new_secret_and_returns_none(box, capsys):
    box.deploy("shop", manifest("shop"))
    old = env_files.read(box.paths, "shop", False)["OIDC_CLIENT_SECRET"]
    capsys.readouterr()
    assert box.run("rotate", "shop", "--revoke-previous") == 0
    out = capsys.readouterr().out
    result = json.loads(out)
    new = env_files.read(box.paths, "shop", False)["OIDC_CLIENT_SECRET"]
    assert new != old and new not in out and old not in out
    assert set(result) == {"realm", "label", "client_id", "delivered", "previous_secret_valid_until",
                           "families_revoked"}
    assert result["delivered"] is True and result["label"] == "shop"
    assert not any(k in result for k in ("client_secret", "secret", "token"))


def test_rotate_staging_writes_only_the_staging_file(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.stage("shop", manifest("shop"))
    assert box.run("ensure", "shop", "--staging") == 0
    prod = env_files.read(box.paths, "shop", False)
    assert box.run("rotate", "shop", "--staging") == 0
    assert env_files.read(box.paths, "shop", False) == prod
    stage = env_files.read(box.paths, "shop", True)
    assert stage["OIDC_APP_ORIGIN"] == "https://staging.shop.example.com"
    assert stage["OIDC_CLIENT_SECRET"] != prod["OIDC_CLIENT_SECRET"]


def test_invite_and_member_changes(box, capsys):
    box.deploy("shop", manifest("shop"))
    capsys.readouterr()
    assert box.run("invite", "shop", "--role", "admin", "--realm-admin", "--ttl", "3600") == 0
    inv = _json(capsys)
    assert set(inv) == {"invite_id", "url", "expires_at"} and "#nbmiv_" in inv["url"]
    uid = box.fake.add_user("shop", roles=["member"])
    box.fake.add_user("shop", roles=["admin"], realm_admin=True)
    assert box.run("disable", "shop", uid) == 0
    assert set(_json(capsys)) == {"state", "sessions_ended", "families_revoked", "invites_voided"}
    assert box.run("enable", "shop", uid) == 0
    assert _json(capsys)["state"] == "active"
    assert box.run("reinvite", "shop", uid, "--ttl", "600") == 0
    assert set(_json(capsys)) == {"invite_id", "url", "expires_at", "passkeys_removed", "sessions_ended",
                                  "families_revoked"}


def test_member_list_and_invite_link_never_reach_logs_or_audit(box, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    box.deploy("shop", manifest("shop"))
    box.fake.add_user("shop", roles=["member"], name="Unique Person Name")
    assert box.run("members", "shop") == 0
    assert box.run("invite", "shop") == 0
    out = capsys.readouterr().out
    assert "Unique Person Name" in out and "#nbmiv_" in out
    url = json.loads(out.splitlines()[-1])["url"]
    logged = caplog.text + box.paths.audit_log.read_text() + "".join(
        p.read_text(errors="replace") for p in box.paths.logs.rglob("*") if p.is_file())
    assert "Unique Person Name" not in logged and url not in logged and "nbmiv_" not in logged


def test_transport_and_busy_exit_codes(box, capsys, tmp_path):
    rc = helper.main(["realms"], paths=box.paths,
                     idp_factory=lambda: AdminClient(UnixSocketTransport(str(tmp_path / "none.sock"))))
    assert rc == 69 and "Can't reach the identity service" in capsys.readouterr().err
    box.deploy("shop", manifest("shop"))
    box.fake.corrupt["realm.list"] = lambda r: {"realms": "nope"}
    assert box.run("realms") == 69
    from boxmunge.identity import provision
    from boxmunge.lock_file import root_lock
    provision.LOCK_WAIT_SECONDS = 0
    try:
        with root_lock(box.paths, box.paths.upgrade_root / "identity-realm-shop.lock"):
            assert box.run("rotate", "shop") == 75
    finally:
        provision.LOCK_WAIT_SECONDS = 15


# ---- root verbs ----------------------------------------------------------------------------

def test_retire_needs_the_typed_name(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    no = helper.main(["retire", "shop"], paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                     ask=lambda prompt: "shopp")
    assert no == 65 and "shop" in box.fake.realms
    yes = helper.main(["retire", "shop"], paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                      ask=lambda prompt: "shop")
    assert yes == 0 and "shop" in box.fake.tombstones
    entry = realms.load(box.paths)["realms"]["shop"]
    assert entry["state"] == "retired" and entry["members"] == {}
    assert env_files.read(box.paths, "blog", False) is None and env_files.read(box.paths, "shop", False) is None
    capsys.readouterr()
    assert box.run("ensure", "blog") == 65
    assert "retired" in capsys.readouterr().err
    box.write("blog", manifest("blog", identity=False))
    assert box.run("ensure", "blog") == 0


def test_retire_refuses_yes_flags(box):
    assert box.run("retire", "shop", "--yes") == 64


def test_offbox_adopt_is_the_owners_and_refuses_without_an_off_box_destination(box, monkeypatch, capsys):
    assert box.run("offbox-adopt", "shop", "--yes") == 64
    monkeypatch.setenv("SUDO_USER", "deploy")
    assert box.run("offbox-adopt", "shop") == 64
    monkeypatch.delenv("SUDO_USER")
    box.paths.config_file.write_text("hostname: box.example.com\n")
    capsys.readouterr()
    rc = helper.main(["offbox-adopt", "shop"], paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                     ask=lambda prompt: "shop")
    assert rc == 65 and "No off-box destination is configured" in capsys.readouterr().err


def test_prune_purges_disabled_roles_and_keeps_agreement(box, capsys):
    box.deploy("shop", manifest("shop", roles=("admin", "member", "editor")))
    box.deploy("shop", manifest("shop", roles=("admin", "member")), ref="r2")
    capsys.readouterr()
    assert box.run("prune", "shop") == 0
    assert "Role editor purged" in capsys.readouterr().out
    assert "editor" not in box.fake.realms["shop"].roles
    assert box.run("ensure", "shop") == 0


# ---- the name hint on stdin, the gate probe verb, a realm that isn't ready -----------

def test_wrapper_keeps_stdin_for_invite_and_refuses_probe_for_deploy(stubbed):
    result = _run(stubbed, ["invite", "shop", "--name-hint-stdin"], stdin="Sam\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1] == "stdin=Sam"
    refused = _run(stubbed, ["probe"])
    assert refused.returncode == 64 and "owner's step" in refused.stderr and " probe" in refused.stderr
    assert _run(stubbed, ["probe", "x"], sudo_user="admin").returncode == 64
    ran = _run(stubbed, ["probe"], sudo_user="admin")
    assert ran.returncode == 0 and ran.stdout.splitlines() == [
        "args=-I -m boxmunge.commands.identity_ensure probe", "stdin="]


def test_invite_name_hint_comes_from_stdin_never_argv(box, monkeypatch, capsys):
    import io
    box.deploy("shop", manifest("shop"))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO("Zoë Smith\n".encode())))
    assert box.run("invite", "shop", "--name-hint-stdin") == 0
    assert [a for op, a in box.fake.calls if op == "invite.create"][-1]["name_hint"] == "Zoë Smith"
    capsys.readouterr()
    assert box.run("invite", "shop", "--name-hint", "Sam") == 64           # argv form is gone
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"x" * 65 + b"\n")))
    assert box.run("invite", "shop", "--name-hint-stdin") == 64
    assert "1 to 64 characters" in capsys.readouterr().err


def test_probe_verb_runs_the_probe_and_is_the_owners(box, monkeypatch, capsys):
    from boxmunge.identity import gate_probe_cmd
    from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
    monkeypatch.setattr(gate_probe_cmd, "run", lambda paths: ["Gate probe passed for Caddy x."])
    assert box.run("probe") == 0
    assert capsys.readouterr().out == "Gate probe passed for Caddy x.\n"

    def fails(paths):
        raise HelperError(EXIT_REFUSED, "The gate probe failed: gate module not installed.", "Install it.")
    monkeypatch.setattr(gate_probe_cmd, "run", fails)
    assert box.run("probe") == 65
    monkeypatch.setenv("SUDO_USER", "deploy")
    assert box.run("probe") == 64
    assert "boxmunge-identity probe" in capsys.readouterr().err


def test_status_of_a_realm_that_is_not_ready_reports_no_client(box, capsys):
    from boxmunge.identity import helper_views
    from boxmunge.identity.helper_args import Request
    box.deploy("shop", manifest("shop"))

    class NotReady:
        def call(self, op, args):
            return {"realm": "shop", "auth_host": "auth.example.com", "issuer": "https://auth.example.com/r/shop",
                    "state": "store_too_new", "revision": None, "clients": None, "brand": None}
    out = helper_views.status(box.paths, NotReady(), Request("status", project="shop"))
    assert out["client"] is None and out["staging_client"] is None and out["state"] == "store_too_new"


def test_every_run_recreates_the_auth_host_list(box, monkeypatch):
    """A crash between realms.json and the list, or realms.json restored
    alone, must not leave deploy's reserved-host check blind."""
    from boxmunge.identity import auth_host_list, gate_probe_cmd
    box.deploy("shop", manifest("shop"))
    listed = auth_host_list.path(box.paths)
    expected = auth_host_list.read(box.paths)
    assert expected
    listed.unlink()
    monkeypatch.setattr(gate_probe_cmd, "run", lambda paths: [])
    assert box.run("probe") == 0
    assert auth_host_list.read(box.paths) == expected


@pytest.mark.parametrize("args", [["reconcile", "shop"], ["retire", "shop"], ["prune", "shop"],
                                  ["offbox-adopt", "shop"], ["restore", "shop"], ["brand-clear", "shop"],
                                  ["keys-rotate", "shop"], ["keys-rotate", "shop", "--retire-previous-now"],
                                  ["journal-quota", "shop", "2048"], ["retry-start-up"]])
def test_every_root_only_verb_is_refused_for_deploy(wrapper, args):
    result = _run(wrapper, args)
    assert result.returncode == 64 and result.stdout == "" and "owner's step" in result.stderr


def test_deploy_refusal_names_a_command_the_cli_accepts(wrapper):
    assert "identity brand clear <realm>" in _run(wrapper, ["brand-clear", "shop"]).stderr
    assert "identity keys-rotate <realm>" in _run(wrapper, ["keys-rotate", "shop"]).stderr
    assert "identity journal-quota <realm> <MiB>" in _run(wrapper, ["journal-quota", "shop", "2048"]).stderr
    assert "run: sudo boxmunge-server identity retry-start-up" in _run(wrapper, ["retry-start-up"]).stderr


@pytest.mark.parametrize("args", [["shop"], ["shop", "2g"], ["shop", "-5"], ["shop", ""], ["shop", "64", "x"]])
def test_journal_quota_needs_a_realm_and_a_number(stubbed, args):
    result = _run(stubbed, ["journal-quota", *args], sudo_user=None)
    assert result.returncode == 64 and "usage: journal-quota <realm> <MiB>" in result.stderr


@pytest.mark.parametrize("args", [["keys-rotate", "shop"], ["keys-rotate", "shop", "--retire-previous-now"], ["restore", "shop"],
                                  ["brand-clear", "shop"], ["journal-quota", "shop", "2048"], ["retry-start-up"]])
def test_root_only_verbs_reach_the_helper_for_the_supervisor(stubbed, args):
    result = _run(stubbed, args, sudo_user=None)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[0] == "args=-I -m boxmunge.commands.identity_ensure " + " ".join(args)
