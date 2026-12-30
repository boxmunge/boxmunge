# SPDX-License-Identifier: Apache-2.0
"""The deploy-side identity client: argv, exit-code kinds, pass-through and refusals."""
import subprocess
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from boxmunge import identity_client as client
from boxmunge.identity_client import IdentityHelperError
from boxmunge.paths import BoxPaths
from boxmunge.release_target import DeployRefused
from tests.identity.test_reconcile import manifest

USER = "01hzzzzzzzzzzzzzzzzzzzzzzz"


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(tmp_path)
    p.project_dir("shop").mkdir(parents=True)
    p.project_manifest("shop").write_text(yaml.safe_dump(manifest("shop")))
    return p


class Recorder:
    def __init__(self, monkeypatch, rc=0, stdout=b"", stderr=b"", exc=None):
        self.calls = []
        self.rc, self.stdout, self.stderr, self.exc = rc, stdout, stderr, exc
        monkeypatch.setattr(client.subprocess, "run", self)

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.exc:
            raise self.exc
        return subprocess.CompletedProcess(argv, self.rc, self.stdout, self.stderr)


@pytest.fixture(autouse=True)
def no_gates(monkeypatch):
    gate = types.ModuleType("boxmunge.identity.gate_probe")
    gate.deploy_blocked = lambda paths: None
    monkeypatch.setitem(sys.modules, "boxmunge.identity.gate_probe", gate)
    monkeypatch.setattr("boxmunge.identity.gate_probe", gate, raising=False)
    monkeypatch.setattr(client, "probation_refusal", lambda paths: None)
    return gate


@pytest.mark.parametrize("verb, args, argv", [
    ("realms", {}, ["realms"]),
    ("status", {"project": "shop"}, ["status", "shop"]),
    ("rotate", {"project": "shop", "staging": True, "revoke_previous": False, "revoke_sessions": True},
     ["rotate", "shop", "--staging", "--revoke-sessions"]),
    ("invite", {"realm": "shop", "roles": ["admin", "member"], "realm_admin": True, "ttl_seconds": 600,
                "name_hint": "Sam Smith"},
     ["invite", "shop", "--role", "admin", "--role", "member", "--realm-admin", "--ttl", "600",
      "--name-hint-stdin"]),
    ("invite", {"realm": "shop", "roles": [], "realm_admin": False}, ["invite", "shop"]),
    ("members", {"realm": "shop"}, ["members", "shop"]),
    ("disable", {"realm": "shop", "user_id": USER}, ["disable", "shop", USER]),
    ("enable", {"realm": "shop", "user_id": USER}, ["enable", "shop", USER]),
    ("reinvite", {"realm": "shop", "user_id": USER, "ttl_seconds": 7200}, ["reinvite", "shop", USER, "--ttl", "7200"]),
])
def test_call_builds_argv_and_parses_one_json_line(paths, monkeypatch, verb, args, argv):
    answer = {"realms": b'{"realms": []}\n',
              "status": b'{"realm": "shop", "state": "ready", "revision": 1}\n'}.get(verb, b'{"ok": 1}\n')
    rec = Recorder(monkeypatch, stdout=answer)
    monkeypatch.setattr(client.os, "geteuid", lambda: 1000)
    assert client.call(paths, verb, args) == __import__("json").loads(answer)
    command, kw = rec.calls[0]
    assert command == ["sudo", "-n", str(paths.bin / "boxmunge-identity"), *argv]
    assert kw["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    assert kw["timeout"] == 60
    if "name_hint" in args:   # personal data: on stdin, never argv
        assert kw["input"] == b"Sam Smith\n" and "stdin" not in kw
        assert all("Sam" not in a for a in command)
    else:
        assert kw["stdin"] == subprocess.DEVNULL


def test_no_sudo_as_root(paths, monkeypatch):
    rec = Recorder(monkeypatch, stdout=b'{"realms": []}\n')
    monkeypatch.setattr(client.os, "geteuid", lambda: 0)
    client.call(paths, "realms", {})
    assert rec.calls[0][0][0] == str(paths.bin / "boxmunge-identity")


@pytest.mark.parametrize("rc, kind", [(65, "refused"), (66, "missing"), (69, "transport"), (75, "transport"),
                                      (64, "transport"), (1, "transport")])
def test_exit_codes_map_to_kinds(paths, monkeypatch, rc, kind):
    Recorder(monkeypatch, rc=rc, stderr=b"Realm shop is busy. Fix: Retry in a minute.\n")
    with pytest.raises(IdentityHelperError) as caught:
        client.call(paths, "realms", {})
    err = caught.value
    assert err.kind == kind and err.message == "Realm shop is busy." and err.fix == "Retry in a minute."
    assert str(err) == "Realm shop is busy. Fix: Retry in a minute."


@pytest.mark.parametrize("exc, rc, stderr, text", [
    (FileNotFoundError("sudo"), 0, b"", "helper is missing"),
    (subprocess.TimeoutExpired("x", 60), 0, b"", "within 60 seconds"),
    (PermissionError(13, "Permission denied"), 0, b"", "couldn't be run"),
    (None, 127, b"sudo: /opt/boxmunge/bin/boxmunge-identity: command not found\n", "helper is missing"),
])
def test_transport_failures(paths, monkeypatch, exc, rc, stderr, text):
    Recorder(monkeypatch, rc=rc, stderr=stderr, exc=exc)
    with pytest.raises(IdentityHelperError, match=text) as caught:
        client.call(paths, "realms", {})
    assert caught.value.kind == "transport"


@pytest.mark.parametrize("stdout", [b"", b"not json\n", b'{"a": 1}\n{"b": 2}\n', b"[1]\n", b'{"a": 1}'])
def test_malformed_json_is_transport(paths, monkeypatch, stdout):
    Recorder(monkeypatch, stdout=stdout)
    with pytest.raises(IdentityHelperError) as caught:
        client.call(paths, "status", {"project": "shop"})
    assert caught.value.kind == "transport"


def test_unknown_verb_and_bad_flag_are_programming_errors(paths):
    with pytest.raises(ValueError):
        client.call(paths, "retire", {"realm": "shop"})
    with pytest.raises(ValueError):
        client.call(paths, "rotate", {"project": "shop", "staging": "yes"})


def test_call_never_logs_stdout(paths, monkeypatch, caplog, capsys):
    Recorder(monkeypatch, stdout=b'{"members": [{"display_name": "Unique Person"}]}\n')
    client.call(paths, "members", {"realm": "shop"})
    assert "Unique Person" not in caplog.text + capsys.readouterr().out


def test_ensure_passes_lines_through_and_refusal_becomes_deploy_refused(paths, monkeypatch, capsys):
    rec = Recorder(monkeypatch, stdout=b"Realm shop at https://auth.example.com/r/shop.\n")
    client.ensure(paths, "shop", staging=False)
    assert rec.calls[0][0][-2:] == ["ensure", "shop"]
    assert "  Realm shop at" in capsys.readouterr().out
    Recorder(monkeypatch, rc=65, stderr=b"Realm shop already has member projects blog. Fix: Write realm.\n")
    with pytest.raises(DeployRefused, match="already has member projects blog"):
        client.ensure(paths, "shop", staging=False)


def test_ensure_staging_flag(paths, monkeypatch):
    from boxmunge.staged_release import release_dir, slot_dir
    release_dir(slot_dir(paths, "shop")).mkdir(parents=True)
    (release_dir(slot_dir(paths, "shop")) / "manifest.yml").write_text(yaml.safe_dump(manifest("shop")))
    rec = Recorder(monkeypatch)
    client.ensure(paths, "shop", staging=True)
    assert rec.calls[0][0][-3:] == ["ensure", "shop", "--staging"]


def test_the_gate_probe_is_root_s_check_so_the_first_identity_deploy_reaches_the_helper(paths, monkeypatch, no_gates):
    """Rehearsal 5a: refusing here, before the helper had started the identity
    service and run the probe, stopped every first identity deploy. The helper
    probes and refuses (test_first_identity_deploy.py); its refusal comes back."""
    no_gates.deploy_blocked = lambda p: pytest.fail("the deploy side read the probe record")
    rec = Recorder(monkeypatch, rc=65, stderr=b"Identity deploys are stopped: the gate probe failed on Caddy "
                                                b"sha256:abc. Fix: put the previous Caddy back.\n")
    with pytest.raises(DeployRefused, match="gate probe failed on Caddy sha256:abc. Fix: put the previous"):
        client.ensure(paths, "shop", staging=False)
    assert rec.calls[0][0][-2:] == ["ensure", "shop"]


def _probation(paths, previous_slot="a"):
    paths.probation.parent.mkdir(parents=True, exist_ok=True)
    expires = datetime(2030, 1, 2, 3, 4, tzinfo=timezone.utc)
    paths.probation.write_text(f'{{"version": "0.14.0", "started_at": "{(expires - timedelta(hours=6)).isoformat()}", '
                               f'"expires_at": "{expires.isoformat()}", "previous_slot": "{previous_slot}"}}')


@pytest.mark.parametrize("version, refused", [("boxmunge 0.13.2\n", True), ("boxmunge 0.13.4\n", False),
                                              ("boxmunge 0.14.0\n", False), (None, True)])
def test_probation_refusal(paths, monkeypatch, version, refused):
    monkeypatch.undo()
    _probation(paths)
    Recorder(monkeypatch, rc=0 if version else 1, stdout=(version or "").encode())
    got = client.probation_refusal(paths)
    if refused:
        assert got == "Managed identity can be deployed once this upgrade leaves probation (2030-01-02 03:04 UTC)."
    else:
        assert got is None


def test_no_probation_no_refusal(paths, monkeypatch):
    monkeypatch.undo()
    assert client.probation_refusal(paths) is None


def test_probation_refusal_stops_ensure(paths, monkeypatch):
    monkeypatch.setattr(client, "probation_refusal", lambda p: "Managed identity can be deployed once this "
                        "upgrade leaves probation (2030-01-02 03:04 UTC).")
    rec = Recorder(monkeypatch)
    with pytest.raises(DeployRefused, match="leaves probation"):
        client.ensure(paths, "shop", staging=False)
    assert rec.calls == []


def test_commit_revert_raise_helper_errors(paths, monkeypatch, capsys):
    rec = Recorder(monkeypatch, stdout=b"shop left realm shop.\n")
    client.commit(paths, "shop")
    client.revert(paths, "shop")
    client.revert(paths, "shop", staging=True)
    assert capsys.readouterr().out.count("left realm") == 3
    assert [argv[-2:] for argv, _ in rec.calls] == [["commit", "shop"], ["revert", "shop"], ["shop", "--staging"]]
    Recorder(monkeypatch, rc=69, stderr=b"Can't reach it. Fix: Start it.\n")
    with pytest.raises(IdentityHelperError) as caught:
        client.commit(paths, "shop")
    assert caught.value.kind == "transport"


def test_leave_refusal_is_deploy_refused(paths, monkeypatch):
    Recorder(monkeypatch, rc=65, stderr=b"shop is the last project in realm shop. Fix: Run retire.\n")
    with pytest.raises(DeployRefused, match="last project"):
        client.leave(paths, "shop")


@pytest.mark.parametrize("stdout, realm", [(b'{"realm":null}\n', None), (b'{"realm":"shop"}\n', "shop")])
def test_membership(paths, monkeypatch, stdout, realm):
    Recorder(monkeypatch, stdout=stdout)
    assert client.membership(paths, "shop") == realm


def test_membership_malformed_is_transport(paths, monkeypatch):
    Recorder(monkeypatch, stdout=b'{"realm": 3}\n')
    with pytest.raises(IdentityHelperError) as caught:
        client.membership(paths, "shop")
    assert caught.value.kind == "transport"


def test_kind_is_checked():
    with pytest.raises(ValueError):
        IdentityHelperError("odd", "m", "f")
