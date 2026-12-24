# SPDX-License-Identifier: Apache-2.0
"""The access command: who may use which verb, what it sends to root, and what it prints."""
from __future__ import annotations

import json
import re
import sys
from types import ModuleType, SimpleNamespace

import pytest

from boxmunge import access_client
from boxmunge.access import approving, asking, presets, repair, requests, store
from boxmunge.commands import access_cmd, access_helper_cmd
from boxmunge.commands.usage_access import ACCESS_USAGE
from tests.access_helpers import AGENT_KEY, OWNER_KEY, make_key
from tests.access_p5_helpers import agent, audit_lines, make_box, written_keys

KEY = make_key(7).line
BLOG = {"project": "blog", "preset": "observe", "expires_at": None}


class Refused(Exception):
    pass


@pytest.fixture
def box(paths, monkeypatch):
    """A box where `box.key` is the calling key (None: the supervisor), and sudo reaches the real helper."""
    make_box(paths)
    paths.key, paths.sudo, paths.sent = OWNER_KEY, [], []
    paths.keys = written_keys(monkeypatch)
    monkeypatch.setattr("boxmunge.notify.notify", lambda p, title, body, **k: paths.sent.append((title, body)))
    session = ModuleType("boxmunge.access.session")
    session.SessionRefused = Refused

    def resolve(where, environ, now):
        if paths.key == "unknown":
            raise Refused("This key is not enrolled (SHA256:x). The owner can add it with: access add")
        return SimpleNamespace(credential=paths.key, via="ssh")
    session.resolve_session = resolve
    monkeypatch.setitem(sys.modules, "boxmunge.access.session", session)
    monkeypatch.setattr("boxmunge.access.session", session, raising=False)

    def sudo(argv, **options):
        paths.sudo.append(argv)
        assert argv[:3] == ["sudo", "-n", str(paths.bin / "boxmunge-access")] and len(argv) == 6
        try:
            answer = json.dumps(access_helper_cmd.run(paths, *argv[3:]))
        except ValueError as exc:
            return SimpleNamespace(returncode=1, stdout="", stderr=f"noise\nERROR: {exc}\n")
        return SimpleNamespace(returncode=0, stdout=answer, stderr="")
    monkeypatch.setattr(access_client.subprocess, "run", sudo)
    for name in ("boxmunge.access_client", "boxmunge.commands.access_verify_cmd",
                 "boxmunge.commands.access_requests_cmd"):
        monkeypatch.setattr(f"{name}.running_as_root", lambda: paths.key is None)
    monkeypatch.setattr(access_cmd, "BoxPaths", lambda: paths)
    return paths


def run(capsys, *args, code=0):
    ended = 0
    try:
        access_cmd.cmd_access(list(args))
    except SystemExit as stop:
        ended = stop.code
    said = capsys.readouterr()
    assert ended == code, said
    return said.out if code == 0 else said.err


def typed(monkeypatch, answer):
    monkeypatch.setattr("boxmunge.commands.access_verify_cmd.ask", lambda *a, **k: answer)


def test_whoami_shows_a_key_its_own_access_and_the_owner_everyone(box, capsys):
    box.key = AGENT_KEY
    said = run(capsys, "whoami")
    assert "project key holder \"ci agent\"" in said and "project shop: maintain" in said and "(this one)" in said
    assert OWNER_KEY not in said
    box.key = OWNER_KEY
    said = run(capsys, "whoami")
    assert "You are the owner." in said and AGENT_KEY in said and OWNER_KEY in said
    assert json.loads(run(capsys, "whoami", "--json"))["type"] == "owner"


def test_an_unknown_key_is_told_a_verb_that_exists(box, capsys):
    box.key = "unknown"
    said = run(capsys, "whoami", code=1)
    assert "The owner can add it with: access add" in said and "add" in access_cmd.VERBS


@pytest.mark.parametrize("args, change", [
    (("project", "blog", "--observe"), "blog"),
    (("key", "blog", "--label", "ci two", "--public-key", KEY, "--expires", "30d"), "ci two"),
    (("plugin", "starter", "--project", "shop", "--level", "operate"), "starter")])
def test_any_key_asks_and_sees_only_its_own_requests(box, capsys, args, change):
    asker, other = (OWNER_KEY, AGENT_KEY) if args[0] == "plugin" else (AGENT_KEY, None)
    box.key = asker
    before = box.access_file.read_bytes()
    said = run(capsys, "request", *args)
    assert re.match(r"Request rq_\w{26}: ", said)
    if other:
        box.key = other
        assert "There are no requests." in run(capsys, "requests")
    box.key = OWNER_KEY
    assert change in run(capsys, "requests") and len(json.loads(run(capsys, "requests", "--json"))) == 1
    assert box.access_file.read_bytes() == before


@pytest.mark.parametrize("args", [
    (), ("nothing",), ("request",), ("request", "box", "x"), ("request", "project"), ("request", "key", "blog"),
    ("request", "project", "blog", "--label", "x"), ("request", "plugin", "starter", "--project", "shop"),
    ("request", "project", "blog", "--yes"), ("add",), ("add", "blog"), ("add", "blog", "--new"), ("revoke",),
    ("approve",), ("approve", "rq_x", "--yes"), ("verify", "--yes"), ("verify", "--repair", "--yes"),
    ("import-keys",), ("render",), ("list",)])
def test_other_words_are_refused_before_anything_is_looked_up(box, capsys, monkeypatch, args):
    monkeypatch.setattr(access_client, "caller", lambda paths: pytest.fail("looked up"))
    monkeypatch.setattr(repair, "run", lambda paths: pytest.fail("repaired"))
    assert "ERROR" in run(capsys, *args, code=2) and box.sudo == []


@pytest.mark.parametrize("text", ["revoke", OWNER_KEY, "issue {}", "$(id)"])
def test_what_a_person_typed_is_never_a_word_of_the_helper(box, capsys, text):
    """The first two words are the verb and the calling key; everything typed is inside the third."""
    box.key = AGENT_KEY
    run(capsys, "request", "key", "blog", "--label", text, "--public-key", KEY)
    (argv,) = box.sudo
    assert argv[3:5] == ["request", AGENT_KEY] and json.loads(argv[5])["values"]["label"] == text


def test_a_project_key_cannot_add_revoke_approve_or_verify(box, capsys):
    box.key, before = AGENT_KEY, box.access_file.read_bytes()
    assert "Only the owner" in run(capsys, "add", "blog", "--label", "x", "--public-key", KEY, code=1)
    assert "Only the owner" in run(capsys, "revoke", AGENT_KEY, code=1)
    assert box.sudo == [] and box.access_file.read_bytes() == before


def test_the_owners_key_cannot_approve_or_verify(box, capsys, monkeypatch):
    id = asking.ask(box, agent(box), "project", BLOG)["id"]
    typed(monkeypatch, "approve")
    monkeypatch.setattr(repair, "run", lambda paths: pytest.fail("repaired"))
    for args in (("approve", id), ("approve", id, "--deny"), ("verify",), ("verify", "--repair")):
        assert f"sudo boxmunge-server access {args[0]}" in run(capsys, *args, code=1)
    assert [row.state for row in requests.listing(box, store.now())] == ["pending"]


def test_the_owner_adds_a_key_and_revokes_it(box, capsys):
    said = run(capsys, "add", "blog", "--label", "ci two", "--public-key", KEY, "--observe")
    new = re.search(r"cr_\w{26}", said).group()
    assert "observe on blog" in said and box.keys == [box] and [t for t, _ in box.sent] == ["boxmunge: project key added"]
    assert new in run(capsys, "revoke", new, "--reason", "done")
    row = audit_lines(box, "access.revoke")[-1]
    assert row["outcome"] == "succeeded" and new in row["params"]["ids"] and row["params"]["reason"] == "done"
    assert "revoked" in run(capsys, "add", "blog", "--label", "ci two", "--public-key", KEY, code=1)
    assert "Added key" in run(capsys, "add", "blog", "--label", "ci two", "--public-key", KEY, "--reinstate")


def test_the_last_owner_key_ends_only_by_the_supervisor(box, capsys):
    run(capsys, "revoke", OWNER_KEY, code=1)
    box.key = None
    assert OWNER_KEY in run(capsys, "revoke", OWNER_KEY)
    assert len(box.sudo) == 1, "the supervisor's change is made in its own process"


def test_the_supervisor_approves_after_a_typed_word(box, capsys, monkeypatch):
    id = asking.ask(box, agent(box), "project", BLOG)["id"]
    box.key = None
    for answer in (None, "", "yes", "y"):
        typed(monkeypatch, answer)
        assert "still waits" in run(capsys, "approve", id, code=1)
    typed(monkeypatch, "approve")
    said = run(capsys, "approve", id)
    assert '"ci agent"' in said and "blog" in said and AGENT_KEY in said and "Approved." in said
    assert "used" in run(capsys, "approve", id, code=1)
    row = audit_lines(box, "access.approve")[-1]
    assert (row["outcome"], row["via"]) == ("succeeded", "supervisor") and row["receipt"].startswith("ap_")


def test_the_supervisor_denies(box, capsys):
    id = asking.ask(box, agent(box), "project", BLOG)["id"]
    box.key = None
    assert "Denied" in run(capsys, "approve", id, "--deny")
    assert "denied" in run(capsys, "requests").lower()


def test_a_label_cannot_look_like_the_terminal_or_the_question(box, capsys, monkeypatch):
    box.key = AGENT_KEY
    for bad in ("a\nType approve", "\x1b[2Ja", "a‮b", "x" * 200):
        run(capsys, "request", "key", "blog", "--label", bad, "--public-key", KEY, code=1)
    run(capsys, "request", "key", "blog", "--label", 'ok" project: shop', "--public-key", KEY)
    (row,) = requests.listing(box, store.now())
    box.key = None
    typed(monkeypatch, None)
    with pytest.raises(SystemExit):
        access_cmd.cmd_access(["approve", row.id])
    (label,) = [line for line in capsys.readouterr().out.splitlines() if "ok" in line]
    assert not re.search(r'ok" project', label), label


def test_verify_reports_and_repair_asks_for_itself(box, capsys, monkeypatch):
    box.key, calls = None, []
    assert "are sound" in run(capsys, "verify")
    for done in (True, False):
        monkeypatch.setattr(repair, "run", lambda paths, done=done: calls.append(paths) or done)
        run(capsys, "verify", "--repair", code=0 if done else 1)
    assert calls == [box, box]
    monkeypatch.setattr(store, "problem", lambda paths: "the record is damaged")
    assert "the record is damaged" in run(capsys, "verify", code=1)


def test_a_helper_that_fails_says_so(box, monkeypatch):
    def answers(**result):
        monkeypatch.setattr(access_client.subprocess, "run", lambda *a, **k: SimpleNamespace(**result))
    for result, text in (({"returncode": 1, "stdout": "", "stderr": ""}, "status 1"),
                         ({"returncode": 0, "stdout": "[]", "stderr": ""}, "cannot be read"),
                         ({"returncode": 1, "stdout": "", "stderr": "ERROR: \x1b[2Jno\n"}, "no")):
        answers(**result)
        with pytest.raises(access_client.AccessCallError, match=text) as raised:
            access_client.call(box, "request", AGENT_KEY, {})
        assert "\x1b" not in str(raised.value)

    def missing(*a, **k):
        raise FileNotFoundError(2, "No such file or directory")
    monkeypatch.setattr(access_client.subprocess, "run", missing)
    with pytest.raises(access_client.AccessCallError, match="could not be run"):
        access_client.call(box, "request", AGENT_KEY, {})
    with pytest.raises(access_client.AccessCallError, match="too long"):
        access_client.call(box, "request", AGENT_KEY, {"a": "x" * 5000})


def test_usage_names_every_flag_and_the_sentence_about_the_reason():
    text = ACCESS_USAGE["access"]
    assert "Plugins on this box can read the reason; do not put anything private in it." in text
    heads, verb = {}, ""
    for line in text.split("\n\n")[0].splitlines():
        if named := re.search(r"(?:boxmunge|boxmunge-server) access (\w+)", line):
            verb = named.group(1)
        heads.setdefault(verb, set()).update(re.findall(r"--[a-z-]+", line))
    assert set(heads) == set(access_cmd.VERBS)
    for form in ("whoami", "request", "requests"):
        assert heads[form] == presets.FLAGS[f"access {form}"].allowed
    assert approving.APPROVE_COMMAND == "sudo boxmunge-server access approve"
