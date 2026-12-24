# SPDX-License-Identifier: Apache-2.0
"""The access command: who may use which verb, what it sends to root, and what it prints."""
from __future__ import annotations

import dataclasses
import json
import re
from types import SimpleNamespace

import pytest

from boxmunge import access_client, mcp_server, mcp_tools
from boxmunge.access import approving, asking, presets, repair, request_kinds, requests, schema, session, store
from boxmunge.commands import access_cmd, access_helper_cmd
from boxmunge.commands.usage_access import ACCESS_USAGE
from tests.access_helpers import (
    AGENT,
    AGENT_GRANT,
    AGENT_KEY,
    OWNER_KEY,
    T,
    credential_row,
    make_document,
    make_id,
    make_key,
    put_access,
)
from tests.access_p5_helpers import agent, audit_lines, make_box, written_keys

KEY = make_key(7).line
BLOG = {"project": "blog", "preset": "observe", "expires_at": None}
SECOND, SECOND_KEY = make_id("pr", 5), make_id("cr", 3)


def two_keys():
    """The usual access file, and a second project key on the same project."""
    document = make_document()
    document["principals"][SECOND] = document["principals"][AGENT] | {"label": "second agent"}
    document["credentials"][SECOND_KEY] = credential_row(SECOND, 3)
    (grant,) = [row for row in document["grants"] if row["id"] == AGENT_GRANT]
    document["grants"].append(grant | {"id": make_id("gr", 4), "principal": SECOND})
    return document


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    """A box where `box.key` is the calling key (None: the supervisor), and sudo reaches the real helper."""
    make_box(paths)
    paths.key, paths.sudo, paths.sent = OWNER_KEY, [], []
    paths.keys = written_keys(monkeypatch)
    monkeypatch.setattr("boxmunge.notify.notify", lambda p, title, body, **k: paths.sent.append((title, body)))

    def resolve(where, environ, now, **options):
        """The real lookup, for a session that `box.key` opened."""
        held = store.load_view(where).access.credentials.get(paths.key)
        opened = tmp_path / "auth"
        opened.write_text(f"publickey {held.public_key if held else make_key(9).line}\n")
        return session.resolve_session(where, {session.AUTH_VARIABLE: str(opened)}, now, **options)
    monkeypatch.setattr("boxmunge.access.caller.resolve_session", resolve)

    def sudo(argv, **options):
        paths.sudo.append(argv)
        assert argv[:3] == ["sudo", "-n", str(paths.bin / "boxmunge-access")] and len(argv) == 6
        try:
            answer = json.dumps(access_helper_cmd.run(paths, *argv[3:]))
        except ValueError as exc:
            return SimpleNamespace(returncode=1, stdout="", stderr=f"noise\nERROR: {exc}\n")
        return SimpleNamespace(returncode=0, stdout=answer, stderr="")
    monkeypatch.setattr(access_client.subprocess, "run", sudo)
    for name in ("boxmunge.access.caller", "boxmunge.access.session", "boxmunge.commands.access_verify_cmd",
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


@pytest.mark.parametrize("ended", ["expired", "revoked"])
def test_whoami_says_when_a_key_has_no_project_in_force(box, capsys, ended):
    document = make_document()
    document["grants"][0]["expires_at"] = T if ended == "expired" else None
    put_access(box, document, *([{"kind": "grant", "id": AGENT_GRANT}] if ended == "revoked" else []))
    box.key = AGENT_KEY
    assert json.loads(run(capsys, "whoami", "--json"))["projects"] == []
    said = run(capsys, "whoami")
    assert "  projects: none in force\n" in said and "project shop" not in said
    box.key = OWNER_KEY
    said = run(capsys, "whoami")
    assert "  projects: all\n" in said and "  projects: none in force\n" in said


def test_whoami_says_what_a_project_keys_access_covers_and_no_ones_notices(box, capsys, monkeypatch):
    monkeypatch.setattr(schema.AccessFile, "notices", property(lambda self: (
        f"grants: x of {AGENT_KEY} is kept but not in force\x1b[2J", "credentials: cr_other is kept but not in force")))
    box.key = AGENT_KEY
    said = run(capsys, "whoami")
    assert f"What maintain allows. {request_kinds.NOT_EVERY_COMMAND}" in said and "What observe allows" not in said
    assert all(f"  {name}: {words}\n" in said for name, words in request_kinds.preset_words("maintain"))
    assert "rehearse it" in said and "schedule" not in said
    assert "It cannot run a host hook" in said and "the box's audit log records who" in said
    assert "is kept but not in force\\x1b[2J" in said and "\x1b" not in said and "cr_other" not in said
    assert len(json.loads(run(capsys, "whoami", "--json"))["notices"]) == 1
    box.key = OWNER_KEY
    said = run(capsys, "whoami")
    assert "cr_other" in said and "It cannot run a host hook" not in said


@pytest.mark.parametrize("given, change", [
    ({"change": "project", "name": "blog", "observe": True},
     {"change": "project", "values": {"project": "blog", "preset": "observe", "expires_at": None}}),
    ({"change": "key", "name": "blog", "label": "ci two", "public_key": KEY, "observe": False},
     {"change": "key", "values": {"project": "blog", "preset": "maintain", "expires_at": None, "label": "ci two",
                                  "public_key": KEY}}),
    ({"change": "plugin", "name": "starter", "on_project": "shop", "level": "operate"},
     {"change": "plugin", "values": {"plugin": "starter", "project": "shop", "level": "operate"}})])
def test_the_mcp_tool_asks_root_what_the_command_does(box, monkeypatch, given, change):
    """The session says whose request it is; no argument does."""
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: box)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: box)
    put_access(box)
    box.audit_log.touch()
    box.key = AGENT_KEY
    result = mcp_server.call_tool("access_request", given)
    assert result["success"], result
    (argv,) = box.sudo
    assert argv[3:5] == ["request", AGENT_KEY] and json.loads(argv[5]) == change
    assert mcp_server.call_tool("access_requests", {})["data"]["requests"][0]["id"] == result["data"]["id"]
    assert mcp_server.call_tool("access_whoami", {})["data"]["key"] == AGENT_KEY


@pytest.mark.parametrize("given, why", [
    ({"change": "box", "name": "x"}, "change is one of"), ({"change": "key", "name": "blog"}, "needs --label"),
    ({"change": "project", "name": "blog", "level": "operate"}, "does not take --level"),
    ({"change": "project", "name": "blog", "expires": "soon"}, "--expires takes"),
    ({"change": "plugin", "name": "starter", "on_project": "shop", "level": "all"}, "The level must be one of"),
    ({"change": "project", "name": "blog", "credential": OWNER_KEY}, "unknown argument")])
def test_the_mcp_tool_refuses_what_the_command_would(box, monkeypatch, given, why):
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: box)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: box)
    box.audit_log.touch()
    box.key = AGENT_KEY
    result = mcp_server.call_tool("access_request", given)
    assert not result["success"] and why in "\n".join(result["messages"]) and box.sudo == []


def test_an_unknown_key_is_told_a_verb_that_exists(box, capsys):
    box.key = "unknown"
    said = run(capsys, "whoami", code=1)
    assert "The owner can add it with: access add" in said and "add" in access_cmd.VERBS


@pytest.mark.parametrize("args, change", [
    (("project", "blog", "--observe"), "blog"),
    (("key", "blog", "--label", "ci two", "--public-key", KEY, "--expires", "30d"), "ci two"),
    (("plugin", "starter", "--project", "shop", "--level", "operate"), "starter")])
def test_any_key_asks_and_sees_only_its_own_requests(box, capsys, monkeypatch, args, change):
    """Two project keys on the same project ask for the same thing, and so does the owner, who needs no project."""
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"starter"})
    put_access(box, two_keys())
    before, asked = box.access_file.read_bytes(), {}
    for box.key in (AGENT_KEY, SECOND_KEY, *([] if args[0] == "project" else [OWNER_KEY])):
        assert box.key == OWNER_KEY or "There are no requests." in run(capsys, "requests")
        asked[box.key] = re.match(r"Request (rq_\w{26}): ", run(capsys, "request", *args)).group(1)
    for box.key, seen in ((AGENT_KEY, {asked[AGENT_KEY]}), (SECOND_KEY, {asked[SECOND_KEY]}),
                          (OWNER_KEY, set(asked.values()))):
        assert {row["id"] for row in json.loads(run(capsys, "requests", "--json"))} == seen
        said = run(capsys, "requests")
        assert change in said and {id for id in asked.values() if id in said} == seen
    assert box.access_file.read_bytes() == before


@pytest.mark.parametrize("way", ["tool", "command"])
@pytest.mark.parametrize("change, options", [
    ("project", {"observe": True}), ("key", {"label": "ci two", "public_key": KEY}),
    ("plugin", {"level": "operate"})])
def test_the_answer_does_not_say_whether_a_project_exists(box, capsys, monkeypatch, way, change, options):
    """A project key names a project it does not hold: one that is on the box, then one that is not."""
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"starter"})
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: box)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: box)
    box.key, found = AGENT_KEY, []
    for name in ("blog", "nosuch"):
        assert (name in store.load_view(box).access.projects) is (name == "blog")
        target = {"name": "starter", "on_project": name} if change == "plugin" else {"name": name}
        if way == "tool":
            answer = mcp_server.call_tool("access_request", {"change": change, **target, **options})
            assert answer["success"], answer
        else:
            words = [change, target["name"], *(["--project", name] if change == "plugin" else [])]
            for option, value in options.items():
                words += [f"--{option.replace('_', '-')}", *([] if value is True else [value])]
            answer = run(capsys, "request", *words)
        (row,) = requests.listing(box, store.now())
        assert name in str(row.params)
        text = json.dumps([answer, dataclasses.asdict(row), box.sent])
        text = re.sub(r"\d{4}-\d\d-\d\d[T ][\d:.]+(Z|\+00:00)?", "TIME", text.replace(row.id, "ID"))
        found.append(re.sub(rf"\b{name}\b", "NAME", text))
        box.access_requests.unlink()               # each is the first request
        box.sent.clear()
    assert found[0] == found[1]


@pytest.mark.parametrize("args", [
    (), ("nothing",), ("request",), ("request", "box", "x"), ("request", "project"), ("request", "key", "blog"),
    ("request", "project", "blog", "--label", "x"), ("request", "plugin", "starter", "--project", "shop"),
    ("request", "project", "blog", "--yes"), ("add",), ("add", "blog"), ("add", "blog", "--new"), ("revoke",),
    ("approve",), ("approve", "rq_x", "--yes"), ("verify", "--yes"), ("verify", "--repair", "--yes"),
    ("import-keys", "x"), ("render", "x"), ("list",)])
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
    (label,) = [line for line in capsys.readouterr().out.splitlines() if '"ok' in line]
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
        if named := re.search(r"boxmunge access ([a-z-]+)", line):
            verb = named.group(1)
        heads.setdefault(verb, set()).update(re.findall(r"--[a-z-]+", line))
    assert set(heads) == set(access_cmd.VERBS)
    for form in ("whoami", "request", "requests"):
        assert heads[form] == presets.FLAGS[f"access {form}"].allowed
    assert approving.APPROVE_COMMAND == "sudo boxmunge-server access approve"
