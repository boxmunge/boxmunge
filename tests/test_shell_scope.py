# SPDX-License-Identifier: Apache-2.0
"""The deploy shell with a project key: what runs, on which project, as whom."""
from __future__ import annotations

import importlib
import json
import os
import pkgutil
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import boxmunge.commands
from boxmunge import shell
from boxmunge.access import caller, command_scope
from boxmunge.access.command_scope import (
    ACTION, FILTERED, FORMS, OWNER as OWNERS, PROJECT, SESSION, ScopeRefused, classify,
)
from boxmunge.access.presets import CLASSES, FLAGS, UPLOAD
from boxmunge.commands import release_seam, scoped_views
from boxmunge.shell import ALLOWED_COMMANDS, OPERATOR_ONLY_COMMANDS, run_command
from boxmunge.release_pin import SESSION_VAR
from tests.access_helpers import AGENT, AGENT_GRANT, AGENT_KEY, make_document, make_key, open_with_key, put_access

# Commands no SSH session runs, the owner's included. FORMS has no row for them,
# so a project key is refused by its default.
ROOT_ONLY = {"auto-update", "bundle", "container-update", "hold", "install-txn", "project-forget", "retention",
             "retention-apply", "stash", "trust-ip", "unban",
             "upgrade-readiness"}
SECRET = "s3cret-v4lue"


@pytest.fixture
def ran(monkeypatch):
    """The commands the shell starts, none of which runs."""
    calls = []

    def run(argv, **options):
        env = options.get("env")
        calls.append(SimpleNamespace(argv=argv, env=env, sees=dict(os.environ) if env is None else env))
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr("boxmunge.shell.subprocess.run", run)
    return calls


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    """A box where key 2 may maintain "shop", and "blog" is someone else's."""
    monkeypatch.setattr("boxmunge.shell.BoxPaths", lambda: paths)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    monkeypatch.delenv("SSH_USER_AUTH", raising=False)
    paths.audit_log.touch()
    put_access(paths)
    open_with_key(monkeypatch, tmp_path, 2)
    return paths


def observe():
    document = make_document()
    document["grants"][0]["preset"] = "observe"
    return document


def refusal(capsys, command, *args):
    assert run_command(command, list(args)) != 0
    out = capsys.readouterr()
    assert out.out == ""
    return out.err


def audit(paths):
    file = paths.audit_log
    return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []


# --- the tables are complete -------------------------------------------------

@pytest.mark.guard
def test_every_command_of_the_deploy_shell_is_classified():
    commands = {form.split()[0] for form in FORMS}
    unlisted = (ALLOWED_COMMANDS | OPERATOR_ONLY_COMMANDS) - commands
    assert unlisted == ROOT_ONLY, "say whose each is, in access/command_scope.py FORMS"
    assert not ROOT_ONLY & ALLOWED_COMMANDS
    assert commands <= ALLOWED_COMMANDS | OPERATOR_ONLY_COMMANDS, "a form names no command"


@pytest.mark.guard
def test_the_presets_and_the_forms_agree():
    named = set().union(*(entry.commands for entry in CLASSES.values())) - {UPLOAD}
    assert named == {form for form, scope in FORMS.items() if scope.kind != OWNERS}
    for form, scope in FORMS.items():
        assert (scope.kind == SESSION) == (form in CLASSES["session"].commands), form
        if scope.kind != OWNERS:
            flags = FLAGS.get(form)
            assert scope.options <= (flags.allowed | flags.owner_only if flags else frozenset()), form


@pytest.mark.guard
def test_every_filtered_form_shows_only_the_keys_projects():
    filtered = {form for form, scope in FORMS.items() if scope.kind == FILTERED}
    assert filtered == set(scoped_views.VIEWS) | scoped_views.NARROWED
    assert not set(scoped_views.VIEWS) & scoped_views.NARROWED


class _Parsed(BaseException):
    """What a command declared to the shared parser, past any handler."""


# Forms that read their own arguments; their options take no separate value, or
# are read here by hand from the command.
OWN_PARSER = {"help", "agent-help", "version", "mcp-serve", "handshake", "validate", "security",
              "secrets list", "secrets get", "secrets set", "secrets unset"}


@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(form for form, scope in FORMS.items() if scope.kind != OWNERS and form not in OWN_PARSER))
def test_a_form_knows_which_of_its_options_take_a_value(form, monkeypatch, box):
    """An option's value taken for a project, or a project for a value, would
    check another name than the command acts on."""
    from boxmunge.cli import COMMANDS
    from boxmunge.commands import argv

    def declared(_command, _args, *, options=frozenset(), **_rest):
        raise _Parsed(set(options))

    for module in pkgutil.iter_modules(boxmunge.commands.__path__):
        importlib.import_module(f"boxmunge.commands.{module.name}")
    original = argv.parse_args
    for name, module in list(sys.modules.items()):
        if name.startswith("boxmunge") and getattr(module, "parse_args", None) is original:
            monkeypatch.setattr(module, "parse_args", declared)
    command, *verb = form.split()
    with pytest.raises(_Parsed) as caught:
        COMMANDS[command]([*verb, "shop"])
    taken = caught.value.args[0]
    if FORMS[form].kind == ACTION:
        return
    owners = FLAGS[form].owner_only if form in FLAGS else frozenset()
    assert taken - owners == FORMS[form].options - owners


# --- how a line is read ------------------------------------------------------

@pytest.mark.parametrize("line, form, project", [
    ("stage shop --ref v1", "stage", "shop"), ("stage --ref v1 shop", "stage", "shop"),
    ("stage --ref=v1 shop", "stage", "shop"), ("log --project shop --tail 5", "log", "shop"),
    ("log --project=shop", "log", None), ("secrets get shop KEY", "secrets get", "shop"),
    ("supply-chain --json shop", "supply-chain", "shop"), ("supply-chain shop approve", "supply-chain", "shop"),
    ("inbox clean shop", "inbox clean", "shop"), ("inbox shop", "inbox", "shop"),
    ("jobs", "jobs", None), ("logs shop web --tail 5", "logs", "shop"),
])
def test_a_line_is_read_as_its_form_and_project(line, form, project):
    call = classify(line.split()[0], line.split()[1:])
    assert (call.form, call.project) == (form, project)


@pytest.mark.parametrize("line", ["stage shop --ref v1 --ref v2", "secrets", "secrets rotate shop", "certs shop",
                                  "no-such-command shop", "project-forget shop"])
def test_a_line_that_names_no_known_form_is_refused(line):
    with pytest.raises(ScopeRefused):
        command_scope.check(_agent(), line.split()[0], line.split()[1:])


def _agent(preset="maintain"):
    from boxmunge.access.schema import PresetGrant
    from boxmunge.access.session import SessionIdentity
    document = make_document()["grants"][0]
    fields = {name: document[name] for name in ("id", "principal", "project", "preset", "granted_at", "granted_by",
                                                "receipt", "expires_at")} | {"preset": preset}
    return SessionIdentity(AGENT, "project-agent", AGENT_KEY, "ssh", "ci", None, (PresetGrant(**fields),),
                           {"shop": document["project"]}, None)


def test_only_an_exact_help_flag_asks_for_help():
    """--help=x would run the command, so it is no way past the release check."""
    assert classify("stage", ["shop", "--help"]).wants_help
    assert command_scope.check(_agent(), "stage", ["--help"]).wants_help
    with pytest.raises(ScopeRefused):
        command_scope.check(_agent(), "stage", ["shop", "--help=x"])


# --- every form, for a project key -------------------------------------------

@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(FORMS))
def test_no_form_reaches_another_project_and_the_owners_forms_are_refused(form, box, ran, capsys, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: pytest.fail("a refused release was prepared"))
    scope, (command, *verb) = FORMS[form], form.split()
    if scope.kind == OWNERS:
        for args in ([], ["shop"], ["--json"]):
            assert "owner's" in refusal(capsys, command, *verb, *args)
    elif scope.kind == PROJECT:
        assert "blog" in refusal(capsys, command, *verb, "blog")
        assert "needs a project" in refusal(capsys, command, *verb)
    elif scope.kind == FILTERED and scope.position is not None:
        assert "blog" in refusal(capsys, command, *verb, "blog")
    elif scope.option:
        assert "blog" in refusal(capsys, command, *verb, scope.option, "blog")
    assert ran == []


@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(form for form, scope in FORMS.items() if scope.kind != OWNERS))
def test_an_unclassified_or_owner_only_flag_is_refused(form, box, ran, capsys, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: pytest.fail("a refused release was prepared"))
    command, *verb = form.split()
    if form == "help":
        return      # it runs in the shell itself and takes a command's name
    flags = ["--no-such-flag", "--no-such-flag=1", *sorted(FLAGS[form].owner_only if form in FLAGS else ())]
    for flag in flags:
        refusal(capsys, command, *verb, "shop", flag)
    assert ran == []


def test_a_command_the_key_covers_runs_as_it_was_typed(box, ran):
    for line in ("check shop --json", "unstage shop --dry-run", "backup shop", "version", "domains",
                 "job run project.backup shop"):
        command, *args = line.split()
        assert run_command(command, args) == 0
        assert ran.pop().argv == ["boxmunge-server", command, *args]


@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(form for form, scope in FORMS.items()
                                        if scope.kind != OWNERS and form != "help"))
def test_every_process_of_a_project_key_carries_its_mark(form, box, ran, monkeypatch):
    prepared = SimpleNamespace(refusal=None, env={"BOXMUNGE_TEST_PIN": "abc"})
    monkeypatch.setattr(release_seam, "_prepare", lambda: lambda *_args: prepared)
    command, *verb = form.split()
    named = {"status", "project-list", "access whoami"}
    run_command(command, [*verb, *([] if form in named else ["project.backup"] if form == "job run" else ["shop"])])
    run_command(command, [*verb, "--help"])
    assert ran and all(call.sees[SESSION_VAR] == "1" for call in ran)


def test_an_upload_of_a_project_key_carries_its_mark(box, ran):
    with pytest.raises(SystemExit):      # the stand-in for scp receives nothing
        run_command("scp", ["-t", "x"])
    assert [(call.argv[0], call.sees[SESSION_VAR]) for call in ran] == [("/usr/bin/scp", "1")]


def test_the_mark_is_the_shells_alone(box, ran, monkeypatch, tmp_path):
    """A client can neither send it nor drop it, and the owner never has it."""
    sent = {SESSION_VAR: "0", "LANG": "C"}
    shell.restrict_environment(sent)
    assert SESSION_VAR not in sent
    monkeypatch.setenv(SESSION_VAR, "0")
    assert run_command("check", ["shop"]) == 0 and ran.pop().sees[SESSION_VAR] == "1"
    open_with_key(monkeypatch, tmp_path, 1)
    monkeypatch.setenv(SESSION_VAR, "1")
    assert run_command("check", ["shop"]) == 0 and SESSION_VAR not in ran.pop().sees


def test_a_preset_covers_no_more_than_its_classes(box, ran, capsys):
    put_access(box, observe())
    assert run_command("check", ["shop"]) == 0 and ran.pop()
    for line in ("stage shop", "secrets list shop", "backup shop", "inbox clean shop", "job run project.backup shop"):
        command, *args = line.split()
        assert "does not cover" in refusal(capsys, command, *args)
    assert ran == []


def test_a_key_with_no_grant_left_still_sees_who_it_is(box, ran, capsys):
    put_access(box, None, {"kind": "grant", "id": AGENT_GRANT})
    assert run_command("access", ["whoami"]) == 0 and ran.pop().argv == ["boxmunge-server", "access", "whoami"]
    assert "does not cover" in refusal(capsys, "status")
    assert ran == []


def test_a_check_that_fails_is_a_refusal(box, ran, capsys, monkeypatch):
    def broken(*_args):
        raise KeyError("internal detail")
    monkeypatch.setattr(command_scope, "check", broken)
    said = refusal(capsys, "check", "shop")
    assert "Nothing was run" in said and "internal detail" not in said and ran == []


@pytest.mark.parametrize("line", ["security --json scan", "inbox --json clean shop"])
def test_a_verb_after_an_option_is_not_read_as_a_project(line, box, ran, capsys):
    command, *args = line.split()
    assert "directly after" in refusal(capsys, command, *args) and ran == []


def test_a_key_rehearses_its_own_project_and_the_weekly_run_is_the_owners():
    """`rehearse schedule off shop` is the owner's, for a key that holds shop
    and a project called schedule."""
    grant = SimpleNamespace(preset="maintain")
    session = SimpleNamespace(is_owner=False, grants=(grant,), projects={"shop": 1, "schedule": 2},
                              grant_for=lambda name: grant)
    for args in (["shop"], ["shop", "--snapshot", "x"], ["--snapshot=x", "shop"]):
        assert command_scope.check(session, "rehearse", args).project == "shop"
    for args in (["schedule"], ["schedule", "on"], ["schedule", "off"], ["schedule", "on", "shop"],
                 ["schedule", "off", "shop"], ["--snapshot", "", "schedule", "off", "shop"],
                 ["--scheduled"], ["shop", "--scheduled"], ["blog"], ["--snapshot", "shop", "blog"]):
        with pytest.raises(ScopeRefused):
            command_scope.check(session, "rehearse", args)
    with pytest.raises(ScopeRefused, match="does not cover"):
        command_scope.check(_agent("observe"), "rehearse", ["shop"])


def test_the_owner_never_reaches_the_table(box, ran, monkeypatch, tmp_path):
    open_with_key(monkeypatch, tmp_path, 1)
    monkeypatch.setattr(command_scope, "check", lambda *_args: pytest.fail("the owner's command was scoped"))
    assert run_command("restore", ["blog", "--yes"]) == 0
    assert run_command("secrets", ["list", "--host"]) == 0
    assert [call.argv[1] for call in ran] == ["restore", "secrets"] and audit(box) == []


# --- the session is asked again ----------------------------------------------

def test_a_key_revoked_in_mid_session_is_refused_at_its_next_command(box, ran, capsys):
    assert run_command("check", ["shop"]) == 0 and ran.pop()
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY, "reason": "laptop lost"})
    assert "revoked" in (said := refusal(capsys, "check", "shop")) and "laptop lost" in said
    assert "revoked" in refusal(capsys, "version") and ran == []


def test_a_connection_whose_key_sshd_still_lists_is_refused_once_it_is_revoked(box, ran, capsys, monkeypatch):
    """project.keys can be behind the tombstones, after a rollback for one."""
    monkeypatch.setattr("boxmunge.shell.handle_scp_upload", lambda _args: pytest.fail("the upload began"))
    listed = box.root / "project.keys"
    listed.write_text(f"restrict {make_key(2).line}\n")
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    assert "revoked" in refusal(capsys, "check", "shop")
    assert "revoked" in refusal(capsys, "scp", "-t", "x")
    assert make_key(2).line in listed.read_text() and ran == []


@pytest.mark.parametrize("break_it", ["no file", "unreadable", "no variable"])
def test_without_an_identity_nothing_runs(box, ran, capsys, monkeypatch, break_it):
    if break_it == "no file":
        box.access_file.unlink()
    elif break_it == "unreadable":
        monkeypatch.setattr(caller, "resolve_session", lambda *_a, **_k: 1 / 0)
    else:
        monkeypatch.delenv("SSH_USER_AUTH")
    for line in ("status", "version", "help", "scp -t x", "restore shop"):
        command, *args = line.split()
        assert "ERROR: " in refusal(capsys, command, *args)
    assert ran == []


# --- releases ------------------------------------------------------------------

RELEASES = sorted(release_seam.RELEASE_FORMS)


@pytest.mark.parametrize("form", RELEASES)
def test_a_release_runs_with_what_its_check_pinned(form, box, ran, monkeypatch):
    seen = []

    def prepare(paths, form, project, args, principal):
        seen.append((form, project, args, principal.principal, principal.is_owner))
        return SimpleNamespace(refusal=None, env={"BOXMUNGE_TEST_PIN": "abc"})
    monkeypatch.setattr(release_seam, "_prepare", lambda: prepare)
    assert run_command(form, ["shop", "--reason", "why"]) == 0
    assert seen == [(form, "shop", ["shop", "--reason", "why"], AGENT, False)]
    (call,) = ran
    assert call.argv == ["boxmunge-server", form, "shop", "--reason", "why"]
    assert call.env["BOXMUNGE_TEST_PIN"] == "abc" and call.env["SSH_USER_AUTH"]


def _raises(*_args):
    raise RuntimeError("internal detail")


@pytest.mark.parametrize("prepare", [
    _raises, lambda *_a: SimpleNamespace(refusal=None, env={}), lambda *_a: None,
    lambda *_a: SimpleNamespace(refusal=None, env={"PIN": 1}), lambda *_a: SimpleNamespace(refusal=3, env={"PIN": "x"}),
])
@pytest.mark.parametrize("form", RELEASES)
def test_a_release_whose_check_does_not_answer_is_refused(form, prepare, box, ran, capsys, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: prepare)
    said = refusal(capsys, form, "shop")
    assert "could not be checked" in said and "internal detail" not in said and ran == []


def test_a_release_is_refused_when_the_check_cannot_be_loaded(box, ran, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "boxmunge.commands.release_check", None)
    assert "could not be checked" in refusal(capsys, "stage", "shop") and ran == []


def test_the_checks_own_refusal_is_shown_as_it_is(box, ran, capsys, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: lambda *_a: SimpleNamespace(refusal="ERROR: a host hook",
                                                                                   env={}))
    assert refusal(capsys, "promote", "shop") == "ERROR: a host hook\n" and ran == []


# --- secrets -------------------------------------------------------------------

def test_a_secret_read_is_audited_by_name(box, ran):
    assert run_command("secrets", ["get", "shop", "DB_PASSWORD"]) == 0
    lines = audit(box)
    assert [line["outcome"] for line in lines] == ["accepted", "succeeded"]
    for line in lines:
        assert (line["principal"], line["credential"], line["via"], line["action"]) == \
            (AGENT, AGENT_KEY, "ssh", "secrets.get")
        assert line["params"] == {"project": "shop", "name": "DB_PASSWORD"}


@pytest.mark.parametrize("args", [
    ["get", "blog", "DB_PASSWORD"], ["get", "--host", "DB_PASSWORD"], ["set", "blog", f"DB_PASSWORD={SECRET}"],
    ["set", "--host", f"DB_PASSWORD={SECRET}"], ["set", f"DB_PASSWORD={SECRET}"], ["list", "--host"],
    ["set", "blog", f"--{SECRET}"], [f"{SECRET}"], [],
])
def test_a_refused_secret_command_is_audited_without_its_value(box, ran, capsys, args):
    said = refusal(capsys, "secrets", *args)
    (line,) = audit(box)
    assert line["outcome"] == "refused" and line["principal"] == AGENT and ran == []
    assert SECRET not in box.audit_log.read_text()
    if args[:1] == ["set"] and "--host" in args:
        assert SECRET not in said


def test_a_revoked_keys_secret_command_is_audited(box, ran, capsys):
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    refusal(capsys, "secrets", "get", "shop", "DB_PASSWORD")
    (line,) = audit(box)
    assert (line["outcome"], line["principal"], line["credential"]) == ("refused", AGENT, AGENT_KEY)


def test_a_secret_is_not_read_when_its_audit_line_cannot_be_written(box, ran, capsys):
    box.audit_log.unlink()
    assert "audit log" in refusal(capsys, "secrets", "get", "shop", "DB_PASSWORD") and ran == []


# --- uploads -------------------------------------------------------------------

def test_a_key_that_may_not_release_cannot_upload(box, capsys, monkeypatch):
    monkeypatch.setattr("boxmunge.shell.handle_scp_upload", lambda _args: pytest.fail("the upload began"))
    put_access(box, observe())
    assert "does not cover an upload" in refusal(capsys, "scp", "-t", "x")


@pytest.mark.parametrize("project, taken", [("shop", True), ("blog", False), ("unknown", False)])
def test_a_bundle_is_filed_only_for_a_project_of_the_key(box, tmp_path, project, taken):
    from boxmunge.reception import receive_bundle
    from tests.test_reception import VALID_MANIFEST, _make_bundle
    bundle = _make_bundle(tmp_path, project, VALID_MANIFEST.replace("testapp", project, 1))
    if taken:
        assert receive_bundle(bundle, box).name.startswith("shop-")
        return
    with pytest.raises(ValueError, match="may not run scp upload"):
        receive_bundle(bundle, box)
    assert bundle.exists() and not list(box.inbox.glob("*.tar.gz"))


def test_a_key_revoked_during_its_upload_files_nothing(box, tmp_path):
    from boxmunge.access.session import SessionRefused
    from boxmunge.reception import receive_bundle
    from tests.test_reception import VALID_MANIFEST, _make_bundle
    bundle = _make_bundle(tmp_path, "shop", VALID_MANIFEST.replace("testapp", "shop", 1))
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    with pytest.raises(SessionRefused, match="revoked"):
        receive_bundle(bundle, box)
    assert not list(box.inbox.glob("*.tar.gz"))


# --- the views of several projects ---------------------------------------------

def _inbox(paths, *projects):
    for project in projects:
        (paths.inbox / f"{project}-2026-01-01T000000000000.tar.gz").write_bytes(b"x")


def test_project_list_and_status_name_the_keys_projects_only(box, capsys):
    assert run_command("project-list", []) == 0
    out = capsys.readouterr()
    assert "shop" in out.out and "blog" not in out.out + out.err
    run_command("status", ["--json"])
    out = capsys.readouterr()
    assert "shop" in out.out and "blog" not in out.out + out.err


def test_status_shows_the_rehearsals_of_the_keys_projects_only(box, capsys):
    """Key 2 holds shop; blog, whose backup failed its rehearsal, is another's."""
    from boxmunge.backup_evidence import record_snapshot, record_synced
    from boxmunge.recovery import FAILED, PASSED, evidence
    from tests.backup_alert_helpers import CONFIG, REMOTE, snapshot_name
    box.config_file.write_text(CONFIG + REMOTE)
    for project, outcome, reason in (("shop", PASSED, "fine"), ("blog", FAILED, "no orders table")):
        (box.project_dir(project)).mkdir(parents=True, exist_ok=True)
        (box.project_manifest(project)).write_text(
            f"project: {project}\nbackup:\n  type: volume\n")
        name, at = snapshot_name(project, "2026-01-01T000000"), evidence.now()
        record_snapshot(box, project, name, now=at)
        record_synced(box, [project], at, now=at)
        evidence.finish(box, project, {
            "outcome": outcome, "cause": None, "reason": reason, "coverage": evidence.WITH_CHECKS,
            "snapshot": {"name": name, "at": at.isoformat(), "newest": True}})
    run_command("status", [])
    out = capsys.readouterr()
    [line] = [text for text in out.out.splitlines() if text.startswith("Recovery rehearsal:")]
    assert "shop: restored on" in line and "WARNING" not in line
    assert "blog" not in out.out + out.err and "no orders table" not in out.out + out.err


def test_inbox_and_inbox_clean_touch_the_keys_bundles_only(box, capsys):
    _inbox(box, "shop", "blog")
    assert run_command("inbox", ["--json"]) == 0
    assert "blog" not in (out := capsys.readouterr().out) and "shop" in out
    assert run_command("inbox", ["clean", "--yes"]) == 0
    assert "blog" not in capsys.readouterr().out
    assert [file.name.split("-")[0] for file in box.inbox.glob("*.tar.gz")] == ["blog"]


def test_log_drops_the_entries_of_other_projects_and_of_none(box, capsys):
    from boxmunge.log import log_operation
    log_operation("deploy", "shop entry", box, project="shop")
    log_operation("deploy", "blog entry", box, project="blog")
    log_operation("upgrade", "host entry", box)
    assert run_command("log", []) == 0
    out = capsys.readouterr().out
    assert "shop entry" in out and "blog entry" not in out and "host entry" not in out


def _job(paths, n, project):
    from boxmunge.api import job_writer
    job_id = f"01J{n:023d}"
    when = datetime(2026, 5, 1, tzinfo=timezone.utc)
    record = job_writer.new_record(job_id, "project.backup", {"project": project}, "operator:ssh", project, when)
    assert job_writer.publish(paths, record)
    return job_id


def test_jobs_and_job_show_know_the_keys_projects_only(box, capsys):
    for directory in (box.jobs_dir, box.jobs_queue):
        directory.mkdir(parents=True, exist_ok=True)
    mine, other = _job(box, 1, "shop"), _job(box, 2, "blog")
    assert run_command("jobs", ["--json"]) == 0
    out = capsys.readouterr()
    assert mine in out.out and other not in out.out + out.err
    assert run_command("job", ["show", mine]) == 0 and mine in capsys.readouterr().out
    missing = f"01J{9:023d}"
    said = [refusal(capsys, "job", "show", id).replace(id, "ID") for id in (other, missing)]
    assert said[0] == said[1]


def test_a_view_that_fails_names_no_other_project(box, capsys, monkeypatch):
    def broken(*_args, **_options):
        raise ValueError("projects/blog/project.yml is broken")
    monkeypatch.setattr("boxmunge.commands.status.run_status", broken)
    said = refusal(capsys, "status")
    assert "blog" not in said and scoped_views.UNREADABLE in said


# --- below the command check -----------------------------------------------------

def test_a_project_key_reaches_the_root_service_only_for_its_own_check(box, monkeypatch):
    from boxmunge.api.ui_digest import send_nightly
    from boxmunge.commands.ui_cmd import _owner
    assert caller.key_project_refusal(box, "check", "shop") is None
    assert "blog" in caller.key_project_refusal(box, "check", "blog")
    monkeypatch.setattr("boxmunge.api.root_state.OWNER", os.geteuid() + 1)
    with pytest.raises(PermissionError):
        send_nightly(box)
    with pytest.raises(PermissionError):
        _owner(box)


def test_the_interactive_shell_keeps_no_history_of_a_project_key(box, monkeypatch, capsys):
    lines = iter(["access add", "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(lines))
    monkeypatch.setattr(shell, "open_history", lambda: pytest.fail("the owner's history was opened"))
    with pytest.raises(SystemExit) as stop:
        shell.interactive_loop()
    assert stop.value.code == 0 and "owner's" in capsys.readouterr().err


# --- access whoami ---------------------------------------------------------------

@pytest.mark.parametrize("key", [1, 2])
@patch.dict(os.environ)
def test_an_access_command_is_told_which_file_names_the_key(key, box, ran, capsys, monkeypatch, tmp_path):
    """The one sshd wrote. The command line has no way to name another."""
    open_with_key(monkeypatch, tmp_path, key)
    named = os.environ["SSH_USER_AUTH"]
    monkeypatch.setattr("sys.argv", ["boxmunge-shell", "-c", "access whoami"])
    with pytest.raises(SystemExit) as ended:
        shell.main()
    assert ended.value.code == 0 and ran.pop().sees["SSH_USER_AUTH"] == named
    for text in ("SSH_USER_AUTH=/tmp/other access whoami", "env SSH_USER_AUTH=/tmp/other access whoami",
                 "export SSH_USER_AUTH=/tmp/other"):
        monkeypatch.setattr("sys.argv", ["boxmunge-shell", "-c", text])
        with pytest.raises(SystemExit) as ended:
            shell.main()
        assert ended.value.code != 0 and "ERROR" in capsys.readouterr().err
    assert ran == [] and os.environ["SSH_USER_AUTH"] == named


def whoami(paths, capsys, *args):
    from boxmunge.commands.access_cmd import cmd_access
    code = 0
    with patch("boxmunge.commands.access_cmd.BoxPaths", lambda: paths):
        try:
            cmd_access(["whoami", *args])
        except SystemExit as ended:
            code = ended.code
    out = capsys.readouterr()
    return code, out.out, out.err


def test_whoami_tells_a_project_key_what_it_holds(box, capsys):
    code, out, _err = whoami(box, capsys)
    assert code == 0 and AGENT in out and AGENT_KEY in out and "shop: maintain" in out and "blog" not in out
    code, out, _err = whoami(box, capsys, "--json")
    seen = json.loads(out)
    assert code == 0 and (seen["principal"], seen["key"], seen["route"]) == (AGENT, AGENT_KEY, "ssh")
    assert [(row["project"], row["preset"], row["expires_at"]) for row in seen["projects"]] == [("shop", "maintain", None)]


def test_whoami_for_the_owner_and_for_a_revoked_key(box, capsys, monkeypatch, tmp_path):
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    code, out, err = whoami(box, capsys)
    assert code == 1 and out == "" and "revoked" in err
    open_with_key(monkeypatch, tmp_path, 1)
    code, out, _err = whoami(box, capsys)
    assert code == 0 and "You are the owner." in out
