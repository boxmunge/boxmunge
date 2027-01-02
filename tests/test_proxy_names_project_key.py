# SPDX-License-Identifier: Apache-2.0
"""What a project key is told about names on boxmunge-proxy.

The check compares every project on the box. The box's owner is told which
project and service holds a name; a project key is told that another project
does. What is refused is the same for both. The words go by who reads them:
an alert is the owner's whoever's start sent it, and a project's log entries
are its keys' whoever ran the command.
"""
from __future__ import annotations

import json
import os
import sys
from unittest.mock import patch

import pytest
import yaml

from boxmunge import name_clash, proxy_names, release_pin, shell_scope
from boxmunge.access import caller
from boxmunge.api.actions._operate import run_core
from boxmunge.commands.capture import capture_tool_call
from boxmunge.commands.log_cmd import query_log
from boxmunge.compose_guard import ComposeRefused, check_start, compose_up_checked
from boxmunge.compose_validate import ComposeSecurityError
from boxmunge.intake import IntakeError, check_release_compose, validate_release_tree
from boxmunge.log import log_warning
from boxmunge.name_clash import told
from tests.access_helpers import (
    AGENT, AGENT_KEY, OWNER, OWNER_KEY, make_document, open_with_key, put_access,
)
from tests.api.test_job_worker import box as box_fixture
from tests.api.test_job_worker_identity import _identity_job, _run_as, _view
from tests.test_proxy_names import _deployed, _manifest, _tree

box = box_fixture
ANOTHER = "another project on this box"

# (staging, my project, my services, the other project, its services, refused)
CASES = {
    "claims its alias": (False, "x", ("shop-widget",), "shop", ("widget",), True),
    "claims its alias in staging": (True, "x", ("shop-widget",), "shop", ("widget",), True),
    "the same alias": (False, "my", ("app-widget",), "my-app", ("widget",), True),
    "its staging names": (False, "x", ("shop-staging-widget",), "shop", ("gadget",), True),
    "its staging names in staging": (True, "x", ("shop-staging-widget",), "shop", ("gadget",), True),
    "it holds my alias": (False, "x", ("web",), "shop", ("x-web",), False),
    "it holds my staging alias": (True, "x", ("web",), "shop", ("x-staging-web",), False),
    "the same service name": (False, "x", ("web",), "shop", ("web", "widget"), False),
    "the same service name in staging": (True, "x", ("web",), "shop", ("web", "widget"), False),
}
cases = pytest.mark.parametrize("case", CASES.values(), ids=CASES)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(proxy_names, "_REPORTED", set())
    monkeypatch.delenv(release_pin.SESSION_VAR, raising=False)


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv(release_pin.SESSION_VAR, "1")


def _check(paths, case) -> proxy_names.NameCheck:
    staging, mine, services, other, others, _ = case
    _deployed(paths, other, _manifest(other, *others))
    return proxy_names.box_name_check(paths, mine, _manifest(mine, *services), staging=staging)


def _without_own_names(text: str, case) -> str:
    """*text* less what the key's own release says: its services and aliases."""
    staging, mine, services, *_ = case
    prefix = f"{mine}-staging" if staging else mine
    for service in services:
        text = text.replace(f"{prefix}-{service}", "").replace(service, "")
    return text


@cases
def test_a_project_key_is_not_told_whose_name_it_is(paths, key, case):
    check = _check(paths, case)
    assert bool(check.refused) is case[5] and (check.refused or check.warnings), check
    for text in map(told, [*check.refused, *check.warnings]):
        assert ANOTHER in text
        rest = _without_own_names(text, case)
        assert case[3] not in rest, text
        assert not any(service in rest for service in case[4]), text


@cases
def test_the_owner_is_told_whose_name_it_is(paths, case):
    check = _check(paths, case)
    assert bool(check.refused) is case[5]
    texts = [*map(told, [*check.refused, *check.warnings])]
    assert texts and all(case[3] in text and ANOTHER not in text for text in texts), check


def test_the_name_a_project_key_must_free_is_its_own_service(paths, key):
    refused = _check(paths, CASES["claims its alias"]).refused
    assert len(refused) == 1
    assert "routed service shop-widget" in told(refused[0])
    assert "Rename the service" in told(refused[0])


def test_a_project_key_keeps_the_advice_on_calling_siblings(paths, key):
    warnings = _check(paths, CASES["the same service name in staging"]).warnings
    assert len(warnings) == 1 and "<service>.x-staging_default" in told(warnings[0])


def test_a_project_key_is_not_told_how_many_projects_share_a_name(paths, key, capfd):
    paths.logs.mkdir(parents=True, exist_ok=True)
    for name in ("blog", "shop"):
        _deployed(paths, name, _manifest(name, "web"))
    manifest = _manifest("x", "web")
    check_release_compose(_tree(paths, "x", manifest), "x", paths, manifest)
    said = capfd.readouterr()
    assert said.out.count("share their names") == said.err.count("share their names") == 1
    assert _key_log(paths).count("share their names") == 1
    assert "blog" not in said.out + said.err and "shop" not in said.out + said.err


def test_a_project_key_is_told_in_full_about_its_own_project(paths, key):
    check = proxy_names.box_name_check(paths, "shop", _manifest("shop", "web", "staging-web"),
                                       staging=False)
    assert "shop-staging- are the aliases of shop's staging copy" in told(check.refused[0])


def _broken(paths, name: str) -> None:
    paths.logs.mkdir(parents=True, exist_ok=True)
    paths.project_dir(name).mkdir(parents=True)
    paths.project_manifest(name).write_text("services: [secretword\n")


def test_an_unreadable_manifest_is_named_only_in_the_log(paths, key, capfd):
    _broken(paths, "broken")
    proxy_names.box_name_check(paths, "x", _manifest("x", "web"), staging=False)
    said = capfd.readouterr()
    assert said.err.count("its manifest cannot be read") == 1 and ANOTHER in said.err
    assert "broken" not in said.out + said.err and "secretword" not in said.out + said.err
    logged = [line for line in paths.log_file.read_text().splitlines() if "proxy-names" in line]
    assert len(logged) == 1 and "broken/manifest.yml" in logged[0]
    assert '"project": null' in logged[0]   # `log` shows a project key its own project's lines


def test_its_own_unreadable_manifest_is_named(paths, key, capfd):
    _broken(paths, "x")
    proxy_names.box_name_check(paths, "x", _manifest("x", "web"), staging=True)
    assert "x/manifest.yml" in capfd.readouterr().err


# Who is asking, by each route a release is checked on.

@pytest.fixture
def session(paths, monkeypatch, tmp_path):
    """open(n): sign in over SSH with key *n* (1 the owner's, 2 a project key)."""
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    document = make_document()
    document["projects"]["x"] = document["projects"].pop("shop")
    put_access(paths, document)
    before = dict(os.environ)
    yield lambda n: open_with_key(monkeypatch, tmp_path, n)
    os.environ.clear()   # the shell marks its own environment
    os.environ.update(before)


def _refusal(paths) -> str:
    """The refusal intake gives the release that takes shop's alias."""
    _deployed(paths, "shop", _manifest("shop", "widget"))
    manifest = _manifest("x", "shop-widget")
    with pytest.raises(ComposeSecurityError) as refused:
        check_release_compose(_tree(paths, "x", manifest), "x", paths, manifest)
    return name_clash.told(refused.value)


@pytest.mark.parametrize("n,told", [(1, "project shop"), (2, ANOTHER)], ids=["owner", "project key"])
def test_the_command_a_shell_runs(paths, session, n, told):
    session(n)
    assert shell_scope.open_session(paths, "validate", ["x"]) is not None
    assert told in _refusal(paths)


@pytest.mark.parametrize("n,told", [(1, "project shop"), (2, ANOTHER)], ids=["owner", "project key"])
def test_an_mcp_call(paths, session, n, told):
    session(n)
    with caller.acting_as(caller.mcp_session(paths, "a-client")):
        assert told in _refusal(paths)


def test_a_release_command_that_has_taken_its_pin_from_the_environment(paths, monkeypatch, key):
    pin = release_pin.ReleasePin("stage", "x", "bundle", "x-1", "state", "pr_key", bundle_sha256="0")
    monkeypatch.setenv(release_pin.ENV_VAR, pin.to_json())
    with release_pin.from_environment("stage", "x"):
        assert release_pin.SESSION_VAR not in os.environ
        assert ANOTHER in _refusal(paths)
    assert "project shop" in _refusal(paths)


def test_root_is_told_in_full(paths):
    assert "project shop" in _refusal(paths)


@pytest.mark.parametrize("principal,credential,told", [
    (OWNER, OWNER_KEY, "project shop"), (AGENT, AGENT_KEY, ANOTHER)], ids=["owner", "project key"])
def test_a_queued_job(box, principal, credential, told):
    """The worker has no session of its own: its job names who asked."""
    said = []

    def handler(params, ctx):
        said.append(_refusal(box))
        return {"n": 1}

    _identity_job(box, principal, credential)
    assert _run_as(box, handler, _view())["state"] == "succeeded"
    assert len(said) == 1 and told in said[0]
    assert not caller.for_project_key()


# Who reads it: a start's alert is the owner's, a project's log its keys'.

START = {"component": "resume", "compose_files": ["compose.yml"]}
OTHER = "florist"


def _key_log(paths) -> str:
    """The entries a key of project x is shown by `log`."""
    return "\n".join(entry["msg"] for entry in query_log(paths, project="x").entries)


def _box_log(paths) -> list[str]:
    return [entry["msg"] for entry in query_log(paths).entries if entry["project"] is None]


@pytest.fixture
def clashing(paths):
    """Project x, installed before the rule, holds the alias of florist's
    service vase. Yields the alerts sent."""
    for d in (paths.config, paths.deploy_state, paths.logs):
        d.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box.example.com", "pushover": {"user_key": "u", "app_token": "t"}}))
    _deployed(paths, OTHER, _manifest(OTHER, "vase"))
    manifest = _manifest("x", f"{OTHER}-vase") | {"id": "01HYYYYYYYYYYYYYYYYYYYYYYY"}
    _deployed(paths, "x", manifest)
    _tree(paths, "x", manifest)
    compose_up = "boxmunge.compose_guard.compose_up"
    sent: list[str] = []
    with patch(compose_up), patch("boxmunge.compose_guard.start_containers"), \
            patch("boxmunge.alert_channels.pushover.send_notification",
                  lambda u, t, title, body, priority=0: sent.append(body) or True):
        yield sent


def _names_it(text: str) -> bool:
    """Whether *text* says more of florist than x's own service name does."""
    rest = text.replace(f"x-{OTHER}-vase", "").replace(f"{OTHER}-vase", "")
    return OTHER in rest or "vase" in rest


def test_a_project_keys_start_alerts_the_owner_in_full_and_once(
        paths, clashing, monkeypatch, capfd):
    monkeypatch.setenv(release_pin.SESSION_VAR, "1")
    checked = check_start(paths, "x", component="resume", compose_files=["compose.yml"], record=True)
    compose_up_checked(paths, "x", **START, earlier=checked)   # the check is replayed
    said = capfd.readouterr()
    assert ANOTHER in said.out and ANOTHER in said.err
    assert not _names_it(said.out + said.err)
    assert _names_it(name_clash.full(checked.tolerated[0])) and not _names_it(checked.tolerated[0])
    assert len(clashing) == 1 and f"project {OTHER}'s service vase" in clashing[0]

    monkeypatch.delenv(release_pin.SESSION_VAR)
    compose_up_checked(paths, "x", **START)
    said = capfd.readouterr()
    assert len(clashing) == 1
    assert _names_it(said.out) and _names_it(said.err) and ANOTHER not in said.out + said.err

    # Three starts and one alert, whoever ran them.
    assert ANOTHER in _key_log(paths) and not _names_it(_key_log(paths))
    assert sum("0.12 refuses" in line and _names_it(line) for line in _box_log(paths)) == 3


def test_a_project_keys_queued_start_does_not_name_it(box, clashing):
    def handler(params, ctx):
        check_start(box, "x", component="resume", compose_files=["compose.yml"], record=True)
        return {"n": 1}

    _identity_job(box, AGENT, AGENT_KEY)
    assert _run_as(box, handler, _view())["state"] == "succeeded"
    events = "".join(path.read_text() for path in box.jobs_dir.glob("*.events.jsonl"))
    assert ANOTHER in events and not _names_it(events)
    assert not _names_it(_key_log(box))
    assert len(clashing) == 1 and _names_it(clashing[0])


@pytest.mark.parametrize("by_key", [True, False], ids=["project key", "owner"])
def test_a_refused_release_is_logged_for_both_readers(paths, clashing, monkeypatch, capfd, by_key):
    if by_key:
        monkeypatch.setenv(release_pin.SESSION_VAR, "1")
    with pytest.raises(IntakeError) as refused:
        validate_release_tree(paths.project_dir("x"), "x", paths, "deploy")
    said = capfd.readouterr()
    assert _names_it(told(refused.value)) is _names_it(said.out + said.err) is not by_key
    assert not _names_it(str(refused.value))
    assert ANOTHER in _key_log(paths) and not _names_it(_key_log(paths))
    assert any("Compose validation rejected" in line and _names_it(line)
               for line in _box_log(paths))


def test_a_strict_start_refused_for_a_name_alerts_the_owner_in_full(
        paths, clashing, monkeypatch, capfd):
    monkeypatch.setenv(release_pin.SESSION_VAR, "1")
    with pytest.raises(ComposeRefused, match=ANOTHER) as refused:
        check_start(paths, "x", component="deploy", compose_files=["compose.yml"],
                    record=True, strict=True)
    said = capfd.readouterr()
    assert not _names_it(str(refused.value) + said.out + said.err + _key_log(paths))
    assert len(clashing) == 1 and _names_it(clashing[0])


# A refused start raises the general text for whoever records it. The owner reads
# the full text above it, also where log lines are not shown.

def _strict_start(paths) -> int:
    """A start as a command makes it: the refusal is printed, not raised."""
    try:
        check_start(paths, "x", component="deploy", compose_files=["compose.yml"], record=True, strict=True)
    except ComposeRefused as e:
        print(f"  ERROR: {e}", file=sys.stderr)
        print(f"ERROR: The install of x stopped: {e}", file=sys.stderr)
        return 1
    return 0


def _told_in_full_first(lines: list[str]) -> bool:
    """Whether a line naming florist's service comes before the first general one."""
    kinds = [_names_it(line) for line in lines if _names_it(line) or ANOTHER in line]
    assert kinds, lines
    return kinds[0]


by_reader = pytest.mark.parametrize("by_key", [True, False], ids=["project key", "owner"])


@by_reader
def test_a_refused_start_in_a_shell(paths, clashing, monkeypatch, capfd, by_key):
    if by_key:
        monkeypatch.setenv(release_pin.SESSION_VAR, "1")
    assert _strict_start(paths) == 1
    said = capfd.readouterr()
    assert _names_it(said.out + said.err) is not by_key
    assert _told_in_full_first(said.err.splitlines()) is not by_key


@by_reader
def test_a_refused_start_in_an_mcp_result(paths, clashing, monkeypatch, by_key):
    if by_key:
        monkeypatch.setenv(release_pin.SESSION_VAR, "1")
    log_warning("mcp", "started", paths)   # the logger keeps the stderr of its first entry
    result = capture_tool_call(lambda: _strict_start(paths))
    assert result["exit_code"] == 1
    assert _names_it("\n".join(result["messages"])) is not by_key
    errors = [line for line in result["messages"] if line.lstrip().startswith("ERROR:")]
    assert _told_in_full_first(errors) is not by_key


@pytest.mark.parametrize("principal,credential", [(AGENT, AGENT_KEY), (OWNER, OWNER_KEY)],
                         ids=["project key", "owner"])
def test_a_refused_start_in_a_jobs_result(box, clashing, principal, credential):
    """What `job show` and the action API give as the job's error."""
    _identity_job(box, principal, credential)
    record = _run_as(box, lambda params, ctx: run_core("deploy", lambda: _strict_start(box)), _view())
    error, owner = record["error"]["message"], principal == OWNER
    assert record["state"] == "failed" and ANOTHER in error
    assert _names_it(error) is owner
    assert _told_in_full_first(error.split(" / ")) is owner


# told() words a ToldError for whoever asks at that moment, so the job worker
# must turn one into text while it still knows whose job it runs.

def _raise_refused_start(paths) -> None:
    check_start(paths, "x", component="deploy", compose_files=["compose.yml"], record=True, strict=True)


def _raise_intake_error(paths) -> None:
    validate_release_tree(paths.project_dir("x"), "x", paths, "deploy")


@pytest.mark.parametrize("principal,credential", [(AGENT, AGENT_KEY), (OWNER, OWNER_KEY)],
                         ids=["project key", "owner"])
@pytest.mark.parametrize("refuse,error", [(_raise_refused_start, ComposeRefused), (_raise_intake_error, IntakeError)],
                         ids=["refused start", "intake error"])
def test_a_refusal_a_jobs_handler_raises(box, clashing, refuse, error, principal, credential):
    raised = []

    def handler(params, ctx):
        try:
            refuse(box)
        except Exception as e:
            raised.append(type(e))
            raise

    _identity_job(box, principal, credential)
    record = _run_as(box, handler, _view())
    assert raised == [error] and record["state"] == "failed"
    events = "".join(path.read_text() for path in box.jobs_dir.glob("*.events.jsonl"))
    audit = box.audit_log.read_text()
    # Entries of a project are what `log` shows its keys, `detail` included.
    logged = [entry for entry in query_log(box).entries if entry["project"] is not None]
    details = [json.dumps(entry["detail"]) for entry in logged if "detail" in entry]
    assert any("Traceback" in detail for detail in details), "the worker logs what the handler raised"
    if principal == OWNER:
        assert _names_it(events)
    else:
        assert ANOTHER in json.dumps(record) and ANOTHER in "".join(details)
        for text in (json.dumps(record), events, audit):
            assert not _names_it(text), text
    assert not _names_it(json.dumps(logged)), logged


@pytest.mark.parametrize("principal,credential", [(AGENT, AGENT_KEY), (OWNER, OWNER_KEY)],
                         ids=["project key", "owner"])
def test_a_refusal_raised_outside_the_jobs_handler(box, clashing, monkeypatch, principal, credential):
    monkeypatch.setattr("boxmunge.api.job_worker._Worker._call",
                        lambda self, job, ctx, events: _raise_intake_error(box))
    _identity_job(box, principal, credential)
    error = _run_as(box, lambda params, ctx: None, _view())["error"]["message"]
    assert "Nothing was run" in error and _names_it(error) is (principal == OWNER)
    logged = json.dumps([e for e in query_log(box).entries if e["project"] is not None])
    assert "Traceback" in logged and not _names_it(logged), logged
