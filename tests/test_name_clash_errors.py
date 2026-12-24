# SPDX-License-Identifier: Apache-2.0
"""An exception about a name another project holds, written down by code that
knows nothing of name clashes: a fleet loop's failure entry, a traceback. Its
own text, and that of each exception it came from, says only that another
project holds the name. The owner is told which one where the refusal is shown.
"""
from __future__ import annotations

import copy
import json
import pickle
import traceback
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from boxmunge import mcp_scope
from boxmunge.api.plans import PlanUnavailable
from boxmunge.commands import release_seam
from boxmunge.commands.capture import capture_tool_call
from boxmunge.commands.container_update_cmd import _failed
from boxmunge.commands.log_cmd import query_log
from boxmunge.commands.rebuild_bases import rebuild_installed_locked
from boxmunge.commands.validate import run_validate
from boxmunge.compose_guard import ComposeRefused, _Unstartable, check_start
from boxmunge.compose_validate import ComposeSecurityError, StandingRefusal
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.fleet import report_project_failure
from boxmunge.intake import IntakeError, report_refusal, validate_release_tree
from boxmunge.mcp_server import call_tool
from boxmunge.name_clash import Clash, ToldError, full, reworded, told
from boxmunge.project_registry import add_project
from boxmunge.release_pin import SESSION_VAR
from boxmunge.supply_chain.ledger import Approval, Entry, update_ledger
from tests.test_mcp_scope import box
from tests.test_proxy_names_project_key import (
    ANOTHER, _fresh, _names_it, clashing,
)

_fresh, box, clashing = _fresh, box, clashing   # fixtures

CLASH = Clash("the name is project florist's service vase", f"the name is {ANOTHER}'s")
EVERY = {
    "ToldError": lambda: ToldError(CLASH),
    "ComposeSecurityError": lambda: ComposeSecurityError(CLASH),
    "StandingRefusal": lambda: StandingRefusal(CLASH),
    "IntakeError": lambda: IntakeError(CLASH, 3, standing=True),
    "_Unstartable": lambda: _Unstartable(CLASH),
    "PlanUnavailable": lambda: PlanUnavailable(CLASH),
}


def _subclasses(cls: type) -> set[str]:
    return {cls.__name__}.union(*map(_subclasses, cls.__subclasses__()))


def test_every_kind_is_covered():
    assert _subclasses(ToldError) == set(EVERY)


@pytest.mark.parametrize("make", EVERY.values(), ids=EVERY)
def test_an_exception_about_a_clash_has_the_general_text(make):
    error = make()
    try:
        try:
            raise error
        except ToldError as e:
            raise RuntimeError(f"stopped: {e}") from e
    except RuntimeError as outer:
        chain = "".join(traceback.format_exception(outer))
    for text in (str(error), repr(error), repr(error.args), "".join(error.args), chain):
        assert ANOTHER in text and not _names_it(text), text
    assert _names_it(told(error)) and _names_it(full(error.problem))


def test_a_clash_is_general_unless_asked():
    for text in (CLASH, str(CLASH), f"{CLASH}", repr(CLASH), json.dumps(CLASH)):
        assert ANOTHER in text and not _names_it(text)
    message = reworded(lambda word: f"refused: {word(CLASH)}")
    assert not _names_it(message) and full(message) == f"refused: {full(CLASH)}"


@pytest.mark.parametrize("copied", [
    copy.copy, copy.deepcopy, lambda clash: pickle.loads(pickle.dumps(clash))],
    ids=["copy", "deepcopy", "pickle"])
def test_a_copy_of_a_clash_keeps_both_texts(copied):
    clash = copied(CLASH)
    assert type(clash) is Clash and (str(clash), clash.full) == (str(CLASH), CLASH.full)


@pytest.mark.parametrize("tool", ["status", "promote"], ids=["a view", "a release check"])
def test_a_clash_that_escapes_a_project_keys_tool(box, monkeypatch, tool):
    """The reply and the project's entries never name florist; the box's own line does."""
    def escapes(*_args):
        raise ToldError(CLASH)
    monkeypatch.setitem(mcp_scope._VIEWS, "status", escapes)
    monkeypatch.setattr(release_seam, "_prepare", lambda: escapes)
    result = call_tool(tool, {"project": "shop"} if tool == "promote" else {})
    assert not result["success"] and not _names_it(json.dumps(result))
    entries = query_log(box).entries
    assert not _names_it(json.dumps([e for e in entries if e["project"] is not None]))
    (line,) = [e["msg"] for e in entries if e["project"] is None]
    assert line.endswith(f"ToldError: {full(CLASH)}")


def _start_refusal(paths) -> ComposeRefused:
    """A strict start refused by the names check, with the errors it came from."""
    with pytest.raises(ComposeRefused) as refused:
        check_start(paths, "x", component="deploy", compose_files=["compose.yml"],
                    record=True, strict=True)
    assert isinstance(refused.value.__cause__, _Unstartable)
    return refused.value


def _intake_refusal(paths) -> IntakeError:
    with pytest.raises(IntakeError) as refused:
        validate_release_tree(paths.project_dir("x"), "x", paths, "deploy")
    assert isinstance(refused.value.__cause__, ComposeSecurityError)
    return refused.value


refusals = pytest.mark.parametrize("refuse", [_start_refusal, _intake_refusal],
                                   ids=["refused start", "refused release"])


@refusals
def test_a_real_refusals_traceback(paths, clashing, refuse):
    text = "".join(traceback.format_exception(refuse(paths)))
    assert ANOTHER in text and not _names_it(text), text


def _entries(paths, component: str) -> str:
    """The component's entries for project x, `detail` included: its keys read them."""
    entries = [e for e in query_log(paths, project="x").entries if e["component"] == component]
    logged = json.dumps(entries)
    assert "Traceback" in logged and "direct cause" in logged and ANOTHER in logged
    return logged


@refusals
def test_a_fleet_loops_failure_entry(paths, clashing, refuse):
    report_project_failure("status", "x", refuse(paths), paths)
    assert not _names_it(_entries(paths, "status"))


@refusals
def test_a_container_updates_failure_entry(paths, clashing, refuse):
    result = _failed(paths, UpdateTarget(
        "x", paths.project_dir("x"), ["compose.yml"], "recreate", False, 0), refuse(paths))
    assert result["status"] == "failed"
    assert not _names_it(_entries(paths, "container-update"))


def test_a_nightly_rebuilds_failure_entry(paths, clashing):
    """The rebuild keeps what the deploy path printed, for its alert: that is
    the owner's text. The project's log entry does not repeat it."""
    add_project("x", paths)
    service, old, new = "florist-vase", "sha256:" + "1" * 64, "sha256:" + "2" * 64
    was = Approval(old, "deploy", datetime(2026, 11, 1, tzinfo=timezone.utc))
    base = Entry("python:3.13", "docker.io/library/python", was, None, (), None, None)
    update_ledger(paths, "x", lambda ledger: replace(
        ledger, bases={service: {"python:3.13": base}}))
    assert rebuild_installed_locked(
        paths, "x", {service: {"python:3.13": new}},
        hows={service: {"python:3.13": "cooldown"}}, strategy="leave_broken") != 0
    failed = "base image rebuild failed"
    entries = query_log(paths).entries
    mine = [e for e in entries if e["project"] == "x"]
    assert not _names_it(json.dumps(mine)), mine
    (entry,) = [e["msg"] for e in mine if failed in e["msg"]]
    assert "production runs as it did" in entry and "log entries before this one" in entry
    (whole,) = [e["msg"] for e in entries if e["project"] is None and failed in e["msg"]]
    assert _names_it(whole) and _names_it(clashing[-1])


# Where the refusal is shown, the owner still reads which project it is.

def _raises(error: Exception):
    raise error


SHOWN = {
    "a command": lambda paths, error, out: (report_refusal(error), out().err)[1],
    "a fleet loop": lambda paths, error, out: (
        report_project_failure("status", "x", error, paths), out().err.splitlines()[0])[1],
    "an MCP or TUI result": lambda paths, error, out: "\n".join(
        capture_tool_call(lambda: _raises(error))["messages"]),
    "validate": lambda paths, error, out: (run_validate("x", paths), out().err)[1],
}


@pytest.mark.parametrize("by_key", [True, False], ids=["project key", "owner"])
@pytest.mark.parametrize("show", SHOWN.values(), ids=SHOWN)
def test_where_a_refusal_is_shown(paths, clashing, monkeypatch, capfd, show, by_key):
    if by_key:
        monkeypatch.setenv(SESSION_VAR, "1")
    error = _intake_refusal(paths)
    capfd.readouterr()
    text = show(paths, error, capfd.readouterr)
    assert _names_it(text) is not by_key and (ANOTHER in text) is by_key, text
