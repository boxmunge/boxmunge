# SPDX-License-Identifier: Apache-2.0
"""The supply-chain command: its views, its decision verbs and their usage."""
from __future__ import annotations

import pytest

from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action, Registry
from boxmunge.api.schema import STRING, obj
from boxmunge.commands import supply_chain_cmd, supply_chain_decide
from boxmunge.commands.help import HELP_TEXT
from boxmunge.commands.supply_chain_decide import DECISION_VERBS
from boxmunge.commands.usage import USAGE
from tests.access_helpers import OWNER
from tests.api.fakes import read_audit
from tests.test_commands.test_job_cmd import _Runner, _use, box  # noqa: F401 (fixture)

pytestmark = pytest.mark.usefixtures("owner_session")

DIGEST = "sha256:" + "a" * 64


def _exit_code(call) -> int:
    with pytest.raises(SystemExit) as exc:
        call()
    return exc.value.code


@pytest.fixture
def views(monkeypatch):
    calls = []
    monkeypatch.setattr(supply_chain_cmd, "run_view",
                        lambda paths, project, as_json: calls.append((project, as_json)) or 0)
    return calls


@pytest.fixture
def decisions(root_session, monkeypatch):
    calls = []
    monkeypatch.setattr(supply_chain_decide, "run_decision",
                        lambda name, params, paths, principal, command: calls.append(
                            (name, params, principal.id)) or 0)
    return calls


@pytest.mark.parametrize("argv, expected", [
    ([], (None, False)), (["--json"], (None, True)),
    (["myapp"], ("myapp", False)), (["myapp", "--json"], ("myapp", True)),
    (["--json", "myapp"], ("myapp", True)),
])
def test_views_json_flag(views, argv, expected) -> None:
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 0
    assert views == [expected]


@pytest.mark.parametrize("argv", [
    ["frobnicate", "myapp"], ["frobnicate", "myapp", "db"], ["unpinned", "myapp", "db"],
])
def test_unknown_verb_exit_2(views, decisions, argv, capsys) -> None:
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 2
    err = capsys.readouterr().err
    assert f"unknown supply-chain verb {argv[0]!r}" in err
    assert "approve, pin, unpin, skip-cooldown, accept-drift, trust, untrust" in err
    assert views == [] and decisions == []


TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"
ATTESTATION = "Checked the release workflow at https://github.com/example/app and its docs."
IDENTITY_ARGV = ["--issuer", "https://token.actions.githubusercontent.com",
                 "--subject-regexp", "^https://github\\.com/example/.+$",
                 "--match-prefix", "ghcr.io/example/"]
IDENTITY_PARAMS = {"issuer": IDENTITY_ARGV[1], "subject_regexp": IDENTITY_ARGV[3],
                   "match_prefix": IDENTITY_ARGV[5]}


def test_every_verb_has_usage() -> None:
    usage = USAGE["supply-chain"]
    assert set(DECISION_VERBS) == {"approve", "pin", "unpin", "skip-cooldown", "accept-drift",
                                   "trust", "untrust"}
    for verb in DECISION_VERBS:
        assert f"boxmunge supply-chain {verb}" in usage, verb
        assert f"supply-chain {verb}" in HELP_TEXT, verb
    assert "boxmunge supply-chain [<project>] [--json]" in usage


@pytest.mark.parametrize("argv, action, params", [
    (["pin", "myapp", "db", "--reason", "hold for the migration"], "supply_chain.pin",
     {"project": "myapp", "service": "db", "reason": "hold for the migration"}),
    (["unpin", "myapp", "db"], "supply_chain.unpin", {"project": "myapp", "service": "db"}),
    (["approve", "myapp"], "supply_chain.approve", {"project": "myapp"}),
    (["approve", "myapp", "db"], "supply_chain.approve", {"project": "myapp", "service": "db"}),
    (["skip-cooldown", "myapp", "--reason", "fix"], "supply_chain.skip_cooldown",
     {"project": "myapp", "reason": "fix"}),
    (["skip-cooldown", "myapp", "db", "--reason", "fix", "--digest", DIGEST],
     "supply_chain.skip_cooldown",
     {"project": "myapp", "service": "db", "reason": "fix", "digest": DIGEST}),
    (["accept-drift", "myapp", "web", "--reason", "hotfix"], "supply_chain.accept_drift",
     {"project": "myapp", "service": "web", "reason": "hotfix"}),
    (["trust", "myapp", "Example", *IDENTITY_ARGV, "--reason", "ours",
      "--attestation", ATTESTATION], "supply_chain.trust",
     {"project": "myapp", "name": "Example", **IDENTITY_PARAMS, "reason": "ours",
      "attestation": ATTESTATION}),
    (["trust", "--host", "Example", *IDENTITY_ARGV, "--reason", "ours"],
     "supply_chain.trust_host", {"name": "Example", **IDENTITY_PARAMS, "reason": "ours"}),
    (["trust", "myapp", "Example", *IDENTITY_ARGV, "--source-repository", "example/app",
      "--reason", "ours", "--attestation", ATTESTATION], "supply_chain.trust",
     {"project": "myapp", "name": "Example", **IDENTITY_PARAMS,
      "source_repository": "example/app", "reason": "ours", "attestation": ATTESTATION}),
    (["untrust", "myapp", TRUST_ID], "supply_chain.untrust",
     {"project": "myapp", "id": TRUST_ID}),
    (["untrust", TRUST_ID, "--host"], "supply_chain.untrust_host", {"id": TRUST_ID}),
])
def test_each_verb_runs_its_action(decisions, argv, action, params) -> None:
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 0
    assert decisions == [(action, params, OWNER)]


@pytest.mark.parametrize("argv, says", [
    (["pin", "myapp", "db"], "pin needs --reason <text>"),
    (["skip-cooldown", "myapp"], "skip-cooldown needs --reason <text>"),
    (["unpin", "myapp"], "missing required argument"),
    (["approve", "myapp", "db", "web"], "unexpected argument(s): web"),
    (["unpin", "myapp", "db", "--reason", "x"], "unknown argument: --reason"),
    (["pin", "myapp", "db", "--reason", "x", "--json"], "unknown argument: --json"),
    (["approve", "Bad_Name"], "Bad_Name"),
    (["trust", "myapp", "Example", *IDENTITY_ARGV, "--reason", "x"], "--attestation"),
    (["trust", "--host", "Example", *IDENTITY_ARGV, "--reason", "x", "--attestation",
      ATTESTATION], "--attestation is for a project trust"),
    (["trust", "myapp", "Example", "--reason", "x", "--attestation", ATTESTATION],
     "--issuer"),
    (["trust", "--host", "myapp", "Example", *IDENTITY_ARGV, "--reason", "x"],
     "trust takes --host <name>, or <project> <name>"),
    (["untrust", "myapp"], "untrust takes --host <decision id>, or <project> <decision id>"),
    (["skip-cooldown", "myapp", "--reason", "x", "--issuer", "https://a.example"],
     "unknown argument: --issuer"),
])
def test_verb_usage_errors_exit_2(decisions, argv, says, capsys) -> None:
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 2
    err = capsys.readouterr().err
    assert says in err and "Usage: boxmunge supply-chain" in err
    assert decisions == []


@pytest.mark.parametrize("verb, action", [("skip-cooldown", "supply_chain.skip_cooldown"),
                                          ("accept-drift", "supply_chain.accept_drift")])
def test_govern_verbs_outside_root_name_the_sudo_form(box, monkeypatch, capsys,  # noqa: F811
                                                      verb, action) -> None:
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    argv = [verb, "myapp", "--reason", "it is fine"]
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 1
    assert capsys.readouterr().err == (
        f"ERROR: forbidden: {action} is supervisor-only: run it as the supervisor account: "
        f"sudo boxmunge-server supply-chain {verb} myapp --reason 'it is fine'\n")
    assert [(r["action"], r["outcome"]) for r in read_audit(box)] == [(action, "refused")]


def _pin_registry(handler) -> Registry:
    registry = Registry()
    registry.register(Action(
        name="supply_chain.pin", tier=Tier.OPERATE, scope="project", summary="Pin.",
        params=obj({"project": STRING, "service": STRING, "reason": STRING}),
        result=obj({}), handler=handler, locks=("project",), job=True, cli="supply-chain"))
    return registry


def test_a_verb_queues_its_job_and_follows_it(box, monkeypatch, capsys) -> None:  # noqa: F811
    def pin(params, ctx):
        print(f"pinned {params['service']}", flush=True)
        return {}
    registry = _pin_registry(pin)
    _use(monkeypatch, registry)
    _Runner(box, registry, monkeypatch)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    argv = ["pin", "myapp", "db", "--reason", "hold"]
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 0
    lines = capsys.readouterr().out.splitlines()
    job_id = next(box.jobs_dir.glob("*.json")).stem
    assert lines[0] == f"job {job_id} queued"
    assert "pinned db" in lines
    assert lines[-2:] == [f"job {job_id} succeeded", "result: {}"]
    accepted = [r for r in read_audit(box) if r["outcome"] == "accepted"]
    assert [(r["action"], r["principal"]) for r in accepted] == [
        ("supply_chain.pin", OWNER)]


def test_a_refused_verb_prints_the_reason_exit_1(box, monkeypatch, capsys) -> None:  # noqa: F811
    _use(monkeypatch, _pin_registry(lambda params, ctx: {}))
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    argv = ["pin", "nope", "db", "--reason", "hold"]
    assert _exit_code(lambda: supply_chain_cmd.cmd_supply_chain(argv)) == 1
    assert capsys.readouterr().err.startswith("ERROR: not_found: ")
