# SPDX-License-Identifier: Apache-2.0
"""Invariants of the full registry, and the handler discipline."""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from boxmunge import cli
from boxmunge.access.presets import PRESETS
from boxmunge.api.actions import build_registry
from boxmunge.api.dev.fixture_host import FixtureHost
from boxmunge.api.jobs import JobStore
from boxmunge.api.principal import Principal, PrincipalKind, Tier, refusal
from boxmunge.api.schema import schema_types
from tests.api.fakes import make_invoker, registry_results

REPO = Path(__file__).resolve().parents[2]
API_SRC = REPO / "src" / "boxmunge" / "api"
REGISTRY = build_registry()

WALL_ACTIONS = {"walls.create", "walls.extend", "walls.allow", "walls.link", "walls.end"}
# The UI-role dashboard's own screen listing: inline, session-proof only.
WALL_READS = {"walls.list"}

THEME_READS = {"themes.list", "themes.asset"}
# UI-role box settings: passkey-per-use writes run by the setup helper, and a
# session-proof read and test send.
SETTINGS_WRITES = {"settings.set_offsite", "settings.clear_offsite", "settings.set_alerts",
                   "settings.clear_alerts", "settings.set_alert_channel",
                   "settings.clear_alert_channel"}
SETTINGS_READS = {"settings.get"}
SETTINGS_SESSION = {"settings.test_alerts", "settings.test_alert_channel"}

PHASE_A_ACTIONS = {
    "appearance.get", "platform.info", "status.get", "projects.list", "health.get", "metrics.get",
    "traffic.get", "shield.get", "usage.get", "schedule.get",
    "project.get", "project.health", "inbox.list",
    "project.logs", "oplog.query",
    "domains.list", "domain.lookup", "project.tls_log",
    "security.summary", "security.project",
    "supply_chain.summary", "supply_chain.project",
    "backups.list", "jobs.list", "job.get", "job.events",
}
RELEASE_ACTIONS = {
    "project.stage", "project.promote", "project.unstage", "project.deploy", "project.rollback",
}
RUNTIME_ACTIONS = {"project.pause", "project.resume", "project.backup", "project.restore",
                   "project.certs_retry", "project.rescan"}
DECISION_ACTIONS = {"supply_chain.pin", "supply_chain.unpin", "supply_chain.approve",
                    "supply_chain.untrust"}
GOVERN_DECISIONS = {"supply_chain.skip_cooldown", "supply_chain.accept_drift",
                    "supply_chain.trust"}
GOVERN_JOBS = {"project.recover", "project.abandon_install"} | GOVERN_DECISIONS
# Host-wide: no project, so no job and no project lock; supervisor_only, inline.
GOVERN_HOST = {"supply_chain.trust_host", "supply_chain.untrust_host"}
# The key that calls asks about itself; the approval is the supervisor's.
ACCESS_READS = {"access.whoami", "access.requests"}
ACCESS_ACTIONS = ACCESS_READS | {"access.request", "access.approve"}
GOVERN_IDENTITY = {f"identity.{n}" for n in ("realms", "status", "rotate_secret", "invite", "members",
                                              "disable", "enable", "reinvite")}


# Every action and what it touches. A new action is added here with its scope;
# "box" is the owner's and is the answer when in doubt.
SCOPES = {
    "project": {
        "project.get", "project.health", "project.logs", "project.tls_log", "project.stage",
        "project.unstage", "project.promote", "project.deploy", "project.rollback",
        "project.pause", "project.resume", "project.backup", "project.restore",
        "project.certs_retry", "project.rescan", "project.rehearse", "project.recover", "project.abandon_install",
        "backups.list", "security.project", "supply_chain.project", "supply_chain.approve",
        "supply_chain.pin", "supply_chain.unpin", "supply_chain.untrust", "supply_chain.trust",
        "supply_chain.skip_cooldown", "supply_chain.accept_drift", "identity.status",
        "identity.rotate_secret", "app.catalog", "app.data", "app.action"},
    "filtered": {
        "status.get", "projects.list", "jobs.list", "job.get", "job.events", "oplog.query",
        "security.summary", "supply_chain.summary", "domains.list", "domain.lookup",
        "inbox.list", "platform.info", *ACCESS_READS, "access.request"},
    "box": WALL_ACTIONS | WALL_READS | THEME_READS | SETTINGS_WRITES | SETTINGS_READS
    | SETTINGS_SESSION | GOVERN_HOST | {
        "appearance.get", "appearance.set", "health.get", "metrics.get", "schedule.get",
        "sessions.end", "shield.get", "traffic.get", "usage.get", "identity.realms",
        "identity.members", "identity.invite", "identity.enable", "identity.disable",
        "identity.reinvite", "access.approve"},
}


def test_every_action_has_its_scope() -> None:
    declared = {scope: {a.name for a in REGISTRY.actions() if a.scope == scope} for scope in SCOPES}
    assert declared == SCOPES


def test_a_preset_allows_no_box_action() -> None:
    for preset in PRESETS.values():
        assert not {a.name for a in REGISTRY.actions()
                    if a.scope == "box" and preset.allows_action(a.name)}


def _subschemas(schema: dict, path: str = "$"):
    yield path, schema
    for name, sub in schema.get("properties", {}).items():
        yield from _subschemas(sub, f"{path}.{name}")
    if "items" in schema:
        yield from _subschemas(schema["items"], f"{path}[]")


def test_the_registry_holds_exactly_the_known_actions() -> None:
    assert {a.name for a in REGISTRY.actions()} == (
        PHASE_A_ACTIONS | THEME_READS | WALL_ACTIONS | WALL_READS | RELEASE_ACTIONS | RUNTIME_ACTIONS | DECISION_ACTIONS
        | GOVERN_JOBS | GOVERN_HOST | GOVERN_IDENTITY | SETTINGS_WRITES | SETTINGS_READS | SETTINGS_SESSION
        | ACCESS_ACTIONS | {"app.catalog", "app.data", "app.action", "sessions.end", "appearance.set", "project.rehearse"})
    observe = [a for a in REGISTRY.actions() if a.tier is Tier.OBSERVE]
    assert {a.name for a in observe} == (PHASE_A_ACTIONS | THEME_READS | WALL_READS | SETTINGS_READS
                                         | ACCESS_READS | {"app.catalog", "app.data"})
    assert all(a.kinds == frozenset({PrincipalKind.PLUGIN}) for a in observe
               if a.name in WALL_READS | SETTINGS_READS)
    assert not any(a.job or a.locks for a in observe if not a.name.startswith("app."))
    assert all(a.locks == () for a in observe if a.name.startswith("app."))


def test_every_operate_action_is_a_job_with_the_project_lock() -> None:
    """The job worker takes the project lock for the handler, which never
    takes it; the action names the command the operator runs instead."""
    operate = [a for a in REGISTRY.actions() if a.tier is Tier.OPERATE]
    assert {a.name for a in operate} == (RELEASE_ACTIONS | RUNTIME_ACTIONS | DECISION_ACTIONS | WALL_ACTIONS
                                         | SETTINGS_WRITES | SETTINGS_SESSION
                                         | {"app.action", "sessions.end", "appearance.set", "access.request",
                                            "project.rehearse"})
    govern = [a for a in REGISTRY.actions() if a.tier is Tier.GOVERN]
    assert {a.name for a in govern} == GOVERN_JOBS | GOVERN_HOST | GOVERN_IDENTITY | {"access.approve"}
    for action in operate + govern:
        if action.name in WALL_ACTIONS | SETTINGS_WRITES | SETTINGS_SESSION | {"app.action", "sessions.end", "appearance.set"}:
            assert action.kinds == frozenset({PrincipalKind.PLUGIN})
        else:
            if action.name in GOVERN_IDENTITY:
                assert action.cli == "identity", action.name
            assert action.cli is not None, action.name
        if action.name in WALL_ACTIONS | SETTINGS_WRITES:
            from boxmunge.api.risk import Risk
            assert not action.job and action.locks == () and action.risk is Risk.HIGH
            continue
        if action.name in ACCESS_ACTIONS:
            # Inline: the request store and the access file have locks of their own.
            assert (action.job, action.locks) == (False, ()), action.name
            assert action.supervisor_only is (action.name == "access.approve"), action.name
            continue
        if action.name in SETTINGS_SESSION:
            # A test alert with the saved keys: inline, the login session only.
            from boxmunge.api.risk import Risk
            assert not action.job and action.locks == () and action.risk is Risk.LOW
            continue
        if action.name == "appearance.set":
            # Root writes cosmetic private state inline after a UI session check.
            # Its scope is the box, independent of project-tier coverage.
            from boxmunge.api.risk import Risk
            assert not action.job and action.locks == () and action.risk is Risk.LOW
            continue
        if action.name == "sessions.end":
            # Root mutates its private session store under that store's lock.
            # A pinned random session id has no project and cannot be rebound.
            assert action.job and action.locks == () and action.risk is not None
            continue
        if action.name == "project.rehearse":
            # Reads the live project only: the run takes the project lock itself,
            # while it copies, so a deploy never waits half an hour for it.
            assert (action.job, action.locks, action.resolve) == (True, (), None)
            continue
        if action.name in GOVERN_IDENTITY:
            # Inline calls to the root identity helper over SSH; the project lock only
            # for the two project-scoped actions.
            assert not action.job and not action.supervisor_only, action.name
            assert action.locks == (("project",) if action.name in {
                "identity.status", "identity.rotate_secret"} else ()), action.name
            continue
        if action.name in GOVERN_HOST:
            assert (action.job, action.locks, action.supervisor_only, action.agent_allowed) \
                == (False, (), True, False), action.name
            continue
        assert (action.job, action.locks) == (True, ("project",)), action.name


@pytest.mark.parametrize("action", REGISTRY.actions(), ids=lambda a: a.name)
def test_every_object_schema_is_closed(action) -> None:
    for label, schema in (("params", action.params), ("result", action.result)):
        for path, sub in _subschemas(schema):
            # A job record's result is closed by the named action's own
            # result schema, which this same test walks.
            if "object" in schema_types(sub) and "x-result-of-action" not in sub:
                assert sub.get("additionalProperties") is False, f"{label} {path}"


@pytest.mark.parametrize("action", REGISTRY.actions(), ids=lambda a: a.name)
def test_every_action_cli_names_a_real_command(action) -> None:
    assert action.cli is None or action.cli in cli.COMMANDS


@pytest.mark.parametrize("grant", sorted(Tier, key=lambda t: t.rank), ids=lambda t: t.value)
@pytest.mark.parametrize("kind", [PrincipalKind.PLUGIN, PrincipalKind.ASSISTANT])
def test_no_plugin_or_assistant_reaches_govern_or_platform(kind, grant) -> None:
    try:
        principal = Principal(kind, "webui", grant)
    except ValueError:
        return  # the grant itself is refused
    for tier in (Tier.GOVERN, Tier.PLATFORM):
        for agent_allowed in (False, True):
            assert refusal(principal, tier, agent_allowed=agent_allowed) is not None


def test_catalog_is_json(paths) -> None:
    catalog = make_invoker(paths).catalog(Principal.plugin("webui"))
    assert {entry["name"] for entry in json.loads(json.dumps(catalog))} == (
        PHASE_A_ACTIONS | THEME_READS | WALL_READS | SETTINGS_READS)


def _forbidden_calls(path: Path) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(path.read_text())):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in ("print", "exit", "quit"):
            found.append(f"{path.name}:{node.lineno} {func.id}()")
        if (isinstance(func, ast.Attribute) and func.attr == "exit"
                and isinstance(func.value, ast.Name) and func.value.id in ("sys", "os")):
            found.append(f"{path.name}:{node.lineno} {func.value.id}.exit()")
    return found


def test_api_code_never_prints_or_exits() -> None:
    modules = [p for p in API_SRC.rglob("*.py") if p.name != "apid.py"]
    assert len(modules) > 10
    assert [call for module in modules for call in _forbidden_calls(module)] == []


def _sweep_calls(paths) -> list[tuple[str, dict]]:
    job_id = JobStore(paths, result_schemas=registry_results).recent().jobs[0]["id"]
    return [
        ("appearance.get", {}), ("platform.info", {}), ("status.get", {}), ("projects.list", {}), ("health.get", {}),
        ("metrics.get", {}), ("traffic.get", {}), ("shield.get", {}),
        ("usage.get", {"window": "24h"}), ("schedule.get", {}),
        ("project.get", {"project": "shop"}), ("project.get", {"project": "newapp"}),
        ("project.health", {"project": "wiki"}),
        ("inbox.list", {}),
        ("project.logs", {"project": "shop", "service": "worker", "tail": 3}),
        ("oplog.query", {"level": "error"}),
        ("domains.list", {}), ("domain.lookup", {"domain": "shop.example.test"}),
        ("project.tls_log", {"project": "shop"}),
        ("security.summary", {}), ("security.project", {"project": "billing"}),
        ("supply_chain.summary", {}), ("supply_chain.project", {"project": "shop"}),
        ("backups.list", {"project": "shop"}),
        ("jobs.list", {}), ("job.get", {"id": job_id}), ("job.events", {"id": job_id}),
    ]


def test_every_action_runs_silently_against_the_fixture(fixture_paths, capfd) -> None:
    invoker = make_invoker(fixture_paths, host=FixtureHost(fixture_paths))
    calls = _sweep_calls(fixture_paths)
    assert {name for name, _ in calls} == PHASE_A_ACTIONS
    for name, params in calls:
        invoker.invoke(name, params, Principal.plugin("webui"))
    assert capfd.readouterr() == ("", "")


_TIMESTAMPISH = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def test_every_timestamp_any_action_returns_is_utc_with_a_z(fixture_paths) -> None:
    """One format for every action: ISO 8601, UTC, trailing Z."""
    invoker = make_invoker(fixture_paths, host=FixtureHost(fixture_paths))
    bad = []
    for name, params in _sweep_calls(fixture_paths):
        data = invoker.invoke(name, params, Principal.plugin("webui")).data
        if name == "project.logs":
            continue  # container log lines are text, timestamps inside them are not fields
        bad += [(name, s) for s in _strings(data)
                if _TIMESTAMPISH.match(s) and not _TIMESTAMP.fullmatch(s)]
    assert bad == []


def _result_of_action_sites(schema: dict, path: str = "$", parent: dict | None = None,
                            name: str | None = None):
    if "x-result-of-action" in schema:
        yield path, name, parent
    for prop, sub in schema.get("properties", {}).items():
        yield from _result_of_action_sites(sub, f"{path}.{prop}", schema, prop)
    if "items" in schema:
        yield from _result_of_action_sites(schema["items"], f"{path}[]", schema, None)


def test_result_of_action_appears_only_on_job_records() -> None:
    sites = {}
    for action in REGISTRY.actions():
        for label, schema in (("params", action.params), ("result", action.result)):
            for path, name, parent in _result_of_action_sites(schema):
                assert name == "result" and "action" in parent["properties"], (action.name, path)
                sites.setdefault(action.name, []).append(f"{label} {path}")
    assert sites == {"job.get": ["result $.result"], "jobs.list": ["result $.jobs[].result"]}


_ENUM_VALUE = re.compile(r"[a-z0-9_]+")


@pytest.mark.parametrize("action", REGISTRY.actions(), ids=lambda a: a.name)
def test_every_published_enum_value_is_a_lowercase_machine_value(action) -> None:
    """Display spellings (Critical, NETWORK, at-risk) stay in the CLI; the
    API publishes one spelling a client can switch on."""
    bad = []
    for label, schema in (("params", action.params), ("result", action.result)):
        for path, sub in _subschemas(schema):
            for value in [*sub.get("enum", []), *([sub["const"]] if "const" in sub else [])]:
                if (action.name in WALL_ACTIONS and label == 'params' and path == '$.days'
                        and sub['type'] == 'integer' and type(value) is int):
                    continue
                if value is not None and not (isinstance(value, str)
                                              and _ENUM_VALUE.fullmatch(value)):
                    bad.append(f"{label} {path}: {value!r}")
    assert bad == []
