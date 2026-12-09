# SPDX-License-Identifier: Apache-2.0
"""Runtime actions: project.pause, resume, backup, restore (operate) and
project.recover, abandon_install (govern).

Each is a job over a lock-free *_locked core: the job worker holds the
project lock, so a handler that reaches for it fails these tests.
"""
from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import pytest

import boxmunge.commands.backup_cmd as backup_cmd
import boxmunge.commands.pause_cmd as pause_cmd
import boxmunge.commands.recover_cmd as recover_cmd
import boxmunge.commands.restore as restore
import boxmunge.commands.resume_cmd as resume_cmd
from boxmunge.api.actions import build_registry, operate_runtime
from boxmunge.api.context import ActionContext
from boxmunge.api.job_capture import CoreFailed
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.backup_source import BackupSource
from boxmunge.commands.deploy import deploy_locked
from boxmunge.pause import awaiting_deploy, is_paused, mark_pause_complete, write_paused_state
from boxmunge.project_registry import add_project
from boxmunge.release_txn import load_txn
from boxmunge.snapshot_trust import TrustOptions
from boxmunge.state import read_state, write_state
from tests.api.fakes import StubHost, make_invoker, registry_results
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2
from tests.test_commands.test_restore_cmd import _setup_project
from tests.test_lifecycle_locks import _setup
from tests.txn_helpers import docker_off

NAME = "myapp"
KEY = "bmsig-ed25519:" + "A" * 43
REGISTRY = build_registry()
CLIS = {
    "project.pause": "pause", "project.resume": "resume", "project.backup": "backup",
    "project.restore": "restore", "project.recover": "recover",
    "project.abandon_install": "prod-deploy",
}
CORES = {
    "project.pause": "pause_locked", "project.resume": "resume_locked",
    "project.backup": "snapshot_locked", "project.restore": "restore_locked",
    "project.recover": "recover_locked", "project.abandon_install": "abandon_locked",
}
GOVERN = ("project.recover", "project.abandon_install")


def _ctx(paths, released: list | None = None) -> ActionContext:
    return ActionContext(principal=Principal.operator(), paths=paths, host=StubHost(),
                         result_schemas=registry_results,
                         after_release=None if released is None else released.append)


def _run(paths, name: str, released: list | None = None, **params) -> dict:
    action = REGISTRY.get(name)
    params = {"project": NAME, **params}
    assert validate(action.params, params) == []
    data = action.handler(params, _ctx(paths, [] if released is None else released))
    assert validate(action.result, data, result_schemas=registry_results) == []
    return data


def _resume_patches(stack: ExitStack, smoke=(True, "")) -> None:
    for target in ("pull_by_digest", "local_image", "caddy_reload", "prepare_caddy_config",
                   "prepare_compose_override", "release_restart_policies"):
        stack.enter_context(patch.object(resume_cmd, target))
    stack.enter_context(patch("boxmunge.compose_guard.compose_up"))
    stack.enter_context(patch.object(resume_cmd, "run_smoke", return_value=smoke))


def _pause_case(tmp_path, paths, stack):
    paths = _setup(tmp_path)
    for target in ("caddy_reload", "compose_stop", "hold_restart_policies"):
        stack.enter_context(patch.object(pause_cmd, target))
    return paths, {}, lambda: is_paused(NAME, paths)


def _resume_case(tmp_path, paths, stack):
    paths = _setup(tmp_path)
    write_paused_state(NAME, paths)
    _resume_patches(stack)
    return paths, {}, lambda: not is_paused(NAME, paths)


def _backup_case(tmp_path, paths, stack):
    _setup_project(paths)
    snap = paths.project_backups(NAME) / f"{NAME}-2026-11-15T020000.tar.gz.age"
    inner = stack.enter_context(patch.object(
        backup_cmd, "_run_backup_inner", return_value=backup_cmd.BackupResult(0, snapshot=snap)))
    return paths, {"snapshot": snap.name}, lambda: inner.call_count == 1


def _restore_case(tmp_path, paths, stack):
    _setup_project(paths)
    inner = stack.enter_context(patch.object(restore, "_run_restore_inner", return_value=0))
    return paths, {}, lambda: inner.call_count == 1


def _recover_case(tmp_path, paths, stack):
    paths = _setup(tmp_path)
    write_state(paths.project_health_state(NAME), {"status": "critical_stopped"})
    stack.enter_context(patch("boxmunge.compose_guard.compose_up"))
    for target in ("caddy_reload", "prepare_caddy_config", "prepare_compose_override"):
        stack.enter_context(patch.object(recover_cmd, target))
    stack.enter_context(patch.object(recover_cmd, "run_smoke", return_value=(True, "")))
    return paths, {}, lambda: read_state(paths.project_health_state(NAME))["status"] == "ok"


def _abandon_case(tmp_path, paths, stack):
    """v1 deployed, then v2's install fails before its hook: abandonable."""
    add_project(NAME, paths)
    place_bundle(paths, timestamp=V1, files={"VERSION": "v1\n"})
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    with docker_off():
        assert deploy_locked(NAME, paths, ref=V1) == 0
        with patch("boxmunge.commands.deploy_tree.install_release",
                   side_effect=OSError("disk full")):
            assert deploy_locked(NAME, paths, ref=V2) == 1
    assert load_txn(paths, NAME) is not None
    return paths, {}, lambda: load_txn(paths, NAME) is None and (
        paths.project_dir(NAME) / "VERSION").read_text() == "v1\n"


CASES = {
    "project.pause": _pause_case, "project.resume": _resume_case,
    "project.backup": _backup_case, "project.restore": _restore_case,
    "project.recover": _recover_case, "project.abandon_install": _abandon_case,
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_each_runtime_handler_runs_its_core_with_the_lock_patched_to_raise(
        tmp_path, paths, lock_attempts, name) -> None:
    with ExitStack() as stack:
        paths, expected, done = CASES[name](tmp_path, paths, stack)
        assert _run(paths, name) == expected
        assert done()


def test_resume_smoke_failure_alerts_after_release_not_during(tmp_path, lock_attempts) -> None:
    paths = _setup(tmp_path)
    write_paused_state(NAME, paths)
    released: list = []
    with ExitStack() as stack, patch.object(resume_cmd, "notify") as notify:
        _resume_patches(stack, smoke=(False, "HTTP 502 on /"))
        assert _run(paths, "project.resume", released) == {}
        notify.assert_not_called()
        [after] = released
        after()
    notify.assert_called_once()
    assert "HTTP 502 on /" in notify.call_args.args[2]
    assert not is_paused(NAME, paths)


def test_resume_with_a_passing_smoke_registers_nothing(tmp_path, lock_attempts) -> None:
    paths = _setup(tmp_path)
    write_paused_state(NAME, paths)
    released: list = []
    with ExitStack() as stack:
        _resume_patches(stack)
        _run(paths, "project.resume", released)
    assert released == []


def test_resume_no_start_hands_to_deploy(tmp_path, lock_attempts) -> None:
    paths = _setup(tmp_path)
    write_paused_state(NAME, paths)
    mark_pause_complete(NAME, paths)
    with patch.object(operate_runtime, "resume_locked") as resume:
        assert _run(paths, "project.resume", no_start=True) == {}
    resume.assert_not_called()
    assert is_paused(NAME, paths) and awaiting_deploy(NAME, paths)


def test_resume_both_flags_is_invalid_params(paths) -> None:
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke(
            "project.resume", {"project": NAME, "no_start": True,
                               "skip_security_checks": True}, Principal.operator())
    assert excinfo.value.code is ErrorCode.INVALID_PARAMS
    assert excinfo.value.message == ("no_start starts nothing, so it takes no "
                                     "skip_security_checks")


def test_backup_result_names_the_snapshot(paths, monkeypatch) -> None:
    snap = Path("/backups") / f"{NAME}-2026-11-15T020000.tar.gz.age"
    monkeypatch.setattr(operate_runtime, "snapshot_locked",
                        lambda p, pa: backup_cmd.BackupResult(0, snapshot=snap))
    with patch.object(backup_cmd, "clear_probation_if_active") as probation:
        assert _run(paths, "project.backup") == {"snapshot": snap.name}
    probation.assert_not_called()


def _quarantined(paths) -> None:
    write_state(paths.project_quarantine_state(NAME), {"cve_id": "CVE-2099-0001"})


def _type_none(paths) -> None:
    manifest = paths.project_manifest(NAME)
    manifest.write_text(manifest.read_text().replace("type: db-dump", "type: none"))


def _source_skips(alert: bool):
    def setup(paths, monkeypatch) -> None:
        monkeypatch.setattr(backup_cmd, "backup_source", lambda p, n: BackupSource(
            None, skip="the first deploy (myapp-v1) is not running yet", alert=alert))
        monkeypatch.setattr(backup_cmd, "notify", lambda *a, **k: None)
    return setup


@pytest.mark.parametrize("setup, why", [
    (lambda paths, mp: _quarantined(paths), "it is CVE-quarantined"),
    (lambda paths, mp: _type_none(paths), "no backup configured (type: none)"),
    (_source_skips(alert=False), "the first deploy (myapp-v1) is not running yet"),
    (_source_skips(alert=True), "the first deploy (myapp-v1) is not running yet"),
], ids=["quarantined", "type-none", "source-skip", "source-skip-alerted"])
def test_a_backup_that_wrote_no_snapshot_fails_naming_the_cores_reason(
        paths, monkeypatch, lock_attempts, setup, why) -> None:
    """The real core says why it wrote none; the job reports exactly that."""
    _setup_project(paths)
    setup(paths, monkeypatch)
    with patch.object(backup_cmd, "_run_backup_inner") as inner, \
            pytest.raises(RuntimeError) as excinfo:
        _run(paths, "project.backup")
    inner.assert_not_called()
    assert str(excinfo.value).startswith(f"The backup of {NAME} wrote no snapshot: {why}")


def test_a_core_result_without_a_snapshot_or_a_reason_breaks_the_contract(
        paths, monkeypatch) -> None:
    monkeypatch.setattr(operate_runtime, "snapshot_locked",
                        lambda p, pa: backup_cmd.BackupResult(0))
    with pytest.raises(RuntimeError, match="neither a snapshot nor why it wrote none"):
        _run(paths, "project.backup")


def test_backup_all_still_excuses_only_a_skip_that_did_not_alert() -> None:
    assert backup_cmd.BackupResult(0, skipped="type none").excused
    assert not backup_cmd.BackupResult(0, skipped="ambiguous", cause="ambiguous").excused
    assert not backup_cmd.BackupResult(0, snapshot=Path("/b/s.age")).excused


def test_resume_outside_the_worker_fails_before_touching_the_project(
        paths, monkeypatch) -> None:
    calls: list = []
    monkeypatch.setattr(operate_runtime, "resume_locked", lambda *a: calls.append(a))
    with pytest.raises(RuntimeError, match="after_release"):
        REGISTRY.get("project.resume").handler({"project": NAME}, _ctx(paths, None))
    assert calls == []


def test_a_blank_pause_reason_is_refused_before_anything_runs(paths) -> None:
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke("project.pause", {"project": NAME, "reason": "  "},
                                   Principal.operator())
    assert excinfo.value.code is ErrorCode.INVALID_PARAMS
    assert "reason is blank" in excinfo.value.message


@pytest.mark.parametrize("name, params, args, kwargs", [
    ("project.pause", {"reason": "migrating", "no_snapshot": True},
     (NAME, "PATHS", "migrating"), {"no_snapshot": True}),
    ("project.pause", {}, (NAME, "PATHS", None), {"no_snapshot": False}),
    ("project.restore", {"snapshot": "s.tar.gz.age", "no_safety_snapshot": True},
     (NAME, "PATHS", "s.tar.gz.age"), {"safety_snapshot": False, "trust": TrustOptions()}),
    ("project.restore", {}, (NAME, "PATHS", None),
     {"safety_snapshot": True, "trust": TrustOptions()}),
    ("project.restore", {"snapshot": "s.tar.gz.age", "allow_unsigned": True, "trust_key": KEY},
     (NAME, "PATHS", "s.tar.gz.age"),
     {"safety_snapshot": True, "trust": TrustOptions(allow_unsigned=True, trust_key=KEY)}),
    ("project.resume", {"skip_security_checks": True}, (NAME, "PATHS", True), {}),
    ("project.resume", {}, (NAME, "PATHS", False), {}),
])
def test_each_core_gets_the_flags(paths, monkeypatch, name, params, args, kwargs) -> None:
    calls: list = []
    rc = (0, None) if name == "project.resume" else 0
    monkeypatch.setattr(operate_runtime, CORES[name],
                        lambda *a, **k: calls.append((a, k)) or rc)
    _run(paths, name, **params)
    expected = tuple(paths if a == "PATHS" else a for a in args)
    assert calls == [(expected, kwargs)]


@pytest.mark.parametrize("name", sorted(CORES))
def test_failed_core_raises_core_failed_with_the_verb(paths, monkeypatch, name) -> None:
    failed = {"project.resume": (1, None),
              "project.backup": backup_cmd.BackupResult(1, cause="dump failed")}.get(name, 1)
    monkeypatch.setattr(operate_runtime, CORES[name], lambda *a, **k: failed)
    with pytest.raises(CoreFailed) as excinfo:
        _run(paths, name)
    assert (excinfo.value.verb, excinfo.value.rc) == (CLIS[name], 1)


@pytest.mark.parametrize("name, param, flag", [
    ("project.pause", "no_snapshot", "--no-snapshot"),
    ("project.resume", "skip_security_checks", "--skip-security-checks"),
    ("project.restore", "no_safety_snapshot", "--no-safety-snapshot"),
    ("project.restore", "allow_unsigned", "--allow-unsigned"),
    ("project.restore", "trust_key", "--trust-key"),
])
def test_flags_that_skip_a_safety_net_are_govern(paths, name, param, flag) -> None:
    value = KEY if param == "trust_key" else True
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke(name, {"project": NAME, param: value},
                                   Principal.agent("claude-code"))
    assert excinfo.value.code is ErrorCode.FORBIDDEN
    assert f"{param} needs the govern tier" in excinfo.value.message
    assert f"boxmunge {CLIS[name]} ... {flag}." in excinfo.value.message


@pytest.mark.parametrize("key", ["bmsig-ed25519:short", "ssh-ed25519 AAAA",
                                 "bmsig-ed25519:" + "A" * 42 + "B"])
def test_a_trust_key_that_is_not_a_key_is_refused_without_repeating_it(paths, key) -> None:
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke("project.restore", {"project": NAME, "trust_key": key},
                                   Principal.operator())
    assert excinfo.value.code is ErrorCode.INVALID_PARAMS
    assert key not in excinfo.value.message


def test_a_refused_snapshot_fails_the_job_with_the_refusal_exit_code(paths) -> None:
    _setup_project(paths)
    unsigned = paths.project_backups(NAME) / "myapp-2026-03-30T020000.tar.gz.age"
    unsigned.write_bytes(b"forged")
    with patch.object(restore, "_run_restore_inner") as inner, \
            pytest.raises(CoreFailed) as excinfo:
        _run(paths, "project.restore", snapshot=unsigned.name)
    assert (excinfo.value.verb, excinfo.value.rc) == ("restore", 3)
    inner.assert_not_called()


def test_recover_and_abandon_are_govern_and_refused_to_agents(paths) -> None:
    for name in GOVERN:
        action = REGISTRY.get(name)
        assert (action.tier, action.agent_allowed) == (Tier.GOVERN, False)
        with pytest.raises(ActionError) as excinfo:
            make_invoker(paths).invoke(name, {"project": NAME}, Principal.agent("claude-code"))
        assert excinfo.value.code is ErrorCode.FORBIDDEN
        assert "not open to agents" in excinfo.value.message


def test_runtime_actions_are_jobs_under_the_project_lock_naming_their_command() -> None:
    assert {name: REGISTRY.get(name).cli for name in CLIS} == CLIS
    for name in CLIS:
        action = REGISTRY.get(name)
        assert (action.job, action.locks) == (True, ("project",)), name
        assert action.tier is (Tier.GOVERN if name in GOVERN else Tier.OPERATE), name


@pytest.mark.parametrize("plugin", [False, True])
def test_backup_kind_is_derived_from_the_principal(paths, monkeypatch, plugin):
    from types import SimpleNamespace
    from dataclasses import replace
    from boxmunge.backup import BackupKind
    principal = Principal.plugin("dashboard", Tier.OPERATE) if plugin else Principal.operator()
    context = replace(_ctx(paths), principal=principal)
    kinds = []
    def snapshot(project, paths, *, kind=BackupKind.MANUAL):
        kinds.append(kind)
        return SimpleNamespace(rc=0, snapshot=paths.project_backups(project) / "snapshot.tar.gz.age")
    monkeypatch.setattr("boxmunge.api.actions.operate_runtime.snapshot_locked", snapshot)
    REGISTRY.get("project.backup").handler({"project": NAME}, context)
    assert kinds == [BackupKind.PLUGIN if plugin else BackupKind.MANUAL]
