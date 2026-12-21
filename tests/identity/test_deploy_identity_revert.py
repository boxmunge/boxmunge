# SPDX-License-Identifier: Apache-2.0
"""A deploy that fails before its state is recorded reverts its identity change
at once (record_deploy_state's settle never runs for it), rather than leaving
the intent for the next ensure. identity_deploy.settle is recorded, not run."""
from __future__ import annotations

import types

import pytest

from boxmunge.commands import deploy
from boxmunge.release_target import DeployRefused
from boxmunge.supply_chain.release_digests import ReleaseDigests

MANIFEST = {"project": "shop", "services": {}}


@pytest.fixture
def settled(paths, monkeypatch):
    seen: list = []
    monkeypatch.setattr(deploy.identity_deploy, "settle",
                        lambda paths, project, meta: seen.append((project, meta)))
    monkeypatch.setattr(deploy, "is_quarantined", lambda *a: False)
    monkeypatch.setattr(deploy, "commit_info", lambda *a: {})
    monkeypatch.setattr(deploy, "print_project_name_reuse_notices", lambda *a: None)
    monkeypatch.setattr(deploy.deploy_handover, "pending", lambda *a: False)
    monkeypatch.setattr(deploy, "record_deploy_state",
                        lambda *a, **k: seen.append(("recorded", k["meta"]["outcome"])))
    monkeypatch.setattr(deploy, "update_consent_snapshot", lambda *a: None)
    monkeypatch.setattr(deploy, "release_meta",
                        lambda component, rc, *a: {"outcome": "deployed" if rc == 0 else "failed"})
    return seen


def _first_deploy(monkeypatch, first: bool):
    monkeypatch.setattr(deploy, "read_state", lambda path: {} if first else {"current_ref": "r0"})


def _replace(paths):
    return deploy.replace_release("shop", paths, MANIFEST, "r1", None, digests=ReleaseDigests({}, {}))


def test_not_started_reverts_at_once(paths, monkeypatch, settled):
    _first_deploy(monkeypatch, False)

    def not_started(*a, **k):
        raise deploy.NotStarted("bind source missing")
    monkeypatch.setattr(deploy, "_start", not_started)
    with pytest.raises(deploy.NotStarted):
        _replace(paths)
    assert settled == [("shop", None)]


def test_a_failed_first_deploy_records_nothing_and_reverts(paths, monkeypatch, settled):
    _first_deploy(monkeypatch, True)
    monkeypatch.setattr(deploy, "_start", lambda *a: False)
    assert _replace(paths) == 1
    assert settled == [("shop", None)]


def test_a_failed_redeploy_is_recorded_so_settle_reverts_there(paths, monkeypatch, settled):
    _first_deploy(monkeypatch, False)
    monkeypatch.setattr(deploy, "_start", lambda *a: False)
    assert _replace(paths) == 1
    assert settled == [("recorded", "failed")]


def test_an_unscanned_quarantined_release_reverts(paths, monkeypatch, settled):
    monkeypatch.setattr(deploy, "is_quarantined", lambda *a: True)
    with pytest.raises(deploy.NotStarted):
        _replace(paths)
    assert settled == [("shop", None)]


def test_a_failure_after_the_release_config_reverts(paths, monkeypatch, settled):
    """require_unchanged fails after generate_release_config's ensure succeeded."""
    clearance = object()
    monkeypatch.setattr(deploy, "decide_release_users", lambda *a, **k: types.SimpleNamespace(
        users={}, digests=ReleaseDigests({}, {}), clearance=clearance))
    monkeypatch.setattr(deploy, "run_pre_deploy_hook", lambda *a: 0)
    monkeypatch.setattr(deploy, "generate_release_config", lambda *a: None)
    monkeypatch.setattr(deploy, "keep_quarantined", lambda *a: None)
    monkeypatch.setattr(deploy, "production_now", lambda *a: "nothing runs")

    def changed(paths, clearance):
        raise DeployRefused(["the scanned images changed"])
    monkeypatch.setattr(deploy, "require_unchanged", changed)
    assert deploy._start_release("shop", paths, MANIFEST, "r1", None, "deploy", False) == 1
    assert settled == [("shop", None)]


def test_a_failed_release_config_is_not_reverted_twice(paths, monkeypatch, settled):
    monkeypatch.setattr(deploy, "decide_release_users", lambda *a, **k: types.SimpleNamespace(
        users={}, digests=ReleaseDigests({}, {}), clearance=None))
    monkeypatch.setattr(deploy, "run_pre_deploy_hook", lambda *a: 0)
    monkeypatch.setattr(deploy, "production_now", lambda *a: "nothing runs")

    def refused(*a):
        raise DeployRefused(["Identity setup failed: refused."])
    monkeypatch.setattr(deploy, "generate_release_config", refused)
    assert deploy._start_release("shop", paths, MANIFEST, "r1", None, "deploy", False) == 1
    assert settled == []
