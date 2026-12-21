# SPDX-License-Identifier: Apache-2.0
"""Staging and identity: the helper's staging verbs against the fake IdP,
staging_bringup's ensure, D-G refusal and gate probe, and the staging client's
removal by every teardown (identity_client mocked at its module boundary: no
sudo, no socket, no Docker)."""
from __future__ import annotations

import pytest

from boxmunge import identity_client, staging_bringup
from boxmunge.commands import stage_cmd, unstage_cmd
from boxmunge.identity import env_files, realms
from boxmunge.release_target import DeployRefused
from boxmunge.staged_release import new_meta, slot_dir, write_meta
from boxmunge.staging_access import StagingAccess
from tests.identity.test_identity_deploy_wiring import GATED, PLAIN, _no_helper
from tests.identity.test_reconcile import Box, manifest

FIRST = "Deploy production first: staging joins the realm production created"


# ---- the helper ------------------------------------------------------------------

@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def test_staging_before_production_is_refused_plainly_with_no_identity_yet(box, capsys):
    box.stage("shop", manifest("shop"))
    assert box.run("ensure", "shop", "--staging") == 65
    assert FIRST in capsys.readouterr().err
    assert box.fake.calls == []


def test_staging_before_production_is_refused_plainly_in_a_live_realm(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.stage("blog", manifest("blog", realm="shop"))
    capsys.readouterr()
    assert box.run("ensure", "blog", "--staging") == 65
    assert FIRST in capsys.readouterr().err
    assert env_files.read(box.paths, "blog", True) is None


def test_revert_staging_removes_only_the_staging_client(box, capsys):
    box.deploy("shop", manifest("shop"))
    box.stage("shop", manifest("shop"))
    assert box.run("ensure", "shop", "--staging") == 0
    assert set(box.fake.realms["shop"].clients) == {"shop", "shop-staging"}
    production = env_files.read(box.paths, "shop", False)
    capsys.readouterr()
    assert box.run("revert", "shop", "--staging") == 0
    out = capsys.readouterr().out
    assert "Removed the staging sign-in client of shop" in out and "identity-staging.env" in out
    assert set(box.fake.realms["shop"].clients) == {"shop"}
    assert env_files.read(box.paths, "shop", True) is None
    assert env_files.read(box.paths, "shop", False) == production
    member = realms.load(box.paths)["realms"]["shop"]["members"]["shop"]
    assert member["staging_client_id"] is None and member["client_id"] is not None
    assert box.run("revert", "shop", "--staging") == 0      # idempotent
    assert box.run("ensure", "shop", "--staging") == 0      # the next stage mints again
    assert env_files.read(box.paths, "shop", True)["OIDC_CLIENT_SECRET"].startswith("tngcs_")


def test_revert_without_staging_keeps_the_staging_client(box):
    box.deploy("shop", manifest("shop"))
    box.stage("shop", manifest("shop"))
    assert box.run("ensure", "shop", "--staging") == 0
    assert box.run("revert", "shop") == 0
    assert "shop-staging" in box.fake.realms["shop"].clients


# ---- staging_bringup ---------------------------------------------------------------

@pytest.fixture
def seen(paths, monkeypatch):
    paths.project_dir("shop").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(identity_client, "_run", _no_helper)
    calls: list[tuple] = []
    from boxmunge.identity.env_files import env_path
    for verb in ("ensure", "revert"):
        monkeypatch.setattr(identity_client, verb,
                            lambda paths, project, _v=verb, **kw: calls.append((_v, project, kw))
                            or (_v == "ensure" and env_path(paths, project, True).write_text("x\n")))
    monkeypatch.setattr(staging_bringup, "_bring_up",
                        lambda paths, project, manifest, **kw: calls.append(("bring_up", project)) or 0)
    return calls


def _up(paths, manifest):
    return staging_bringup.bring_up_staging(paths, "shop", manifest, pull=False,
                                            access=StagingAccess())


def test_a_release_without_identity_makes_no_helper_call(paths, seen):
    assert _up(paths, PLAIN) == 0
    assert seen == [("bring_up", "shop")]


def test_staging_ensure_runs_before_bring_up(paths, seen):
    assert _up(paths, GATED) == 0
    assert seen == [("ensure", "shop", {"staging": True}), ("bring_up", "shop")]


def test_a_refused_ensure_starts_nothing(paths, seen, monkeypatch, capsys):
    def refuse(paths, project, **kw):
        raise DeployRefused([f"Identity setup failed: {FIRST}, and shop is not in realm shop yet."])
    monkeypatch.setattr(identity_client, "ensure", refuse)
    assert _up(paths, GATED) == 1
    assert seen == []
    err = capsys.readouterr().err
    assert FIRST in err and "Staging was not started." in err


def test_d_g_a_staging_override_is_refused_naming_the_file_and_fix(paths, seen, capsys):
    paths.project_staging_caddy_override("shop").write_text("staging.shop.example.com {}\n")
    assert _up(paths, GATED) == 1
    assert seen == []
    err = capsys.readouterr().err
    assert "caddy.staging.override.conf replaces the generated staging site" in err
    assert f"Remove {paths.project_staging_caddy_override('shop')}" in err


def test_staging_gate_probe(paths, monkeypatch, capsys):
    probed = []

    def probe(paths, project, manifest, *, staging):
        probed.append(staging)
    monkeypatch.setattr("boxmunge.identity.gate_probe.probe_deploy", probe)
    assert staging_bringup._probe_ok(paths, "shop", PLAIN) and probed == []
    assert staging_bringup._probe_ok(paths, "shop", GATED) and probed == [True]

    def fail(paths, project, manifest, *, staging):
        raise DeployRefused(["The identity gate probe of shop (staging) failed: 503."])
    monkeypatch.setattr("boxmunge.identity.gate_probe.probe_deploy", fail)
    assert not staging_bringup._probe_ok(paths, "shop", GATED)
    assert "staging gate probe failed" in capsys.readouterr().err


# ---- every teardown removes the staging client -----------------------------------------

@pytest.fixture
def slot(paths, seen, monkeypatch):
    """A staged shop on a box with identity; compose down and Caddy recorded, not run."""
    (paths.config / "identity").mkdir(mode=0o700, parents=True, exist_ok=True)
    pdir = paths.project_dir("shop")
    (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    s = slot_dir(paths, "shop")
    (s / "release").mkdir(parents=True)
    write_meta(s, new_meta("bundle", "shop-v2", None))
    monkeypatch.setattr(unstage_cmd, "compose_down", lambda *a, **k: seen.append(("down",)))
    monkeypatch.setattr(unstage_cmd, "caddy_reload", lambda *a, **k: None)
    return seen


def test_unstage_removes_the_staging_client_once_staging_is_down(paths, slot):
    assert unstage_cmd.run_unstage("shop", paths) == 0
    assert slot == [("down",), ("revert", "shop", {"staging": True})]


def test_unstage_on_a_box_without_identity_makes_no_helper_call(paths, slot, monkeypatch):
    (paths.config / "identity").rmdir()
    monkeypatch.setattr(identity_client, "revert", _no_helper)
    assert unstage_cmd.run_unstage("shop", paths) == 0


def test_a_failed_client_removal_is_reported_and_the_teardown_finishes(paths, slot, monkeypatch, capsys):
    def fail(paths, project, **kw):
        raise identity_client.IdentityHelperError("transport", "Can't reach it.", "Start it.")
    monkeypatch.setattr(identity_client, "revert", fail)
    assert unstage_cmd.run_unstage("shop", paths) == 0
    err = capsys.readouterr().err
    assert "staging's sign-in client of shop could not be removed" in err and "unstage shop" in err
    assert not slot_dir(paths, "shop").exists()


def test_a_stage_failing_after_bring_up_removes_the_staging_client(paths, slot, monkeypatch):
    """bring-up returned 0, then _mark_ready failed: the stage's teardown reverts."""
    for name, value in (("_eligible", True), ("_clear_leftovers", True), ("_retire_previous", True),
                        ("_swap", True), ("_mark_ready", None), ("bring_up_staging", 0)):
        monkeypatch.setattr(stage_cmd, name, lambda *a, _v=value, **k: _v)
    monkeypatch.setattr(stage_cmd, "_decide_access", lambda *a: StagingAccess())
    monkeypatch.setattr(stage_cmd, "_intake_bundle", lambda *a: (GATED, None))
    assert stage_cmd.stage_locked("shop", paths) == 1
    assert ("revert", "shop", {"staging": True}) in slot
