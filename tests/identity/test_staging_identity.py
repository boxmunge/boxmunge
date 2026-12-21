# SPDX-License-Identifier: Apache-2.0
"""Staging and identity: the helper's staging verbs against the fake IdP, and
staging_bringup's ensure, D-G refusal, revert and gate probe (identity_client
mocked at its module boundary: no sudo, no socket, no Docker)."""
from __future__ import annotations

import pytest

from boxmunge import identity_client, staging_bringup
from boxmunge.identity import env_files, realms
from boxmunge.release_target import DeployRefused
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
def staging(paths, monkeypatch):
    paths.project_dir("shop").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(identity_client, "_run", _no_helper)
    seen: list[tuple] = []
    rc = {"bring_up": 0}
    monkeypatch.setattr(identity_client, "ensure",
                        lambda paths, project, **kw: seen.append(("ensure", project, kw)))
    monkeypatch.setattr(identity_client, "revert",
                        lambda paths, project, **kw: seen.append(("revert", project, kw)))

    def bring_up(paths, project, manifest, **kw):
        seen.append(("bring_up", project))
        return rc["bring_up"]
    monkeypatch.setattr(staging_bringup, "_bring_up", bring_up)
    return paths, seen, rc


def _up(paths, manifest):
    return staging_bringup.bring_up_staging(paths, "shop", manifest, pull=False,
                                            access=StagingAccess())


def test_a_release_without_identity_makes_no_helper_call(staging, monkeypatch):
    paths, seen, _ = staging
    for verb in ("ensure", "revert"):
        monkeypatch.setattr(identity_client, verb, _no_helper)
    assert _up(paths, PLAIN) == 0
    assert seen == [("bring_up", "shop")]


def test_staging_ensure_runs_before_bring_up(staging):
    paths, seen, _ = staging
    assert _up(paths, GATED) == 0
    assert seen == [("ensure", "shop", {"staging": True}), ("bring_up", "shop")]


def test_a_failed_stage_reverts_the_staging_client(staging):
    paths, seen, rc = staging
    rc["bring_up"] = 1
    assert _up(paths, GATED) == 1
    assert seen[-1] == ("revert", "shop", {"staging": True})


def test_an_exception_in_bring_up_still_reverts(staging, monkeypatch):
    paths, seen, _ = staging

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(staging_bringup, "_bring_up", boom)
    with pytest.raises(RuntimeError):
        _up(paths, GATED)
    assert seen[-1] == ("revert", "shop", {"staging": True})


def test_a_refused_ensure_reverts_and_starts_nothing(staging, monkeypatch, capsys):
    paths, seen, _ = staging

    def refuse(paths, project, **kw):
        raise DeployRefused([f"Identity setup failed: {FIRST}, and shop is not in realm shop yet."])
    monkeypatch.setattr(identity_client, "ensure", refuse)
    assert _up(paths, GATED) == 1
    assert seen == [("revert", "shop", {"staging": True})]
    err = capsys.readouterr().err
    assert FIRST in err and "Staging was not started." in err


def test_d_g_a_staging_override_is_refused_naming_the_file_and_fix(staging, capsys):
    paths, seen, _ = staging
    paths.project_staging_caddy_override("shop").write_text("staging.shop.example.com {}\n")
    assert _up(paths, GATED) == 1
    assert seen == []
    err = capsys.readouterr().err
    assert "caddy.staging.override.conf replaces the generated staging site" in err
    assert f"Remove {paths.project_staging_caddy_override('shop')}" in err


def test_a_failed_revert_is_reported_not_raised(staging, monkeypatch, capsys):
    paths, seen, rc = staging
    rc["bring_up"] = 1

    def fail(paths, project, **kw):
        raise identity_client.IdentityHelperError("transport", "Can't reach it.", "Start it.")
    monkeypatch.setattr(identity_client, "revert", fail)
    assert _up(paths, GATED) == 1
    assert "staging's sign-in client of shop could not be removed" in capsys.readouterr().err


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
