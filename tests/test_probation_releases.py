# SPDX-License-Identifier: Apache-2.0
"""Releases that leave upgrade probation as it is, asked for by the owner and
by a project key: a dry run, and a release refused before the core goes ahead."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge.commands import deploy, promote_cmd, rollback
from boxmunge.commands.release_check import prepare
from boxmunge.project_registry import add_project
from boxmunge.staging_isolation import StagingIsolationError
from boxmunge.upgrade_state import read_probation, write_probation
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, prod_and_stage, staging_docker_off
from tests.test_release_check import KEY, OWNER, WITH_HOOK

CORES = {"prod-deploy": deploy.run_deploy, "promote": promote_cmd.run_promote, "rollback": rollback.run_rollback}
pytestmark = pytest.mark.parametrize("who", [OWNER, KEY], ids=["owner", "project-key"])


def _on_probation(paths):
    paths.upgrade_state.mkdir(parents=True, exist_ok=True)
    write_probation(paths, "1.2.3", "b")
    return paths


@pytest.fixture
def live(paths):
    """myapp with V1 in production."""
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1, files={"VERSION": "v1\n"})
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths, ref=V1) == 0
    return _on_probation(paths)


@pytest.fixture
def staged(paths):
    """myapp with V1 in production and V2 staged."""
    prod_and_stage(paths)
    return _on_probation(paths)


def _run(paths, who, form: str, *flags: str, **kwargs) -> int:
    """The core as *who* reaches it: a project key's release is checked first."""
    prepared = prepare(paths, form, "myapp", ["myapp", *flags], who)
    assert prepared.refusal is None, prepared.refusal
    with staging_docker_off(), prepared.applied():
        return CORES[form]("myapp", paths, **kwargs)


@pytest.mark.parametrize("redeploy", [False, True])
def test_a_dry_run_of_a_deploy(live, who, redeploy):
    place_bundle(live, timestamp=V2, files={"VERSION": "v2\n"})
    flags = ["--dry-run", *(["--redeploy"] if redeploy else [])]
    assert _run(live, who, "prod-deploy", *flags, dry_run=True, redeploy=redeploy) == 0
    assert read_probation(live) is not None


def test_a_dry_run_of_a_promote_and_then_the_promote(staged, who):
    assert _run(staged, who, "promote", "--dry-run", dry_run=True) == 0
    assert read_probation(staged) is not None
    assert _run(staged, who, "promote") == 0
    assert read_probation(staged) is None


def test_a_promote_refused_before_its_install(staged, who):
    with patch("boxmunge.commands.deploy_tree.check_install_isolation", side_effect=StagingIsolationError("shared")):
        assert _run(staged, who, "promote") == 1
    assert read_probation(staged) is not None


@pytest.mark.parametrize("form", ["prod-deploy", "rollback"])
def test_a_release_with_nothing_to_act_on(live, who, form):
    if who is KEY:
        assert prepare(live, form, "myapp", ["myapp"], KEY).refusal
    else:
        assert _run(live, who, form, **({"yes": True} if form == "rollback" else {})) == 1
    assert read_probation(live) is not None


def test_a_deploy_that_goes_ahead_ends_it_and_one_the_check_refuses_does_not(live, who):
    place_bundle(live, timestamp=V2, files=WITH_HOOK if who is KEY else {"VERSION": "v2\n"})
    if who is KEY:
        assert "pre_deploy hook" in prepare(live, "prod-deploy", "myapp", ["myapp"], KEY).refusal
        assert read_probation(live) is not None
        place_bundle(live, timestamp=V2, files={"VERSION": "v2\n"})
    assert _run(live, who, "prod-deploy") == 0
    assert read_probation(live) is None
