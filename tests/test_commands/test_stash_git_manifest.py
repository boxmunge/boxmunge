# SPDX-License-Identifier: Apache-2.0
"""An upgrade's stash and a rollback's restore keep a git project's recorded
manifest path (git_manifest, in its deploy record) and its links."""
from __future__ import annotations

import os
from unittest.mock import patch

from boxmunge.commands.add_git_project_cmd import run_add_git_project
from boxmunge.git_target import GitTarget, record_target, recorded_target
from boxmunge.stash import create_stash, restore_stash
from tests.git_helpers import origin_with
from tests.test_commands.test_add_git_project_nested import COMPOSE, UAT, UAT_ID, _manifest

NAME = "foo-uat"


def test_restore_keeps_the_recorded_manifest_path_and_the_links(paths, tmp_path) -> None:
    origin, _work = origin_with(tmp_path, {UAT: _manifest(NAME, UAT_ID),
                                           "deploy/uat/compose.yml": COMPOSE})
    with patch("boxmunge.intake.check_release_compose"):
        assert run_add_git_project(NAME, str(origin), paths, ref="main", manifest=UAT) == 0
    pdir = paths.project_dir(NAME)
    links = {n: os.readlink(pdir / n) for n in ("manifest.yml", "compose.yml")}
    assert recorded_target(paths, NAME) == GitTarget(UAT)

    archive = create_stash(paths).path
    record_target(paths, NAME, GitTarget())          # the record loses the path
    assert recorded_target(paths, NAME) == GitTarget()
    restore_stash(paths, archive)

    assert recorded_target(paths, NAME) == GitTarget(UAT)
    assert {n: os.readlink(pdir / n) for n in links} == links
