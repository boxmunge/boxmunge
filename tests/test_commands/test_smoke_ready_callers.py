# SPDX-License-Identifier: Apache-2.0
"""Every start (deploy, stage, promote) waits on its own compose project.
The periodic check and `check`, which never wait, are tested in
test_periodic_smoke_context.py."""
from __future__ import annotations

from unittest.mock import patch

from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.project_registry import add_project
from boxmunge.staged_release import staging_target

from tests.test_commands.test_stage_smoke_isolation import V1, V2, _bundle, _docker


def test_deploy_stage_and_promote_each_ask_about_their_own_project(paths) -> None:
    asked: list[str] = []

    def spy(project):
        asked.append(project)
        return []
    add_project("myapp", paths)
    _bundle(paths, V1, "check\n")
    with _docker(), patch("boxmunge.smoke_ready.read_containers", spy):
        assert run_deploy("myapp", paths) == 0
        assert asked == ["myapp"]
        _bundle(paths, V2, "check\n")
        assert run_stage("myapp", paths) == 0
        assert asked[1:] == [staging_target(paths, "myapp").project_name]
        assert asked[-1] != "myapp"
        assert run_promote("myapp", paths) == 0
        assert asked[-1] == "myapp"
