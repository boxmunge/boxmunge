"""A rollback runs the pre_deploy hook, so it never tolerates a read-write
mount of what that hook runs (review of audit FILES-03).

An installed release mounting backups/ read-write keeps starting with an
alert (installed_config_alert); but a container able to edit the commit's
scripts (repo/boxmunge-scripts) would have them installed over
boxmunge-scripts/ by the rollback's checkout and run as deploy by its hook.
So the rollback refuses before the hook, naming the mount.
"""
from __future__ import annotations

from unittest.mock import patch

from boxmunge import compose_own_files
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.rollback import run_rollback
from tests.git_helpers import commit
from tests.git_project_helpers import git_manifest, git_project
from tests.stage_helpers import staging_docker_off

COMPOSE = ("services:\n  web:\n    image: nginx\n    volumes:\n"
           "      - ./repo/boxmunge-scripts:/scripts\n")
HOOK = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"


def _as_before_0_12():
    """Deploy as a box before 0.12 did: repo/boxmunge-scripts unprotected."""
    real = compose_own_files.target_entries

    def entries(target):
        return {k: v for k, v in real(target).items() if k != "repo/boxmunge-scripts"}
    return patch.object(compose_own_files, "target_entries", entries)


def test_git_rollback_with_a_container_editable_hook_script_is_refused(
        paths, tmp_path, capsys) -> None:
    pdir, work = git_project(paths, tmp_path, compose=COMPOSE, deploy=False)
    origin = tmp_path / "origin.git"
    commit(work, {"manifest.yml": git_manifest(origin, extra=HOOK),
                  "boxmunge-scripts/migrate.sh": "#!/bin/sh\ntrue\n"}, "one")
    with staging_docker_off(), _as_before_0_12(), \
            patch("boxmunge.commands.deploy.run_pre_deploy_hook", return_value=0):
        assert run_deploy("myapp", paths) == 0
        commit(work, {"VERSION": "B\n"}, "two")
        assert run_deploy("myapp", paths) == 0
    # A compromised container edits the mounted script.
    (pdir / "repo" / "boxmunge-scripts" / "migrate.sh").write_text("#!/bin/sh\nevil\n")
    with staging_docker_off(), \
            patch("boxmunge.commands.rollback.run_pre_deploy_hook") as hook:
        assert run_rollback("myapp", paths, yes=True) != 0
    hook.assert_not_called()
    err = capsys.readouterr().err
    assert "repo/boxmunge-scripts" in err and "read-write" in err
