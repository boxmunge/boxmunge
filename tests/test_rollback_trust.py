# SPDX-License-Identifier: Apache-2.0
"""A rollback checks its data snapshot's signature before it installs
anything: a snapshot restore would refuse (its .sig gone, or signed by a
key distrusted since) is refused with nothing installed and no transaction
opened, for bundle and git projects alike. Rollback takes no override."""
from __future__ import annotations

from contextlib import contextmanager
from unittest.mock import patch

import pytest

from boxmunge import backup_signing_key as bk
from boxmunge.commands import rollback
from boxmunge.commands.backup_cmd import BackupResult
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.rollback import run_rollback
from boxmunge.project_registry import add_project
from boxmunge.release_txn import load_txn
from tests.bundle_helpers import manifest_text, place_bundle
from tests.git_helpers import commit, git
from tests.git_project_helpers import git_project
from tests.snapshot_signing_helpers import sign_snapshot, signing_box
from tests.stage_helpers import staging_docker_off
from tests.txn_helpers import docker_off

P = "myapp"
V1, V2 = "2026-10-16T090000000000", "2026-10-16T100000000000"


@contextmanager
def signed_backups(paths):
    """Each backup writes a snapshot under a real name, signed by this box."""
    taken: list[str] = []

    def backup(project, paths_, kind=None, manifest=None, compose_file=None):
        name = f"{project}-2026-10-16T0959{len(taken):02d}-predeploy.tar.gz.age"
        snap = paths_.project_backups(project) / name
        snap.parent.mkdir(parents=True, exist_ok=True)
        snap.write_bytes(b"ciphertext")
        sign_snapshot(paths_, project, name)
        taken.append(name)
        return BackupResult(0, snapshot=snap)
    with patch("boxmunge.commands.backup_cmd.snapshot_locked", backup):
        yield taken


def _bundle(paths) -> str:
    signing_box(paths)
    add_project(P, paths)
    for ts, v in ((V1, "v1"), (V2, "v2")):
        place_bundle(paths, timestamp=ts, files={"VERSION": f"{v}\n",
                                                 "manifest.yml": manifest_text(backup="postgres")})
    with docker_off(), signed_backups(paths) as taken:
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_deploy(P, paths, ref=V2) == 0
    return taken[-1]


def _git(paths, tmp_path) -> tuple[str, str]:
    """(the deployed commit, its pre-deploy snapshot)."""
    signing_box(paths)
    pdir, work = git_project(paths, tmp_path, backup="postgres", deploy=False)
    with staging_docker_off(), signed_backups(paths) as taken:
        assert run_deploy(P, paths) == 0
        assert run_deploy(P, paths, ref=commit(work, {"VERSION": "B\n"}, "B")) == 0
    return git("rev-parse", "HEAD", cwd=pdir / "repo"), taken[-1]


def _break(paths, snapshot: str, how: str) -> None:
    if how == "sig-deleted":
        (paths.project_backups(P) / f"{snapshot}.sig").unlink()
    elif how == "byte-flipped":   # its .sig left alone: only the hash shows it
        with open(paths.project_backups(P) / snapshot, "r+b") as f:
            f.write(b"C")
    else:
        bk.rotate(paths, distrust_old=True)


CAUSES = {"sig-deleted": "has no signature file",
          "distrusted": "signed by a key this box does not trust",
          "byte-flipped": "contents are not what was signed (sha256 differs)"}


@pytest.mark.parametrize("how", sorted(CAUSES))
def test_a_bundle_rollback_refuses_before_installing_anything(paths, capsys, how) -> None:
    snapshot = _bundle(paths)
    _break(paths, snapshot, how)
    with docker_off(), patch.object(rollback, "restore_locked") as restore:
        assert run_rollback(P, paths, yes=True) == 1
    restore.assert_not_called()
    assert (paths.project_dir(P) / "VERSION").read_text() == "v2\n"
    assert load_txn(paths, P) is None
    err = capsys.readouterr().err
    assert f"Cannot roll back {P}: its data snapshot would be refused: {snapshot}" in err
    assert CAUSES[how] in err and "Nothing was changed" in err


@pytest.mark.parametrize("how", sorted(CAUSES))
def test_a_git_rollback_refuses_before_checking_anything_out(paths, tmp_path, capsys,
                                                             how) -> None:
    head, snapshot = _git(paths, tmp_path)
    _break(paths, snapshot, how)
    with staging_docker_off(), patch.object(rollback, "restore_locked") as restore:
        assert run_rollback(P, paths, yes=True) == 1
    restore.assert_not_called()
    assert git("rev-parse", "HEAD", cwd=paths.project_dir(P) / "repo") == head
    assert load_txn(paths, P) is None
    assert CAUSES[how] in capsys.readouterr().err


def test_the_plan_shows_who_signed_the_snapshot(paths, capsys) -> None:
    _bundle(paths)
    with patch.object(rollback, "confirm", return_value=False):
        assert run_rollback(P, paths) == 1
    assert "Signed by this box's key" in capsys.readouterr().out
