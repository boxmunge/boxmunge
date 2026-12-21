# SPDX-License-Identifier: Apache-2.0
"""The apply leaves mid-install and busy projects exactly as they are."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge.commands.upgrade_cmd import _run_apply, _run_dry
from boxmunge.commands.upgrade_report import check_upgrade
from boxmunge.commands.upgrade_steps import restart_projects
from boxmunge.fileutil import project_lock
from boxmunge.manifest import ManifestError
from boxmunge.release_txn import open_txn
from boxmunge.upgrade_exclusions import Exclusions, apply_projects, notify_exclusions
from tests.stage_helpers import V1, staging_docker_off


@pytest.fixture(autouse=True)
def _box_at_the_upgrade_floor(paths) -> None:
    """The dry run refuses a box that records no release, or one below the upgrade floor."""
    paths.version_file.write_text("0.12.10\n")


def _deployed(paths) -> None:
    from boxmunge.commands.deploy import run_deploy
    from boxmunge.project_registry import add_project
    from tests.bundle_helpers import place_bundle
    from tests.txn_helpers import docker_off
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0


def _open_install(paths):
    return open_txn(paths, "myapp", source="bundle", ref="myapp-x",
                    replaced_ref=f"myapp-{V1}", staged_id=None, snapshot="")


def test_open_install_excluded(paths) -> None:
    _deployed(paths)
    _open_install(paths)
    overlay = paths.project_compose_override("myapp")
    before = overlay.read_text()
    with patch("boxmunge.commands.upgrade_steps.prepare_compose_override") as regen_overlay:
        _m, regen, excluded = apply_projects(paths)
    regen_overlay.assert_not_called()
    assert "an install of myapp-x (bundle) is open" in excluded.install["myapp"]
    assert regen.processed == [] and overlay.read_text() == before


def test_busy_project_excluded_after_a_bounded_wait(paths, monkeypatch, capsys) -> None:
    from boxmunge import fileutil, upgrade_exclusions
    monkeypatch.setattr(upgrade_exclusions, "BUSY_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.02)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: None)
    _deployed(paths)
    with project_lock("myapp", paths):
        _m, regen, excluded = apply_projects(paths)
    assert excluded.busy == ["myapp"] and regen.processed == []
    assert "myapp is busy" in capsys.readouterr().out


def test_excluded_projects_are_not_restarted(paths) -> None:
    _deployed(paths)
    with staging_docker_off() as docker:
        restart = restart_projects(paths, refused={}, excluded={"myapp"})
    docker["up"].assert_not_called()
    assert restart.succeeded == [] and restart.start_refused == []


def test_install_and_busy_exclusions_are_alerted(paths) -> None:
    excluded = Exclusions(install={"a": "an install of a-x is open"}, busy=["b"])
    with patch("boxmunge.upgrade_exclusions.notify") as summary:
        notify_exclusions(paths, excluded)
    (install, _), (busy, _) = [(c.args, c.kwargs) for c in summary.call_args_list]
    assert "- a: an install of a-x is open" in install[2]
    assert summary.call_args_list[0].kwargs["priority"] == 1
    assert "b" in busy[2] and "next deploy, resume or recover" in busy[2]


def test_dry_run_reports_an_open_install_and_leaves_it(paths) -> None:
    _deployed(paths)
    txn = _open_install(paths)
    report = [line.text for line in check_upgrade(paths)]
    assert report == [f"myapp: an install (myapp-x, {txn.phase}) is open; the project "
                      f"will be left as is"]


def test_apply_passes_the_excluded_set_to_the_restart(paths) -> None:
    excluded = Exclusions(install={"b": "why"}, busy=["c"])
    seen = {}

    def restart(p, *, refused, excluded):
        from boxmunge.commands.upgrade_steps import Restart
        seen["excluded"] = set(excluded)
        return Restart()

    from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration
    with patch("boxmunge.commands.upgrade_cmd.apply_projects",
               return_value=(ManifestMigration(), Regeneration(), excluded)), \
            patch("boxmunge.commands.upgrade_cmd.notify_exclusions"), \
            patch("boxmunge.commands.upgrade_cmd.restart_projects", restart), \
            patch("boxmunge.commands.upgrade_cmd.caddy_reload"), \
            patch("boxmunge.commands.upgrade_cmd.write_installed_version"):
        assert _run_apply(paths, "0.10.1", "0.11.0") == 0
    assert seen["excluded"] == {"b", "c"}


def test_the_apply_log_tells_each_kind_of_exclusion_apart(paths) -> None:
    excluded = Exclusions(install={"b": "why"}, busy=["c"], unreadable={"e": "record"},
                          newer={"f": "schema 5"})
    from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
    with patch("boxmunge.commands.upgrade_cmd.apply_projects",
               return_value=(ManifestMigration(), Regeneration(), excluded)), \
            patch("boxmunge.commands.upgrade_cmd.notify_exclusions"), \
            patch("boxmunge.commands.upgrade_cmd.restart_projects", return_value=Restart()), \
            patch("boxmunge.commands.upgrade_cmd.caddy_reload"), \
            patch("boxmunge.commands.upgrade_cmd.write_installed_version"), \
            patch("boxmunge.commands.upgrade_cmd.log_operation") as logged:
        assert _run_apply(paths, "0.10.1", "0.11.0") == 0
    assert logged.call_args.kwargs["detail"]["excluded"] == {
        "open_install": ["b"], "busy": ["c"], "unreadable_record": ["e"],
        "newer_manifest": ["f"]}


def _empty():
    from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration
    return ManifestMigration(), Regeneration(), Exclusions()


# -- Fix round 1 ---------------------------------------------------------------

def _apply(paths) -> int:
    with patch("boxmunge.commands.upgrade_cmd.caddy_reload"), \
            patch("boxmunge.commands.upgrade_cmd.write_installed_version"):
        return _run_apply(paths, "0.10.1", "0.11.0")


def _dangle(pdir) -> None:
    (pdir / "manifest.yml").unlink()
    (pdir / "manifest.yml").symlink_to("repo/manifest.yml")


def test_dry_run_fails_on_a_dangling_manifest_link_with_the_fix(paths, capsys) -> None:
    _deployed(paths)
    _dangle(paths.project_dir("myapp"))
    with patch("boxmunge.commands.upgrade_cmd.get_build_version", return_value="0.11.0+abc"):
        assert _run_dry(paths) == 1
    err = capsys.readouterr().err
    assert "myapp: manifest.yml links to repo/manifest.yml, which does not exist" in err
    assert "restore it in repo/ or delete the project" in err
    assert "boxmunge-upgrade clear-blocklist 0.11.0" in err


def test_apply_fails_on_a_dangling_manifest_link_with_the_fix(paths) -> None:
    _deployed(paths)
    _dangle(paths.project_dir("myapp"))
    with pytest.raises(ManifestError, match="links to repo/manifest.yml, which does not exist"):
        apply_projects(paths)


def test_one_decision_names_why_a_project_is_left(paths) -> None:
    from boxmunge.commands.upgrade_steps import exclusion
    from boxmunge.data_dirs import ReleaseStateError
    from boxmunge.release_txn import InstallTxn, txn_path
    _deployed(paths)
    assert exclusion(paths, "myapp") is None
    _open_install(paths)
    assert isinstance(exclusion(paths, "myapp"), InstallTxn)
    txn_path(paths, "myapp").write_text("{not json")
    assert isinstance(exclusion(paths, "myapp"), ReleaseStateError)
    assert check_upgrade(paths)[0].text.endswith("; the project will be left as is")
    assert "Cannot read" in apply_projects(paths)[2].install["myapp"]


def test_an_open_install_with_an_unreadable_pause_record_is_left_as_is(paths, capsys) -> None:
    """Whether the pause was handed on cannot be told, so rollback is not
    offered; the dry run and the apply still leave the project as is and
    report it, instead of failing on the record."""
    from boxmunge.release_txn import rollback_refused
    _deployed(paths)
    txn = _open_install(paths)
    paths.project_paused_state("myapp").write_text("{not json")
    assert rollback_refused(paths, "myapp") is True
    assert _run_dry(paths) == 0
    assert (f"  myapp: an install (myapp-x, {txn.phase}) is open; the project will be "
            f"left as is\n") in capsys.readouterr().out
    _m, regen, excluded = apply_projects(paths)
    assert excluded.install["myapp"].startswith("an install of myapp-x (bundle) is open")
    assert "rollback myapp" not in excluded.install["myapp"] and regen.processed == []


def test_no_migrations_line_says_left_projects_are_not_migrated(paths, capsys) -> None:
    _deployed(paths)
    _open_install(paths)
    with patch("boxmunge.upgrade_exclusions.notify"):
        assert _apply(paths) == 0
    assert "No migrations needed (projects left as is are not migrated)." in \
        capsys.readouterr().out


# -- Fix round 2 ---------------------------------------------------------------

def _unreadable_live_json(paths) -> None:
    live = paths.project_releases("myapp") / "live.json"
    live.unlink()
    live.mkdir()


def test_an_open_install_with_unreadable_release_files_is_excluded_not_fatal(
        paths, capsys) -> None:
    _deployed(paths)
    _open_install(paths)
    _unreadable_live_json(paths)
    _m, _r, excluded = apply_projects(paths)
    assert "an install of myapp-x (bundle) is open" in excluded.install["myapp"]
    assert "is not a plain regular file" in excluded.install["myapp"]
    assert "Remove it so it can be recreated" in excluded.install["myapp"]
    with patch("boxmunge.upgrade_exclusions.notify"):
        assert _apply(paths) == 0
    assert "LEFT AS IS: myapp:" in capsys.readouterr().out


def test_dry_run_reports_the_same_unreadable_release_files(paths, capsys) -> None:
    _deployed(paths)
    txn = _open_install(paths)
    _unreadable_live_json(paths)
    capsys.readouterr()
    assert _run_dry(paths) == 0
    line = next(l for l in capsys.readouterr().out.splitlines() if "myapp:" in l)
    assert f"myapp: an install (myapp-x, {txn.phase}) is open; the project will be left as is" in line
    assert "is not a plain regular file" in line


def test_a_summary_alert_that_raises_never_fails_the_apply(paths, capsys) -> None:
    excluded = Exclusions(install={"a": "why"}, busy=["b"])
    with patch("boxmunge.upgrade_exclusions.notify", side_effect=OSError("disk full")):
        notify_exclusions(paths, excluded)
    err = capsys.readouterr().err
    assert err.count("WARNING") == 2 and "disk full" in err
    errors = [l for l in paths.log_file.read_text().splitlines() if '"error"' in l]
    assert sum("disk full" in l for l in errors) == 2
