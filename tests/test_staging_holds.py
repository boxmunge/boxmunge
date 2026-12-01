"""A quarantine or a pause takes the project's staging copy down with production,
and the scan judges a running staging copy by its own images."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge.commands import security_staging
from boxmunge.commands.pause_cmd import run_pause
from boxmunge.commands.security_staging import judge_staging
from boxmunge.commands.unstage_cmd import take_down_with_project
from boxmunge.cve.quarantine import QuarantineError, quarantine_project, reassert_quarantine
from boxmunge.docker import DockerError
from boxmunge.staged_release import has_slot, new_meta, slot_dir, write_meta
from tests.cve.test_quarantine import POLICY, _disposition
from tests.test_commands.cve_helpers import Docker, make_box


@pytest.fixture
def box(tmp_path, monkeypatch):
    paths = make_box(tmp_path)
    Docker(monkeypatch)
    for mod in ("boxmunge.commands.pause_cmd", "boxmunge.commands.unstage_cmd"):
        monkeypatch.setattr(f"{mod}.caddy_reload", lambda *a, **k: None)
    monkeypatch.setattr("boxmunge.commands.pause_cmd.compose_stop", lambda *a, **k: None)
    down = []
    monkeypatch.setattr("boxmunge.commands.unstage_cmd.compose_down",
                        lambda *a, **k: down.append(k["project_name"]))
    paths.project_caddy_site("demo").write_text("demo.example.com {}\n")
    paths.down = down
    return paths


def _stage(paths) -> None:
    slot = slot_dir(paths, "demo")
    (slot / "release").mkdir(parents=True)
    (slot / "compose.staging-base.yml").write_text("services: {}\n")
    (slot / "compose.boxmunge-staging.yml").write_text("services: {}\n")
    write_meta(slot, new_meta("bundle", "demo-v2", None))
    paths.project_staging_caddy_site("demo").write_text("staging.demo.example.com {}\n")


def _gone(paths) -> bool:
    return not has_slot(paths, "demo") and not paths.project_staging_caddy_site("demo").exists()


def _quarantine(paths, fn=quarantine_project, **extra) -> None:
    fn("demo", paths, project_dir=paths.project_dir("demo"), hosts=["demo.example.com"],
       compose_files=["compose.yml"], **extra)


def _fire(paths) -> None:
    _quarantine(paths, exploited_by={}, headline=_disposition(), image_ref="demo-web:1",
                policy=POLICY)


def test_a_quarantine_takes_a_running_staging_copy_down(box) -> None:
    _stage(box)
    _fire(box)
    assert _gone(box) and box.down == ["demo-staging"]


def test_a_quarantine_that_cannot_take_staging_down_stays_incomplete(box, monkeypatch) -> None:
    from boxmunge.cve.quarantine import quarantine_action_complete
    _stage(box)

    def refuse(*a, **k):
        raise DockerError("no")
    monkeypatch.setattr("boxmunge.commands.unstage_cmd.compose_down", refuse)
    with pytest.raises(QuarantineError, match="staging"):
        _fire(box)
    assert not quarantine_action_complete("demo", box)
    assert has_slot(box, "demo")


def test_a_stage_made_under_an_existing_quarantine_is_left_to_its_own_gate(box) -> None:
    """The stage of a fix runs on a quarantined project; the scan's re-assert
    of the quarantine must not remove it."""
    _fire(box)
    _stage(box)
    _quarantine(box, reassert_quarantine)
    assert has_slot(box, "demo") and box.down == []


def test_a_pause_takes_a_running_staging_copy_down(box) -> None:
    _stage(box)
    assert run_pause("demo", box, yes=True, no_snapshot=True) == 0
    assert _gone(box) and box.down == ["demo-staging"]


def test_a_pause_that_cannot_take_staging_down_is_incomplete(box, monkeypatch) -> None:
    from boxmunge.pause import is_paused
    _stage(box)

    def refuse(*a, **k):
        raise DockerError("no")
    monkeypatch.setattr("boxmunge.commands.unstage_cmd.compose_down", refuse)
    assert run_pause("demo", box, yes=True, no_snapshot=True) == 1
    assert is_paused("demo", box) and has_slot(box, "demo")


def test_nothing_staged_is_nothing_to_take_down(box) -> None:
    assert take_down_with_project("demo", box, component="pause", why="x") is True
    assert box.down == []


def test_a_slot_an_open_promote_needs_is_kept_with_staging_stopped(box, monkeypatch) -> None:
    _stage(box)
    monkeypatch.setattr("boxmunge.commands.unstage_cmd.promote_needs_slot",
                        lambda project, paths: "demo is being promoted.")
    assert take_down_with_project("demo", box, component="pause", why="x") is True
    assert has_slot(box, "demo")
    assert box.down == ["demo-staging"]
    assert not box.project_staging_caddy_site("demo").exists()


def test_the_scan_takes_down_a_staging_copy_carrying_a_known_exploited_finding(box, monkeypatch) -> None:
    _stage(box)
    monkeypatch.setattr(security_staging, "load_manifest", lambda path: {"project": "demo"})
    monkeypatch.setattr(security_staging, "exploited_in_release",
                        lambda paths, target, manifest: ["finding-1 in openssl"])
    with patch.object(security_staging, "notify") as notify:
        judge_staging(box, "demo")
    assert _gone(box)
    assert "finding-1" in notify.call_args.args[2]


def test_the_scan_leaves_a_clean_staging_copy_up(box, monkeypatch) -> None:
    _stage(box)
    monkeypatch.setattr(security_staging, "load_manifest", lambda path: {"project": "demo"})
    monkeypatch.setattr(security_staging, "exploited_in_release", lambda *a: [])
    judge_staging(box, "demo")
    assert has_slot(box, "demo") and box.down == []


def test_the_scan_of_a_project_with_no_staging_does_nothing(box, monkeypatch) -> None:
    monkeypatch.setattr(security_staging, "exploited_in_release",
                        lambda *a: pytest.fail("nothing is staged"))
    judge_staging(box, "demo")


def test_every_scan_of_a_project_ends_with_a_look_at_its_staging_copy(box, monkeypatch) -> None:
    from boxmunge.commands import security_scan_core as core
    calls: list[str] = []
    monkeypatch.setattr(core, "scan_one_project_locked",
                        lambda *a, **k: calls.append("scan") or "result")
    monkeypatch.setattr(security_staging, "judge_staging", lambda paths, p: calls.append(p))
    assert core.scan_one_project(box, "demo", kev=object(), alerts=[]) == "result"
    assert calls == ["scan", "demo"]


def test_holding_the_policies_of_a_project_with_no_quarantine_record_is_an_error(box) -> None:
    from boxmunge.cve.quarantine import hold_restart_policies
    with pytest.raises(QuarantineError, match="no quarantine record"):
        hold_restart_policies("demo", box)
