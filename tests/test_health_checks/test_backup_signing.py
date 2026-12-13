# SPDX-License-Identifier: Apache-2.0
"""The backup-signing health check: ok or warn, never error, and a skip as
deploy. A new check has no pre-upgrade baseline, so an error from it would
roll back the release that introduces it (tests/shim/test_upgrade_health.sh
covers the shim side)."""
from __future__ import annotations

import os
import shutil

import pytest

import boxmunge.health_checks.backup_signing as mod
from boxmunge.commands.health_cmd import _checks, run_guarded
from boxmunge.root_record import write_json
from boxmunge.signer_client import SignerError, SignerInfo

RULE = ("Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = /x/boxmunge-upgrade auto, "
        "/x/boxmunge-backup-sign check, /x/boxmunge-backup-sign sign *, /x/boxmunge-consent-snapshot publish *, /x/boxmunge-consent-snapshot remove *\n")
OLD = "p-2026-01-01T020000-aaaaaaaa-nightly.tar.gz.age"
NEW = "p-2026-01-02T020000-bbbbbbbb-nightly.tar.gz.age"


@pytest.fixture
def box(paths, tmp_path, monkeypatch):
    paths.bin.mkdir(parents=True, exist_ok=True)
    sudoers = tmp_path / "boxmunge-deploy"
    sudoers.write_text(RULE)
    paths.sudoers = sudoers
    monkeypatch.setattr(mod, "running_as_root", lambda: True)
    monkeypatch.setattr(mod.signer_client, "check", lambda p, t=None: SignerInfo("b", "f", "k"))
    monkeypatch.setattr(mod, "deployed_projects", lambda p: ["p"])
    paths.project_backups("p").mkdir(parents=True)
    return paths


def snap(box, name: str, signed: bool = True) -> None:
    (box.project_backups("p") / name).write_bytes(b"x")
    if signed:
        (box.project_backups("p") / (name + ".sig")).write_bytes(b"s")


def run(box):
    check = mod.check_backup_signing(box, sudoers=box.sudoers)
    assert check.name == "backup-signing" and check.status != "error", check
    return check


def test_signed_box_is_ok(box):
    snap(box, OLD)
    snap(box, NEW)
    assert run(box).status == "ok"


def test_no_snapshots_is_ok(box):
    assert run(box).status == "ok"


def test_signer_failure_warns_with_cause_and_fix(box, monkeypatch):
    def fail(p, t=None):
        raise SignerError("the signing key is missing (lost)",
                          "start a new key: sudo boxmunge-server backup-key rotate")
    monkeypatch.setattr(mod.signer_client, "check", fail)
    check = run(box)
    assert check.status == "warn"
    assert "missing (lost)" in check.detail and "backup-key rotate" in check.detail


def test_missing_sudo_entry_warns(box):
    box.sudoers.write_text("Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = /x/boxmunge-upgrade auto\n")
    check = run(box)
    assert check.status == "warn" and "no entry for the backup signer" in check.detail
    assert "install-sudoers" in check.detail


def test_unreadable_sudoers_is_left_to_platform_files(box):
    box.sudoers.unlink()
    assert run(box).status == "ok"


def test_pending_adoption_warns_with_the_count(box):
    write_json(box, box.adopt_pending, {"p": {
        "why": "busy", "at": "2026-01-01T00:00:00Z",
        "files": {"a": [1, 2, 3, 4], "b": [1, 2, 3, 4]}}}, "test")
    check = run(box)
    assert check.status == "warn"
    assert "2 snapshot(s) of 1 project(s) (p)" in check.detail
    assert "--allow-unsigned" in check.detail


def test_snapshots_the_pending_list_had_no_room_for_are_named(box):
    write_json(box, box.adopt_pending, {
        "p": {"why": "busy", "at": "2026-01-01T00:00:00Z", "files": {"a": [1, 2, 3, 4]},
              "dropped": 7},
        "q": {"why": "busy", "at": "2026-01-01T00:00:00Z", "files": {}, "dropped": 2}}, "test")
    check = run(box)
    assert check.status == "warn"
    assert "1 snapshot(s) of 1 project(s) (p) still wait" in check.detail
    assert ("9 snapshot(s) of 2 project(s) (p 7, q 2) were not queued for adoption because "
            "the pending list holds at most 5000") in check.detail
    assert "--allow-unsigned" in check.detail


def test_a_damaged_adoption_record_warns(box):
    write_json(box, box.adopt_pending, {"p": 3}, "test")
    assert run(box).status == "warn"


def test_unsigned_newest_snapshot_warns(box):
    snap(box, OLD)
    snap(box, NEW, signed=False)
    check = run(box)
    assert check.status == "warn"
    assert f"p: its newest snapshot {NEW} has no signature file" in check.detail


def test_unsigned_older_snapshots_are_counted_not_warned(box):
    snap(box, OLD, signed=False)
    snap(box, NEW)
    check = run(box)
    assert check.status == "ok" and "1 older snapshot(s) have no signature file" in check.detail


MID = "p-2026-01-01T120000-cccccccc-nightly.tar.gz.age"


def test_queued_older_snapshots_are_told_apart_from_those_not_queued(box):
    """The rehearsal: snapshots queued for adoption read as needing
    --allow-unsigned, though the health timer's check-all signs them."""
    snap(box, OLD, signed=False)
    snap(box, MID, signed=False)
    snap(box, NEW)
    write_json(box, box.adopt_pending, {"p": {
        "why": "busy", "at": "2026-01-03T00:00:00Z", "files": {MID: [1, 2, 3, 4]}}}, "test")
    detail = run(box).detail
    assert ("1 older snapshot(s) wait in the adoption queue (the health timer's check-all "
            "signs them, every 5 minutes)") in detail
    assert ("1 older snapshot(s) have no signature file and are not queued (restoring one "
            "needs --allow-unsigned)") in detail


def test_a_queued_newest_snapshot_is_only_in_the_pending_line(box):
    snap(box, OLD)
    snap(box, NEW, signed=False)
    write_json(box, box.adopt_pending, {"p": {
        "why": "busy", "at": "2026-01-03T00:00:00Z", "files": {NEW: [1, 2, 3, 4]}}}, "test")
    detail = run(box).detail
    assert "1 snapshot(s) of 1 project(s) (p) still wait to be signed" in detail
    assert "its newest snapshot" not in detail


def test_a_sidecar_that_is_a_link_does_not_count(box):
    snap(box, NEW, signed=False)
    (box.project_backups("p") / (NEW + ".sig")).symlink_to(box.project_backups("p") / NEW)
    assert run(box).status == "warn"


def test_many_problems_are_capped_with_a_count(box, monkeypatch):
    monkeypatch.setattr(mod, "deployed_projects", lambda p: [f"q{i}" for i in range(8)])
    for i in range(8):
        d = box.project_backups(f"q{i}")
        d.mkdir(parents=True)
        (d / f"q{i}-2026-01-02T020000-bbbbbbbb-nightly.tar.gz.age").write_bytes(b"x")
    check = run(box)
    assert check.status == "warn" and "(and 3 more)" in check.detail


def test_as_deploy_it_skips_without_running_the_signer(box, monkeypatch):
    monkeypatch.setattr(mod, "running_as_root", lambda: False)

    def boom(p, t=None):
        raise AssertionError("ran the signer as deploy")
    monkeypatch.setattr(mod.signer_client, "check", boom)
    check = run(box)
    assert check.status == "skip" and "needs root" in check.detail


def test_not_an_installed_box_is_a_skip(paths, monkeypatch):
    shutil.rmtree(paths.bin, ignore_errors=True)
    monkeypatch.setattr(mod, "running_as_root", lambda: True)
    assert mod.check_backup_signing(paths).status == "skip"


def test_registered_and_an_exception_is_a_warn_never_an_error(box, monkeypatch):
    def boom(p, t=None):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(mod.signer_client, "check", boom)
    check = run_guarded("backup-signing", dict(_checks(box))["backup-signing"], box)
    assert check.status == "warn" and "failed unexpectedly" in check.detail


def test_a_permission_error_as_non_root_is_a_skip(box, monkeypatch):
    def denied(p, t=None):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(mod.signer_client, "check", denied)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    check = run_guarded("backup-signing", dict(_checks(box))["backup-signing"], box)
    assert check.status == "skip"


def test_a_non_utf8_sudoers_file_does_not_lose_the_other_findings(box):
    box.sudoers.write_bytes(b"\xff\xfe not text")
    snap(box, NEW, signed=False)
    check = run(box)
    assert check.status == "warn" and "no signature file" in check.detail
