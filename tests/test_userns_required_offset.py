"""Plugins, UI and app keys only run after a verified forward migration."""
from __future__ import annotations

import pytest

from boxmunge.userns import offset
from boxmunge.userns.journal import (
    COMMIT_STARTED, FORWARD, FORWARD_PHASES, ROLLBACK, ROLLBACK_PHASES, Journal,
    save_journal,
)
from tests.userns_helpers import S, remap_box


@pytest.mark.parametrize("phase,items", [
    ("applied", {}), ("applied", {COMMIT_STARTED: "100"}), ("committed", {}),
])
def test_required_offset_accepts_only_completed_forward_remapping(paths, monkeypatch, phase, items):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, phase, S, items=items))
    assert offset.required_offset(paths) == S


@pytest.mark.parametrize("direction,phase,finish", [
    *((FORWARD, p, "userns-migrate (to resume) or userns-rollback")
      for p in FORWARD_PHASES if p not in ("applied", "committed")),
    *((ROLLBACK, p, "userns-rollback") for p in ROLLBACK_PHASES if p != "rolled-back"),
])
def test_required_offset_names_stopped_state_and_shim_finishing_command(
        paths, monkeypatch, direction, phase, finish):
    save_journal(paths, Journal(direction, phase, S))
    monkeypatch.setattr(offset, "remap_offset", lambda paths: pytest.fail("finish migration first"))
    with pytest.raises(offset.RemapError) as exc:
        offset.required_offset(paths)
    assert str(exc.value) == (
        f"A userns {direction} {phase} is stopped part-way. Finish it first: "
        f"sudo /opt/boxmunge/bin/boxmunge-upgrade {finish}."
    )


@pytest.mark.parametrize("journal", [None, Journal(ROLLBACK, "rolled-back", S),
                                     Journal(FORWARD, "applied", S)])
def test_required_offset_refuses_unremapped_box_with_migration_command(paths, journal):
    if journal is not None:
        save_journal(paths, journal)
    with pytest.raises(offset.RemapError, match="This box is not remapped") as exc:
        offset.required_offset(paths)
    assert str(exc.value) == offset.NOT_REMAPPED
    assert "sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate" in str(exc.value)


@pytest.mark.parametrize("journal", [Journal(ROLLBACK, "rolled-back", S)])
def test_required_offset_refuses_remap_sources_without_forward_completion(paths, monkeypatch, journal):
    remap_box(paths, monkeypatch)
    if journal is not None:
        save_journal(paths, journal)
    with pytest.raises(offset.RemapError, match="completed forward userns migration"):
        offset.required_offset(paths)


def test_required_offset_preserves_source_disagreement_message(paths, monkeypatch):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "committed", S))
    (offset.ETC / "docker" / "daemon.json").write_text("{}")
    with pytest.raises(offset.RemapError) as original:
        offset.remap_offset(paths)
    with pytest.raises(offset.RemapError) as required:
        offset.required_offset(paths)
    assert str(required.value) == str(original.value)


def test_required_offset_wraps_invalid_journal_in_single_refusal_type(paths, monkeypatch):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "committed", S))
    paths.userns_journal.write_text("{")
    with pytest.raises(offset.RemapError, match="journal.*not JSON") as exc:
        offset.required_offset(paths)
    assert "userns check" in str(exc.value)


def test_required_offset_refuses_journal_with_different_offset(paths, monkeypatch):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "committed", 2 * S))
    with pytest.raises(offset.RemapError, match="journal records offset"):
        offset.required_offset(paths)


@pytest.mark.parametrize("journal", [None, Journal(FORWARD, "committed", S, fresh_install=True)])
def test_required_offset_accepts_recorded_remap_without_migration(paths, monkeypatch, journal):
    remap_box(paths, monkeypatch)
    if journal is not None:
        save_journal(paths, journal)
    assert offset.required_offset(paths) == S
