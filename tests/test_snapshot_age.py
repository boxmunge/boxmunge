"""backup_max_age: local snapshots expire by age, each with its signature,
never a project's newest, its newest signed one, or a paired one."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import snapshot_age
from boxmunge.commands import backup_cmd
from boxmunge.fileutil import project_lock
from boxmunge.snapshot_age import expire_projects, prune_aged
from boxmunge.state import StateError

P = "myapp"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
AGE = timedelta(days=35)


def name(days_ago: float, kind: str = "nightly", unique: str = "0123abcd") -> str:
    at = NOW - timedelta(days=days_ago)
    return f"{P}-{at.strftime('%Y-%m-%dT%H%M%S')}-{unique}-{kind}.tar.gz.age"


@pytest.fixture
def backups(paths):
    bdir = paths.project_backups(P)
    bdir.mkdir(parents=True)

    def put(*names: str, signed: bool = True) -> None:
        for n in names:
            (bdir / n).write_text("x")
            if signed:
                (bdir / f"{n}.sig").write_text("sig")
    return bdir, put


def test_expires_old_snapshots_of_any_kind_with_their_signatures(paths, backups) -> None:
    bdir, put = backups
    old_manual, old_nightly, recent = name(50, "manual"), name(40), name(1, unique="22223333")
    put(old_manual, old_nightly, recent)
    assert {p.name for p in prune_aged(paths, P, AGE, NOW)} == {old_manual, old_nightly}
    assert sorted(p.name for p in bdir.iterdir()) == [recent, f"{recent}.sig"]


def test_only_old_snapshots_keep_the_newest(paths, backups) -> None:
    bdir, put = backups
    put(name(120), name(60, unique="22223333"))
    prune_aged(paths, P, AGE, NOW)
    assert sorted(p.name for p in bdir.iterdir()) == [name(60, unique="22223333"),
                                                      name(60, unique="22223333") + ".sig"]


def test_a_clock_jump_never_shrinks_the_history(paths, backups) -> None:
    bdir, put = backups
    put(name(30), name(1, unique="22223333"))
    assert prune_aged(paths, P, AGE, NOW + timedelta(days=400)) == []


def test_the_newest_signed_one_is_kept_behind_an_unsigned_newest(paths, backups) -> None:
    bdir, put = backups
    put(name(90), name(60, unique="22223333"))
    put(name(50, unique="44445555"), signed=False)
    prune_aged(paths, P, AGE, NOW)
    assert {p.name for p in bdir.iterdir() if not p.name.endswith(".sig")} == {
        name(60, unique="22223333"), name(50, unique="44445555")}


def test_a_paired_snapshot_is_kept(paths, backups, monkeypatch) -> None:
    _bdir, put = backups
    paired = name(80)
    put(paired, name(1, unique="22223333"))
    monkeypatch.setattr(snapshot_age, "paired_snapshots", lambda p, project: {paired})
    assert prune_aged(paths, P, AGE, NOW) == []


def test_an_unreadable_pairing_expires_nothing_and_says_so(paths, backups, monkeypatch,
                                                           capsys) -> None:
    _bdir, put = backups
    put(name(80), name(1, unique="22223333"))

    def unreadable(p, project):
        raise StateError("previous.json is damaged")
    monkeypatch.setattr(snapshot_age, "paired_snapshots", unreadable)
    assert prune_aged(paths, P, AGE, NOW) == []
    assert "previous.json is damaged" in capsys.readouterr().err


def test_a_snapshot_ahead_of_the_clock_stops_expiry(paths, backups, capsys) -> None:
    _bdir, put = backups
    put(name(80), name(-3, unique="22223333"))
    assert prune_aged(paths, P, AGE, NOW) == []
    assert "ahead of the clock" in capsys.readouterr().err


def _config(paths, extra: str) -> None:
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n"
                                 + extra)


def test_expire_projects_applies_the_setting(paths, backups) -> None:
    bdir, put = backups
    put(name(80), name(1, unique="22223333"))
    _config(paths, "backup_max_age: 5w\n")
    assert expire_projects(paths, [P]) is True
    assert not (bdir / name(80)).exists()


def test_unset_expires_nothing(paths, backups) -> None:
    bdir, put = backups
    put(name(80), name(1, unique="22223333"))
    _config(paths, "")
    assert expire_projects(paths, [P]) is True
    assert (bdir / name(80)).exists()


def test_a_wrong_setting_expires_nothing_and_fails(paths, backups, capsys) -> None:
    bdir, put = backups
    put(name(80), name(1, unique="22223333"))
    _config(paths, "backup_max_age: 35\n")
    assert expire_projects(paths, [P]) is False
    assert (bdir / name(80)).exists()
    assert "backup_max_age" in capsys.readouterr().err


def test_a_config_that_cannot_be_loaded_is_said(paths, backups, capsys) -> None:
    bdir, put = backups
    put(name(80), name(1, unique="22223333"))
    assert expire_projects(paths, [P]) is True
    assert (bdir / name(80)).exists()
    assert "config cannot be loaded" in capsys.readouterr().err


def test_a_busy_project_waits_for_the_next_night(paths, backups) -> None:
    bdir, put = backups
    put(name(80), name(1, unique="22223333"))
    _config(paths, "backup_max_age: 35d\n")
    with project_lock(P, paths):
        assert expire_projects(paths, [P]) is True
    assert (bdir / name(80)).exists()


def test_backup_all_fails_when_age_expiry_fails(paths, monkeypatch) -> None:
    (paths.projects / P).mkdir(parents=True, exist_ok=True)
    seen = []
    monkeypatch.setattr(backup_cmd, "project_dir_names", lambda p: [P, "broken"])
    monkeypatch.setattr(backup_cmd, "is_blocked", lambda name, p: None)
    monkeypatch.setattr(backup_cmd, "_attempt_isolated",
                        lambda name, p, signer: backup_cmd.BackupAttemptResult.OK
                        if name == P else backup_cmd.BackupAttemptResult.FAILED)
    monkeypatch.setattr(backup_cmd, "deliver", lambda *a, **k: None)
    monkeypatch.setattr(backup_cmd, "expire_projects",
                        lambda p, projects: seen.append(projects) or False)
    assert backup_cmd.run_backup_all(paths) == 1
    assert seen == [[P]]   # a project whose backup failed is not expired
    monkeypatch.setattr(backup_cmd, "project_dir_names", lambda p: [P])
    assert backup_cmd.run_backup_all(paths) == 1   # only the expiry failed
