# SPDX-License-Identifier: Apache-2.0
"""Whatever goes wrong in one source, the others are still bounded, the run
reports it, and an upgrade never fails or rolls back over it. Names in the
deploy-writable logs/ that only look like archives are never raised on."""
from __future__ import annotations

import gzip
import os

import pytest

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds import journald
from tests.test_log_bounds.conftest import (
    MID, NOW, ago, logrus_line, set_age,
)

DROPIN = "etc/systemd/journald.conf.d/boxmunge-retention.conf"


def _run(paths, layout, host, age="30d", **kw):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW, **kw)


@pytest.mark.parametrize("dry_run", [False, True])
def test_an_unexpected_error_in_one_source_spares_the_others(paths, layout, host, root,
                                                             monkeypatch, dry_run) -> None:
    def boom(*_a):
        raise OSError(5, "Input/output error")
    monkeypatch.setattr(bounds, "SOURCES", ((journald.SOURCE, boom), *bounds.SOURCES[1:]))
    outcome = _run(paths, layout, host, dry_run=dry_run)
    assert outcome.problems == ["journal: unexpected OSError: [Errno 5] Input/output error"]
    assert any(r.plan.actions for r in outcome.sources[1:])
    if not dry_run:
        assert "signal HUP auditd.service" in host.calls


def test_an_unexpected_error_executing_is_reported(paths, layout, host, root) -> None:
    host.restart = lambda unit: (_ for _ in ()).throw(TypeError("bad"))
    outcome = _run(paths, layout, host)
    assert "journal: unexpected TypeError: bad" in outcome.problems
    assert "signal HUP auditd.service" in host.calls


@pytest.mark.parametrize("name", ["boxmunge.log.2026-02-30", "boxmunge.log.2026-13-01",
                                  "boxmunge.log.junk", "boxmunge.log.2026-1-01"])
def test_lookalike_archive_names_never_crash_the_run(paths, layout, host, root, name) -> None:
    (paths.logs / name).write_text("{}\n")
    (paths.logs / "boxmunge.log.2026-01-01").write_text("{}\n")
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert (paths.logs / name).exists() and not (paths.logs / "boxmunge.log.2026-01-01").exists()


def test_a_link_named_like_an_archive_is_left_and_noted(paths, layout, host, root,
                                                       tmp_path) -> None:
    """deploy can plant it: never followed nor removed, and no daily failure."""
    target = tmp_path / "precious"
    target.write_text("keep\n")
    os.symlink(target, paths.logs / "boxmunge.log.2026-01-02")
    outcome = _run(paths, layout, host)
    assert outcome.ok
    assert any("not a regular file" in n for r in outcome.sources for n in r.plan.notes)
    assert (paths.logs / "boxmunge.log.2026-01-02").is_symlink() and target.exists()


def test_impossible_dates_in_a_log_are_a_problem_not_a_crash(paths, layout, host,
                                                             root) -> None:
    (root / "var/log/crowdsec.log.20260101T000000Z").write_text(
        'time="31-02-2026 00:00:00" level=info msg="x"\n')
    with gzip.open(root / "var/log/fail2ban.log.3.gz", "wt") as f:
        f.write("2026-02-30 00:00:00,000 fail2ban.server [1]: INFO x\n")
    outcome = _run(paths, layout, host)
    assert sum("has no timestamp" in p for p in outcome.problems) == 2
    assert (root / DROPIN).exists()


def test_a_crowdsec_common_block_that_is_no_mapping(paths, layout, host, root) -> None:
    (root / "etc/crowdsec/config.yaml").write_text("common: [1, 2]\n")
    outcome = _run(paths, layout, host)
    assert any(p.startswith("crowdsec logs: CrowdSec's common block") for p in outcome.problems)


def test_a_damaged_disposed_journal_is_judged_by_its_name(paths, layout, host, root) -> None:
    j = root / f"var/log/journal/{MID}"
    old = int(ago(40) * 1e6)
    (j / f"system@{old:016x}-{'a' * 16}.journal~").write_bytes(b"\0" * 10)
    young = int(ago(2) * 1e6)
    (j / f"system@{young:016x}-{'b' * 16}.journal~").write_bytes(b"\0" * 10)
    (j / "user-1000.journal").write_bytes(b"short")      # one bad active file
    outcome = _run(paths, layout, host)
    assert not (j / f"system@{old:016x}-{'a' * 16}.journal~").exists()
    assert (j / f"system@{young:016x}-{'b' * 16}.journal~").exists()
    assert [p for p in outcome.problems if "user-1000.journal" in p]


def test_without_crowdsecs_api_there_is_no_daily_reload(paths, layout, host, root) -> None:
    host.lapi = False
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(3)))
    (root / "var/log/crowdsec_api.log").write_text(logrus_line(ago(3)))
    assert _run(paths, layout, host).ok
    assert host.calls.count("reload crowdsec") == 1
    assert not (root / "var/log/crowdsec_api.log").exists()
    host.calls.clear()
    assert _run(paths, layout, host).ok
    assert "reload crowdsec" not in host.calls


def test_a_failed_reopen_renames_the_logs_back(paths, layout, host, root) -> None:
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(3)))
    host.fail.add("reload crowdsec")
    outcome = _run(paths, layout, host)
    assert any("reload crowdsec failed" in p for p in outcome.problems)
    assert (root / "var/log/crowdsec.log").read_text() == logrus_line(ago(3))
    assert not list((root / "var/log").glob("crowdsec.log.2*"))


def test_upgrade_apply_survives_any_retention_failure(paths, fake_timers, capsys,
                                                      monkeypatch) -> None:
    from boxmunge.commands import upgrade_cmd
    from tests.test_commands.test_upgrade_apply_timers import _apply
    monkeypatch.setattr(upgrade_cmd, "running_as_root", lambda: True)

    def crash(_paths):
        raise ValueError("day is out of range for month")
    monkeypatch.setattr(upgrade_cmd, "run_log_bounds", crash)
    assert _apply(paths, fake_timers.events) == 0
    assert fake_timers.events[-1] == "timers restarted"
    err = capsys.readouterr().err
    assert "applying the log retention bounds failed (ValueError" in err


def test_a_future_dated_archive_is_noted(paths, layout, host, root, capsys) -> None:
    from boxmunge.commands.retention_apply_cmd import print_outcome
    (paths.logs / "boxmunge.log.9999-12-31").write_text("{}\n")
    outcome = _run(paths, layout, host)
    assert outcome.ok and (paths.logs / "boxmunge.log.9999-12-31").exists()
    print_outcome(outcome)
    assert "boxmunge.log.9999-12-31 is dated in the future" in capsys.readouterr().out


def test_a_vanishing_journal_dir_entry_spares_the_rest(paths, layout, host, root,
                                                       monkeypatch) -> None:
    top = root / "var/log/journal"
    (top / "gone").mkdir()
    real = os.stat

    def stat(name, *a, **kw):
        if name == "gone":
            raise FileNotFoundError(name)
        return real(name, *a, **kw)
    monkeypatch.setattr(os, "stat", stat)
    outcome = _run(paths, layout, host)
    assert not [p for p in outcome.problems if p.startswith("journal")]


def test_journal_dir_fds_are_closed_when_one_cannot_be_opened(layout, root,
                                                              monkeypatch) -> None:
    from boxmunge.log_bounds import files
    from boxmunge.log_bounds.base import BoundsError
    (root / "var/log/journal/second").mkdir()
    real_open, opened = files.open_dir, []

    def open_dir(path):
        if path.name == "second":
            raise BoundsError("cannot open (test)")
        fd = real_open(path)
        opened.append(fd)
        return fd
    monkeypatch.setattr(files, "open_dir", open_dir)
    with pytest.raises(BoundsError):
        journald._journal_dirs(layout)
    for fd in opened:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_a_fifo_named_like_an_archive_is_called_a_fifo(paths, layout, host, root) -> None:
    os.mkfifo(paths.logs / "boxmunge.log.2026-01-02")
    outcome = _run(paths, layout, host)
    assert outcome.ok
    assert any("not a regular file (a FIFO)" in n for r in outcome.sources for n in r.plan.notes)
