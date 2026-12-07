# SPDX-License-Identifier: Apache-2.0
"""Regressions from the third review of the log retention bounds."""
from __future__ import annotations

import errno
import os
from datetime import timedelta

import pytest

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds import files
from boxmunge.log_bounds.plan import Remove, preview_key
from tests.test_log_bounds.conftest import (
    CROWDSEC_YAML_NO_FLUSH, NOW, aged, ago, logrus_line, set_age,
)

LOCAL = "etc/crowdsec/config.yaml.local"


def _run(paths, layout, host, age="3d", **kw):
    set_age(paths, age)
    kw.setdefault("now", NOW)
    return bounds.run(paths, layout=layout, host=host, **kw)


@pytest.fixture
def no_packaged_flush(root):
    (root / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML_NO_FLUSH)


def test_a_write_failure_is_retried_the_next_day(paths, layout, host, root, no_packaged_flush,
                                                 monkeypatch) -> None:
    """ENOSPC is no failed restart: the timer's next run applies the change."""
    monkeypatch.setenv("BOXMUNGE_RETENTION_UNATTENDED", "1")
    real = files.atomic_write_bytes

    def full(*a, **kw):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(files, "atomic_write_bytes", full)
    first = _run(paths, layout, host)
    assert any("No space left" in p for p in first.problems)
    assert bounds.read_record(paths)["failed_changes"] == {}
    monkeypatch.setattr(files, "atomic_write_bytes", real)
    assert _run(paths, layout, host, now=NOW + timedelta(days=1)).ok
    assert "max_age: 72h" in (root / LOCAL).read_text()


def test_a_failed_manual_retry_restarts_the_week(paths, layout, host, root, no_packaged_flush,
                                                 monkeypatch) -> None:
    host.inactive.add("crowdsec")
    _run(paths, layout, host)                                     # day 0: fails
    _run(paths, layout, host, now=NOW + timedelta(days=5))        # by hand: fails again
    record = bounds.read_record(paths)["failed_changes"]
    entry = next(iter(record.values()))
    assert entry["at"] == (NOW + timedelta(days=5)).isoformat()
    assert "crowdsec is not active" in entry["error"]
    monkeypatch.setenv("BOXMUNGE_RETENTION_UNATTENDED", "1")
    host.calls.clear()
    _run(paths, layout, host, now=NOW + timedelta(days=9))        # within a week of day 5
    assert "restart crowdsec" not in host.calls
    again = next(iter(bounds.read_record(paths)["failed_changes"].values()))
    assert again["at"] == entry["at"]                             # a skip does not extend it


def test_an_unholdable_file_is_counted(paths, layout, host, root, monkeypatch) -> None:
    old = paths.logs / "boxmunge.log.2026-10-01"
    old.write_text("{}\n")

    def refuse(*_a):
        raise OSError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(files, "hold", refuse)
    outcome = _run(paths, layout, host, "30d")
    assert outcome.hold_failed == 1 and old.exists()
    assert outcome.planned_removals == (outcome.removed + outcome.already_gone
                                        + outcome.hold_failed + outcome.not_attempted)


def test_a_purge_holds_only_what_the_preview_listed(paths, layout, host, root,
                                                    monkeypatch) -> None:
    (paths.logs / "boxmunge.log.2026-10-01").write_text("{}\n")
    held = []
    real = files.hold
    monkeypatch.setattr(files, "hold", lambda *a: held.append(a[1]) or real(*a))
    outcome = _run(paths, layout, host, "30d", purge=True, only=frozenset())
    assert held == [] and outcome.new_since_preview >= 1 and outcome.removed == 0


def test_an_inode_reused_under_another_name_does_not_match(paths, layout, host, root) -> None:
    old = paths.logs / "boxmunge.log.2026-10-01"
    old.write_text("{}\n")
    set_age(paths, "30d")
    preview = bounds.run(paths, dry_run=True, purge=True, layout=layout, host=host, now=NOW)
    key = next(preview_key(a) for r in preview.sources for a in r.plan.actions
               if isinstance(a, Remove))
    renamed = (key[0], key[1], "boxmunge.log.2026-10-02", key[3])
    outcome = bounds.run(paths, purge=True, only=frozenset({renamed}), layout=layout,
                         host=host, now=NOW)
    assert old.exists() and outcome.new_since_preview >= 1


def test_a_failing_crowdsec_check_keeps_the_removals_that_need_no_reload(
        paths, layout, host, root) -> None:
    host.invalid_crowdsec = "bad"
    aged(root / "var/log/crowdsec.log", logrus_line(ago(40)), 0.1)       # due a rotation
    old = aged(root / "var/log/crowdsec.log.20261001T000000Z", logrus_line(ago(40)), 35)
    outcome = _run(paths, layout, host, "30d")
    assert not old.exists() and (root / "var/log/crowdsec.log").exists()
    assert "reload crowdsec" not in host.calls
    assert any("not rotated" in p for p in outcome.problems)


def test_trailing_text_after_the_end_marker_is_refused(paths, layout, host, root,
                                                       no_packaged_flush) -> None:
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    assert _run(paths, layout, host).ok
    text = (root / LOCAL).read_text().replace("# <<< boxmunge retention",
                                              "# <<< boxmunge retention and more")
    (root / LOCAL).write_text(text)
    outcome = _run(paths, layout, host, None)
    assert any("end marker line was changed" in p for p in outcome.problems)
    assert (root / LOCAL).read_text() == text


def test_a_marked_file_turned_crlf_gets_the_crlf_message(paths, layout, host, root,
                                                        no_packaged_flush) -> None:
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    assert _run(paths, layout, host).ok
    crlf = (root / LOCAL).read_bytes().replace(b"\n", b"\r\n")
    (root / LOCAL).write_bytes(crlf)
    outcome = _run(paths, layout, host, None)
    assert any("CR (Windows or old Mac) line endings" in p for p in outcome.problems)
    assert (root / LOCAL).read_bytes() == crlf


def test_the_upgrade_warning_says_when_it_is_retried(paths, fake_timers, capsys,
                                                     monkeypatch) -> None:
    from boxmunge.commands import upgrade_cmd
    from boxmunge.log_bounds.apply import Outcome, SourceResult
    from boxmunge.log_bounds.plan import SourcePlan
    from tests.test_commands.test_upgrade_apply_timers import _apply
    monkeypatch.setattr(upgrade_cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(upgrade_cmd, "run_log_bounds", lambda p: Outcome(
        "3d", sources=[SourceResult(SourcePlan("x"), problems=["y"])]))
    assert _apply(paths, fake_timers.events) == 0
    assert "which it retries a week later" in capsys.readouterr().err
    assert os.environ.get("BOXMUNGE_RETENTION_UNATTENDED") is None


def _fail_second_write(monkeypatch, code=errno.ENOSPC):
    """config.yaml.local (Debian's own) gets boxmunge's change; putting it
    back then hits a full disk."""
    real, writes = files.atomic_write_bytes, {"n": 0}

    def write(path, *a, **kw):
        if path.name == "config.yaml.local":
            writes["n"] += 1
        if writes["n"] == 2 and path.name == "config.yaml.local":
            raise OSError(code, os.strerror(code))
        return real(path, *a, **kw)
    monkeypatch.setattr(files, "atomic_write_bytes", write)


def test_restart_and_restore_failing_is_recorded_and_retried_by_hand(
        paths, layout, host, root, no_packaged_flush, monkeypatch) -> None:
    host.inactive.add("crowdsec")
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    _fail_second_write(monkeypatch)
    first = _run(paths, layout, host)
    problem = next(p for p in first.problems if p.startswith("crowdsec database"))
    assert problem.index("crowdsec is not active") < problem.index("No space left")
    assert "boxmunge's change is still in" in problem
    local = str(root / LOCAL)
    assert local in bounds.read_record(paths)["failed_changes"]
    monkeypatch.setattr(files, "atomic_write_bytes",
                        __import__("boxmunge.fileutil", fromlist=["x"]).atomic_write_bytes)
    monkeypatch.setenv("BOXMUNGE_RETENTION_UNATTENDED", "1")
    host.calls.clear()
    timer = _run(paths, layout, host, now=NOW + timedelta(days=1))
    assert "restart crowdsec" not in host.calls
    assert any("not retried" in p for p in timer.problems)
    monkeypatch.delenv("BOXMUNGE_RETENTION_UNATTENDED")
    host.inactive.clear()
    host.calls.clear()
    manual = _run(paths, layout, host, now=NOW + timedelta(days=2))
    assert manual.ok, manual.problems
    assert host.calls.count("restart crowdsec") == 1           # the service, not a rewrite
    assert bounds.read_record(paths)["failed_changes"] == {}


def test_an_invalid_change_that_cannot_be_put_back_is_loud_and_reported_next_run(
        paths, layout, host, root, no_packaged_flush, monkeypatch) -> None:
    checks = {"n": 0}
    real = host.crowdsec_check

    def check(config):
        checks["n"] += 1
        if checks["n"] >= 2:                  # valid before, refused with boxmunge's change
            host.invalid_crowdsec = "unknown field"
        real(config)
    host.crowdsec_check = check
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    _fail_second_write(monkeypatch)
    first = _run(paths, layout, host)
    assert any("the configuration CrowdSec refuses is STILL in" in p and str(root / LOCAL) in p
               for p in first.problems)
    assert "restart crowdsec" not in host.calls
    monkeypatch.setattr(files, "atomic_write_bytes",
                        __import__("boxmunge.fileutil", fromlist=["x"]).atomic_write_bytes)
    host.calls.clear()
    second = _run(paths, layout, host, now=NOW + timedelta(days=1))
    assert any("does not pass `crowdsec -t`" in p for p in second.problems)
    assert "restart crowdsec" not in host.calls and "reload crowdsec" not in host.calls


@pytest.mark.parametrize(("code", "advice", "absent"), [
    (errno.ENOSPC, "Free the space", "immutable"),
    (errno.EPERM, "EPERM (Operation not permitted): fix the permission or the immutable", "Free the space"),
])
def test_the_put_back_advice_follows_the_error(paths, layout, host, root, no_packaged_flush,
                                               monkeypatch, code, advice, absent) -> None:
    host.inactive.add("crowdsec")
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    _fail_second_write(monkeypatch, code)
    first = _run(paths, layout, host)
    problem = next(p for p in first.problems if p.startswith("crowdsec database"))
    assert advice in problem and absent not in problem
