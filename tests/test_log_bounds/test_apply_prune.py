# SPDX-License-Identifier: Apache-2.0
"""Back-dated logs, safe by default: each run rotates an active file whose
first record is over a day old and removes a closed file only once its NEWEST
record is past max_age minus one day. A file spanning that point is kept and
listed; one the run rotated is never removed by it. Nothing younger than the
limit goes, and a file that cannot be read as its log is reported and kept."""
from __future__ import annotations

import gzip
import os
from datetime import date, timedelta

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.horizon import Horizon
from tests.test_log_bounds.conftest import (
    MID, NOW, aged, ago, archived_name, audit_line, fail2ban_line, journal_header,
    logrus_line, set_age, snapshot,
)

JOURNAL = f"var/log/journal/{MID}"


def _run(paths, layout, host, age="30d", now=NOW):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=now)


def _us(days: float) -> int:
    return int(ago(days) * 1_000_000)


def _span(head_days: float, tail_days: float, state: int = 2) -> bytes:
    data = bytearray(journal_header(_us(head_days), state=state))
    data[192:200] = _us(tail_days).to_bytes(8, "little")
    return bytes(data)


def _kept(outcome) -> list[str]:
    return [k.name for r in outcome.sources for k in r.plan.kept]


def test_the_horizon() -> None:
    h = Horizon(timedelta(days=30), NOW)
    assert h.cutoff == ago(29) and h.rotate_before == ago(1)
    assert not h.goes(ago(40), ago(28)) and h.goes(ago(40), ago(29.5))
    assert Horizon(timedelta(days=30), NOW, purge=True).goes(ago(40), ago(28))
    assert h.removable_on(ago(28)) == ago(-1)
    one = Horizon(timedelta(days=1), NOW)
    assert one.cutoff == ago(0) and one.rotate_before == ago(0)


def test_journal_archives_go_by_their_newest_entry(paths, layout, host, root) -> None:
    j = root / JOURNAL
    (j / archived_name(_us(40), 1)).write_bytes(_span(40, 29.5))     # all past: goes
    (j / archived_name(_us(200), 2)).write_bytes(_span(200, 6))      # spans: kept
    (j / archived_name(_us(10), 3)).write_bytes(_span(10, 9))        # young: stays
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    left = sorted(p.name for p in j.iterdir() if "@" in p.name)
    assert left == sorted([archived_name(_us(200), 2), archived_name(_us(10), 3)])
    assert _kept(outcome) == [archived_name(_us(200), 2)]


def test_a_spanning_journal_and_audit_log_are_kept_until_they_age_out(
        paths, layout, host, root) -> None:
    """First enablement: months-old active files are rotated, never deleted;
    each goes once its newest line passes the limit."""
    j, audit = root / JOURNAL, root / "var/log/audit"
    (j / "system.journal").write_bytes(_span(120, 0.01, state=1))
    aged(audit / "audit.log", audit_line(ago(120)), 0.01)
    first = _run(paths, layout, host)
    assert first.ok, first.problems
    assert "journal rotate" in host.calls and "signal USR1 auditd.service" in host.calls
    archived = [p for p in j.iterdir() if "@" in p.name]
    assert len(archived) == 1 and (audit / "audit.log.1").exists()
    # Named as the files kept after this run's rotation.
    assert sorted(_kept(first)) == ["audit.log.1", f"system@…-{_us(120):016x}.journal"]
    for p in (audit / "audit.log.1",):        # the run's rotation: last written now
        when = NOW.timestamp()
        os.utime(p, (when, when))
    later = _run(paths, layout, host, now=NOW + timedelta(days=28))
    assert later.ok and archived[0].exists() and (audit / "audit.log.1").exists()
    assert _run(paths, layout, host, now=NOW + timedelta(days=29, hours=1)).ok
    assert not archived[0].exists() and not (audit / "audit.log.1").exists()


def test_purge_removes_whatever_spans_the_limit(paths, layout, host, root) -> None:
    j = root / JOURNAL
    (j / "system.journal").write_bytes(_span(120, 0.01, state=1))
    (j / archived_name(_us(200), 2)).write_bytes(_span(200, 6))
    set_age(paths, "30d")
    outcome = bounds.run(paths, layout=layout, host=host, now=NOW, purge=True)
    assert outcome.ok and not _kept(outcome)
    assert [p.name for p in j.iterdir()] == ["system.journal"]   # the fresh active file


def test_a_journal_file_that_disagrees_with_its_name_is_kept(paths, layout, host, root) -> None:
    j = root / JOURNAL
    lying = j / archived_name(_us(10))
    lying.write_bytes(journal_header(_us(60), state=2))
    (j / archived_name(_us(61), 2)).write_bytes(b"not a journal" * 30)
    outcome = _run(paths, layout, host)
    assert lying.exists() and (j / archived_name(_us(61), 2)).exists()
    problems = " ".join(outcome.problems)
    assert "does not match its name" in problems and "no journal header" in problems


def test_crowdsec_logs_rotate_once_and_old_ones_go(paths, layout, host, root) -> None:
    log = root / "var/log"
    aged(log / "crowdsec.log", logrus_line(ago(2)) + logrus_line(ago(0.1)), 0.1)
    aged(log / "crowdsec_api.log", logrus_line(ago(5)), 4)
    aged(log / "crowdsec.log.20261101T043000Z", logrus_line(ago(37)), 36)
    aged(log / "crowdsec.log.20261108T043000Z", logrus_line(ago(31)), 28.9)
    with gzip.open(log / "crowdsec-2026-10-01T00-00-00.000.log.gz", "wt") as f:
        f.write(logrus_line(ago(70)))
    os.utime(log / "crowdsec-2026-10-01T00-00-00.000.log.gz", (ago(60), ago(60)))
    aged(log / "crowdsec.log.notours", logrus_line(ago(400)), 400)
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert host.calls.count("reload crowdsec") == 1
    names = sorted(p.name for p in log.iterdir() if p.name.startswith("crowdsec"))
    assert names == ["crowdsec.log", "crowdsec.log.20261108T043000Z",
                     "crowdsec.log.20261207T043000Z", "crowdsec.log.notours",
                     "crowdsec_api.log", "crowdsec_api.log.20261207T043000Z"]
    assert _kept(outcome) == ["crowdsec.log.20261108T043000Z"]
    host.calls.clear()
    assert _run(paths, layout, host).ok
    assert "reload crowdsec" not in host.calls


def test_crowdsec_logging_to_stdout_is_left_to_the_journal(paths, layout, host, root) -> None:
    (root / "etc/crowdsec/config.yaml").write_text("common:\n  log_media: stdout\n")
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(90)))
    outcome = _run(paths, layout, host)
    assert outcome.ok and "reload crowdsec" not in host.calls
    assert any("logs to the journal" in n for r in outcome.sources for n in r.plan.notes)


def test_fail2ban_rotates_and_prunes_logrotate_files_too(paths, layout, host, root) -> None:
    log = root / "var/log"
    aged(log / "fail2ban.log", fail2ban_line(ago(1.5)), 0.1)
    aged(log / "fail2ban.log.1", fail2ban_line(ago(8)), 2)
    gz = log / "fail2ban.log.2.gz"
    with gzip.open(gz, "wt") as f:
        f.write(fail2ban_line(ago(38)))
    os.utime(gz, (ago(31), ago(31)))
    (log / "fail2ban.log.3").write_text("Traceback (most recent call last):\n")
    outcome = _run(paths, layout, host)
    assert "fail2ban flushlogs" in host.calls
    assert not gz.exists() and (log / "fail2ban.log.1").exists()
    assert (log / "fail2ban.log").read_text() == ""            # reopened by flushlogs
    assert (log / "fail2ban.log.3").exists()
    assert [p.split(":")[0] for p in outcome.problems] == ["fail2ban log"]


def test_fail2ban_on_the_journal_needs_nothing(paths, layout, host, root) -> None:
    host.logtarget = "SYSTEMD-JOURNAL"
    outcome = _run(paths, layout, host)
    assert outcome.ok
    assert [c for c in host.calls if c.startswith("fail2ban")] == ["fail2ban get logtarget"]


def test_auditd_rotates_then_prunes_by_newest_record(paths, layout, host, root) -> None:
    audit = root / "var/log/audit"
    aged(audit / "audit.log", audit_line(ago(1.2)), 0.1)
    aged(audit / "audit.log.1", audit_line(ago(20)), 19)
    aged(audit / "audit.log.2", audit_line(ago(31)), 29.2)
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert "signal USR1 auditd.service" in host.calls
    # After the rotation: .1 (just rotated) and .2 (20 d) stay, .3 (newest 29.2 d) went.
    assert sorted(p.name for p in audit.iterdir()) == ["audit.log", "audit.log.1", "audit.log.2"]
    assert (audit / "audit.log.2").read_text() == audit_line(ago(20))


def test_one_day_keeps_only_what_this_run_rotated(paths, layout, host, root) -> None:
    """With 1d the cutoff is the run itself: every closed file goes, except the
    one this run just rotated (removed by the next run)."""
    aged(root / "var/log/audit/audit.log.1", audit_line(ago(2)), 1.1)
    aged(root / "var/log/audit/audit.log.2", audit_line(ago(0.9)), 0.5)
    assert _run(paths, layout, host, "1d").ok
    assert sorted(p.name for p in (root / "var/log/audit").iterdir()) == [
        "audit.log", "audit.log.1"]


def test_boxmunge_log_archives_go_by_their_day(paths, layout, host, root) -> None:
    for day in (date(2026, 11, 6), date(2026, 11, 7), date(2026, 11, 8), date(2026, 12, 6)):
        (paths.logs / f"boxmunge.log.{day.isoformat()}").write_text("{}\n")
    outcome = _run(paths, layout, host)
    assert outcome.ok
    left = sorted(p.name for p in paths.logs.glob("boxmunge.log.*"))
    # The cutoff is 2026-11-08 04:30 UTC; a day's lines end at most at 12:00 UTC the
    # next day (UTC-12): the 6th is wholly past, the 7th is kept (spans), the 8th young.
    assert left == ["boxmunge.log.2026-11-07", "boxmunge.log.2026-11-08",
                    "boxmunge.log.2026-12-06"]
    assert "boxmunge.log.2026-11-07" in _kept(outcome)


def test_unset_prunes_nothing(paths, layout, host, root) -> None:
    aged(root / "var/log/audit/audit.log.4", audit_line(ago(400)), 400)
    (paths.logs / "boxmunge.log.2020-01-01").write_text("{}\n")
    assert _run(paths, layout, host, None).ok
    assert (root / "var/log/audit/audit.log.4").exists()
    assert (paths.logs / "boxmunge.log.2020-01-01").exists()


def test_a_second_run_changes_nothing(paths, layout, host, root) -> None:
    (root / JOURNAL / "system.journal").write_bytes(_span(40, 0.01, state=1))
    assert _run(paths, layout, host).ok
    host.calls.clear()
    before = snapshot(root)
    assert _run(paths, layout, host).ok
    assert "journal rotate" not in host.calls and snapshot(root) == before
