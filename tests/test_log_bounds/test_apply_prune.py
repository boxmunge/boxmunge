# SPDX-License-Identifier: Apache-2.0
"""Back-dated logs: each run rotates an active file whose first record is
over a day old and removes every closed file whose first record is past
max_age minus one day; nothing younger goes, and a file that cannot be read
as its log is reported and kept."""
from __future__ import annotations

import gzip
from datetime import date

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.horizon import Horizon
from tests.test_log_bounds.conftest import (
    MID, NOW, ago, archived_name, audit_line, fail2ban_line, journal_header, logrus_line,
    set_age, snapshot,
)

JOURNAL = f"var/log/journal/{MID}"


def _run(paths, layout, host, age="30d"):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW)


def _us(days: float) -> int:
    return int(ago(days) * 1_000_000)


def test_the_horizon_is_a_hard_ceiling() -> None:
    from datetime import timedelta
    h = Horizon(timedelta(days=30), NOW)
    assert h.cutoff == ago(29) and h.rotate_before == ago(1)
    one = Horizon(timedelta(days=1), NOW)
    assert one.cutoff == ago(0) and one.rotate_before == ago(0)


def test_journal_archives_go_by_their_first_entry(paths, layout, host, root) -> None:
    j = root / JOURNAL
    old, young, spans = _us(29.5), _us(28.5), _us(200)
    for head, seq in ((old, 1), (young, 2), (spans, 3)):
        (j / archived_name(head, seq)).write_bytes(journal_header(head, state=2))
    (j / f"user-1000@{'0' * 16}-{'1' * 16}.journal~").write_bytes(journal_header(old, state=1))
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.report.problems
    left = sorted(p.name for p in j.iterdir())
    assert left == sorted([archived_name(young, 2), "system.journal"])
    assert "journal rotate" not in host.calls   # the active file is hours old


def test_an_active_journal_over_a_day_old_is_rotated_then_judged(paths, layout, host,
                                                                  root) -> None:
    j = root / JOURNAL
    (j / "system.journal").write_bytes(journal_header(_us(40), state=1))
    (j / "user-1000.journal").write_bytes(journal_header(_us(3), state=1))
    assert _run(paths, layout, host).ok
    assert host.calls.count("journal rotate") == 1
    names = [p.name for p in j.iterdir() if "@" in p.name]   # the 40-day-old one went
    assert len(names) == 1 and names[0].startswith("user-1000@")
    assert names[0].endswith(f"-{_us(3):016x}.journal")
    host.calls.clear()
    before = snapshot(root)
    assert _run(paths, layout, host).ok
    assert "journal rotate" not in host.calls and snapshot(root) == before


def test_a_journal_file_that_disagrees_with_its_name_is_kept(paths, layout, host, root) -> None:
    j = root / JOURNAL
    lying = j / archived_name(_us(10))
    lying.write_bytes(journal_header(_us(60), state=2))
    (j / archived_name(_us(61), 2)).write_bytes(b"not a journal" * 30)
    outcome = _run(paths, layout, host)
    assert lying.exists() and (j / archived_name(_us(61), 2)).exists()
    problems = " ".join(outcome.report.problems)
    assert "does not match its name" in problems and "no journal header" in problems


def test_crowdsec_logs_rotate_once_and_old_ones_go(paths, layout, host, root) -> None:
    log = root / "var/log"
    (log / "crowdsec.log").write_text(logrus_line(ago(2)) + logrus_line(ago(0.1)))
    (log / "crowdsec_api.log").write_text(logrus_line(ago(5)))
    (log / "crowdsec.log.20261101T043000Z").write_text(logrus_line(ago(37)))
    (log / "crowdsec.log.20261108T043000Z").write_text(logrus_line(ago(28.9)))
    with gzip.open(log / "crowdsec-2026-10-01T00-00-00.000.log.gz", "wt") as f:
        f.write(logrus_line(ago(70)))
    (log / "crowdsec.log.notours").write_text(logrus_line(ago(400)))
    assert _run(paths, layout, host).ok
    assert host.calls.count("reload crowdsec") == 1
    names = sorted(p.name for p in log.iterdir() if p.name.startswith("crowdsec"))
    assert names == ["crowdsec.log", "crowdsec.log.20261108T043000Z",
                     "crowdsec.log.20261207T043000Z", "crowdsec.log.notours",
                     "crowdsec_api.log", "crowdsec_api.log.20261207T043000Z"]
    host.calls.clear()
    assert _run(paths, layout, host).ok
    assert "reload crowdsec" not in host.calls


def test_crowdsec_logging_to_stdout_is_left_to_the_journal(paths, layout, host, root) -> None:
    (root / "etc/crowdsec/config.yaml").write_text("common:\n  log_media: stdout\n")
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(90)))
    outcome = _run(paths, layout, host)
    assert outcome.ok and "reload crowdsec" not in host.calls
    assert any("logs to the journal" in d for d in outcome.report.done)


def test_a_failed_reopen_is_retried_at_the_next_run(paths, layout, host, root) -> None:
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(3)))
    host.fail.add("reload crowdsec")
    assert not _run(paths, layout, host).ok
    host.fail.clear()
    host.calls.clear()
    assert _run(paths, layout, host).ok
    assert host.calls.count("reload crowdsec") == 1


def test_fail2ban_rotates_and_prunes_logrotate_files_too(paths, layout, host, root) -> None:
    log = root / "var/log"
    (log / "fail2ban.log").write_text(fail2ban_line(ago(1.5)))
    (log / "fail2ban.log.1").write_text(fail2ban_line(ago(8)))
    with gzip.open(log / "fail2ban.log.2.gz", "wt") as f:
        f.write(fail2ban_line(ago(31)))
    (log / "fail2ban.log.3").write_text("Traceback (most recent call last):\n")
    outcome = _run(paths, layout, host)
    assert "fail2ban flushlogs" in host.calls
    assert not (log / "fail2ban.log.2.gz").exists() and (log / "fail2ban.log.1").exists()
    assert (log / "fail2ban.log").read_text() == ""            # reopened by flushlogs
    assert (log / "fail2ban.log.3").exists()
    assert [p.split(":")[0] for p in outcome.report.problems] == ["fail2ban log"]


def test_fail2ban_on_the_journal_needs_nothing(paths, layout, host, root) -> None:
    host.logtarget = "SYSTEMD-JOURNAL"
    outcome = _run(paths, layout, host)
    assert outcome.ok
    assert [c for c in host.calls if c.startswith("fail2ban")] == ["fail2ban get logtarget"]


def test_auditd_rotates_then_prunes_by_first_record(paths, layout, host, root) -> None:
    audit = root / "var/log/audit"
    (audit / "audit.log").write_text(audit_line(ago(1.2)))
    (audit / "audit.log.1").write_text(audit_line(ago(20)))
    (audit / "audit.log.2").write_text(audit_line(ago(29.2)))
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.report.problems
    assert "signal USR1 auditd.service" in host.calls
    # .1 (1.2 d) and .2 (20 d) stay, .3 (29.2 d) went.
    assert sorted(p.name for p in audit.iterdir()) == ["audit.log", "audit.log.1", "audit.log.2"]
    assert (audit / "audit.log.2").read_text() == audit_line(ago(20))


def test_one_day_keeps_only_the_newly_opened_files(paths, layout, host, root) -> None:
    (root / "var/log/audit/audit.log.1").write_text(audit_line(ago(0.5)))
    assert _run(paths, layout, host, "1d").ok
    assert sorted(p.name for p in (root / "var/log/audit").iterdir()) == ["audit.log"]


def test_boxmunge_log_archives_go_by_their_day(paths, layout, host, root) -> None:
    for day in (date(2026, 11, 7), date(2026, 11, 8), date(2026, 11, 9), date(2026, 12, 6)):
        (paths.logs / f"boxmunge.log.{day.isoformat()}").write_text("{}\n")
    assert _run(paths, layout, host).ok
    left = sorted(p.name for p in paths.logs.glob("boxmunge.log.*"))
    # The cutoff is 2026-11-08 04:30 UTC: the 8th began (at UTC+14) before it.
    assert left == ["boxmunge.log.2026-11-09", "boxmunge.log.2026-12-06"]


def test_unset_prunes_nothing(paths, layout, host, root) -> None:
    (root / "var/log/audit/audit.log.4").write_text(audit_line(ago(400)))
    (paths.logs / "boxmunge.log.2020-01-01").write_text("{}\n")
    assert _run(paths, layout, host, None).ok
    assert (root / "var/log/audit/audit.log.4").exists()
    assert (paths.logs / "boxmunge.log.2020-01-01").exists()
