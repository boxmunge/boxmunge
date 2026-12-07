# SPDX-License-Identifier: Apache-2.0
"""Preservation holds in the retention run: a held source keeps every file
(no removal, no rotation to prune, --purge-now included) and its service's
own age deletion is switched off; ending the hold lets the next run prune.
A holds record that cannot be read refuses the whole run."""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest

from boxmunge.commands.retention_apply_cmd import print_outcome
from boxmunge.holds import store
from boxmunge.holds.model import SOURCES, Hold
from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.crowdsec_db import HOLD_HOURS
from boxmunge.log_bounds.hold_apply import apply_hold_configs
from tests.test_log_bounds.conftest import (
    MID, NOW, aged, ago, archived_name, audit_line, fail2ban_line, journal_header,
    logrus_line, set_age, snapshot,
)

JOURNAL = f"var/log/journal/{MID}"
WHO = {"sudo_user": "alice", "sudo_uid": 1001, "uid": 0}
HOLD_ID = "01JF3Z8V4QK7W2M5N6P8R9S0TA"


def _hold(paths, *sources: str, project: str | None = None) -> Hold:
    h = Hold(HOLD_ID, "abuse report 42", project, tuple(s for s in SOURCES if s in sources),
             WHO, datetime(2026, 12, 1, tzinfo=timezone.utc))
    store.save(paths, (h,))
    return h


def _end(paths, h: Hold) -> None:
    store.save(paths, (h.ended(NOW, WHO),))


def _run(paths, layout, host, age="30d", **kw):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW, **kw)


def _held(outcome) -> list[str]:
    return sorted(h.name for r in outcome.sources for h in r.plan.held)


def _us(days: float) -> int:
    return int(ago(days) * 1_000_000)


def _old_journal(root) -> str:
    name = archived_name(_us(40), 1)
    data = bytearray(journal_header(_us(40), state=2))
    data[192:200] = _us(35).to_bytes(8, "little")
    (root / JOURNAL / name).write_bytes(bytes(data))
    return name


def test_a_held_journal_keeps_its_archives_and_loses_its_age_backstop(
        paths, layout, host, root) -> None:
    name = _old_journal(root)
    (root / JOURNAL / "system.journal").write_bytes(journal_header(_us(3), state=1))
    h = _hold(paths, "journal")
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert (root / JOURNAL / name).exists() and "journal rotate" not in host.calls
    assert _held(outcome) == [name]
    dropin = layout.journald_dropin.read_text()
    assert "MaxRetentionSec" not in dropin and "MaxFileSec=1day" in dropin
    _end(paths, h)
    after = _run(paths, layout, host)
    assert after.ok and not (root / JOURNAL / name).exists()
    assert "MaxRetentionSec=30day" in layout.journald_dropin.read_text()


def test_a_held_crowdsec_database_overrides_the_packaged_flush_until_the_hold_ends(
        paths, layout, host, root) -> None:
    h = _hold(paths, "crowdsec")
    outcome = _run(paths, layout, host, "3d")
    assert outcome.ok, outcome.problems
    local = layout.crowdsec_local.read_text()
    assert f"max_age: {HOLD_HOURS}h" in local and "restart crowdsec" in host.calls
    _end(paths, h)
    assert _run(paths, layout, host, "3d").ok
    assert "max_age: 72h" in layout.crowdsec_local.read_text()


def test_a_held_crowdsec_database_with_no_flush_age_anywhere_gets_no_block(
        paths, layout, host, root) -> None:
    from tests.test_log_bounds.conftest import CROWDSEC_YAML_NO_FLUSH
    (root / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML_NO_FLUSH)
    _hold(paths, "crowdsec")
    outcome = _run(paths, layout, host, "3d")
    assert outcome.ok and not layout.crowdsec_local.exists()
    assert any("deletes no alert by age" in n for r in outcome.sources for n in r.plan.notes)


def test_a_hold_applies_even_with_the_setting_unset(paths, layout, host, root) -> None:
    """Debian's own 7d flush would delete what the hold keeps."""
    _hold(paths, "crowdsec")
    assert _run(paths, layout, host, None).ok
    assert f"max_age: {HOLD_HOURS}h" in layout.crowdsec_local.read_text()


def test_held_text_logs_keep_their_closed_files_and_are_not_rotated(
        paths, layout, host, root) -> None:
    log = root / "var/log"
    aged(log / "crowdsec.log", logrus_line(ago(3)), 0.1)
    aged(log / "crowdsec.log.20261101T043000Z", logrus_line(ago(37)), 36)
    aged(log / "fail2ban.log", fail2ban_line(ago(3)), 0.1)
    aged(log / "fail2ban.log.1", fail2ban_line(ago(40)), 35)
    h = _hold(paths, "crowdsec", "fail2ban")
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert "reload crowdsec" not in host.calls and "fail2ban flushlogs" not in host.calls
    assert (log / "crowdsec.log.20261101T043000Z").exists() and (log / "fail2ban.log.1").exists()
    assert {"crowdsec.log.20261101T043000Z", "fail2ban.log.1"} <= set(_held(outcome))
    _end(paths, h)
    assert _run(paths, layout, host).ok
    assert not (log / "crowdsec.log.20261101T043000Z").exists()
    assert not (log / "fail2ban.log.1").exists()


def test_held_auditd_keeps_its_logs_and_its_num_logs(paths, layout, host, root) -> None:
    audit = root / "var/log/audit"
    aged(audit / "audit.log", audit_line(ago(3)), 0.1)
    aged(audit / "audit.log.1", audit_line(ago(5)), 4)
    h = _hold(paths, "audit")
    before = layout.auditd_conf.read_text()
    outcome = _run(paths, layout, host, "1d")            # num_logs 3 would keep fewer than 5
    assert outcome.ok, outcome.problems
    assert layout.auditd_conf.read_text() == before
    assert not any(c.startswith("signal") for c in host.calls)
    assert (audit / "audit.log.1").exists() and "audit.log.1" in _held(outcome)
    _end(paths, h)
    assert _run(paths, layout, host, "1d").ok
    assert "num_logs = 3" in layout.auditd_conf.read_text()
    assert not (audit / "audit.log.2").exists()          # rotated to .2, then removed


def test_held_auditd_still_takes_a_change_that_keeps_more(paths, layout, host, root) -> None:
    _hold(paths, "audit")
    assert _run(paths, layout, host, "30d").ok
    assert "num_logs = 32" in layout.auditd_conf.read_text()


def test_held_boxmunge_log_archives_stay(paths, layout, host, root) -> None:
    old = paths.logs / f"boxmunge.log.{date(2026, 11, 1).isoformat()}"
    old.write_text("{}\n")
    h = _hold(paths, "boxlogs")
    outcome = _run(paths, layout, host)
    assert outcome.ok and old.exists() and old.name in _held(outcome)
    _end(paths, h)
    assert _run(paths, layout, host).ok and not old.exists()


def test_purge_now_refuses_held_files_and_names_the_hold(paths, layout, host, root,
                                                          capsys) -> None:
    name = _old_journal(root)
    aged(root / "var/log/audit/audit.log.1", audit_line(ago(60)), 2)
    _hold(paths, "journal")
    preview = _run(paths, layout, host, dry_run=True, purge=True)
    print_outcome(preview, preview=True, reasons={HOLD_ID: "abuse report 42"})
    out = capsys.readouterr().out
    assert f"held: {root / JOURNAL / name}" in out and f"{HOLD_ID} abuse report 42" in out
    outcome = _run(paths, layout, host, purge=True, only=preview.removal_idents)
    assert (root / JOURNAL / name).exists()
    assert not (root / "var/log/audit/audit.log.1").exists()   # not held: purged
    assert outcome.ok


def test_a_project_hold_changes_nothing_in_the_box_logs(paths, layout, host, root) -> None:
    name = _old_journal(root)
    _hold(paths, "caddy", "containers", "offsite", project="myapp")
    assert _run(paths, layout, host).ok and not (root / JOURNAL / name).exists()


@pytest.mark.parametrize("text", ["garbage", '{"version": 1, "holds": [{"id": "x"}]}', "{}"])
def test_an_unreadable_holds_record_refuses_the_run_and_deletes_nothing(
        paths, layout, host, root, text) -> None:
    _old_journal(root)
    aged(root / "var/log/audit/audit.log.1", audit_line(ago(60)), 50)
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    store.record_path(paths).write_text(text)
    before = snapshot(root)
    for kw in ({"dry_run": True}, {}, {"purge": True}):
        outcome = _run(paths, layout, host, **kw)
        assert outcome.refused and "holds record cannot be read" in outcome.refused
        assert not outcome.ok
    assert snapshot(root) == before and host.calls == []
    unset = _run(paths, layout, host, None)              # unset, a revert would run: refused
    assert unset.refused


def test_starting_a_hold_applies_only_the_held_sources_settings(paths, layout, host,
                                                               root) -> None:
    name = _old_journal(root)
    aged(root / "var/log/audit/audit.log.1", audit_line(ago(60)), 50)
    set_age(paths, "30d")
    assert _run(paths, layout, host).ok
    _old_journal(root)
    aged(root / "var/log/audit/audit.log.1", audit_line(ago(60)), 50)
    host.calls.clear()
    _hold(paths, "journal", "crowdsec")
    applied = apply_hold_configs(paths, layout=layout, host=host, now=NOW)
    assert applied.ok, applied.problems
    assert [r.plan.source for r in applied.sources] == ["journal", "crowdsec database",
                                                        "crowdsec logs"]
    assert "MaxRetentionSec" not in layout.journald_dropin.read_text()
    assert f"max_age: {HOLD_HOURS}h" in layout.crowdsec_local.read_text()
    assert (root / JOURNAL / name).exists()
    assert (root / "var/log/audit/audit.log.1").exists()      # nothing pruned, even unheld
    assert [c for c in host.calls if c != "fail2ban get logtarget"] == [
        "restart systemd-journald", "restart crowdsec"]
    assert bounds.read_record(paths)["ran_at"] == NOW.isoformat()   # the run's, untouched


def test_a_held_source_that_cannot_be_planned_fails_the_hold_start(paths, layout, host,
                                                                  root, capsys) -> None:
    """A held CrowdSec whose config fails `crowdsec -t`, or a held journal whose
    drop-in is someone else's: the hold's settings are not in place, and
    `hold start` must say so and exit non-zero, never report success."""
    from boxmunge.commands.hold_cmd import _report_applied
    set_age(paths, "30d")
    host.invalid_crowdsec = "line 3: bad key"
    layout.journald_dropin.parent.mkdir(parents=True)
    layout.journald_dropin.write_text("[Journal]\nSystemMaxUse=1G\n")
    _hold(paths, "journal", "crowdsec")
    applied = apply_hold_configs(paths, layout=layout, host=host, now=NOW)
    failed = {r.plan.source for r in applied.sources if r.problems}
    assert {"journal", "crowdsec database"} <= failed and not applied.ok
    assert not layout.crowdsec_local.exists()
    assert _report_applied(applied) == 1
    err = capsys.readouterr().err
    assert "crowdsec -t" in err and "someone" in err


def test_an_operators_flush_without_max_age_is_a_held_problem(paths, layout, host,
                                                              root) -> None:
    from boxmunge.commands.hold_cmd import _report_applied
    set_age(paths, "30d")
    layout.crowdsec_local.write_text("db_config:\n  flush:\n    max_items: 5000\n")
    _hold(paths, "crowdsec")
    applied = apply_hold_configs(paths, layout=layout, host=host, now=NOW)
    (problem,) = applied.problems
    assert "cannot override" in problem and "logging.max_age" not in problem
    assert _report_applied(applied) == 1


def test_hold_start_says_when_it_waits_for_a_run(paths) -> None:
    import fcntl
    import os
    from boxmunge.lock_file import open_root_lock
    from boxmunge import root_record
    root_record.dir_ok(paths, create=True, what="test")
    fd = open_root_lock(paths, bounds.lock_path(paths))
    fcntl.flock(fd, fcntl.LOCK_EX)
    said: list[str] = []

    def waiting() -> None:
        said.append("waiting")
        os.close(fd)                     # the "run" finishes
    with bounds.bounds_lock(paths, waiting=waiting):
        pass
    assert said == ["waiting"]
