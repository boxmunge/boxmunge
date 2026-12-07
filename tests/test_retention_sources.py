# SPDX-License-Identifier: Apache-2.0
"""retention: journald, CrowdSec, boxmunge.log, snapshots and off-site rows."""
import json
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone

from boxmunge.paths import BoxPaths
from boxmunge.retention import boxlogs, crowdsec, journal, snapshots

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


def _fake(tmp_path, name, body):
    f = tmp_path / name
    f.write_text("#!/bin/sh\n" + body)
    f.chmod(f.stat().st_mode | stat.S_IXUSR)


def test_journald_bound_from_the_merged_config(tmp_path, monkeypatch):
    monkeypatch.setattr(journal, "CONF_ENV", {"LC_ALL": "C", "PATH": str(tmp_path)})
    assert "systemd-analyze missing" in journal.journald_bound()
    _fake(tmp_path, "systemd-analyze", "echo '# /etc/systemd/journald.conf'; echo '[Journal]'\n")
    assert journal.journald_bound().startswith("size caps, no age (")
    _fake(tmp_path, "systemd-analyze", "printf '[Journal]\\nSystemMaxUse=1G\\n'")
    assert journal.journald_bound() == "size caps, no age: SystemMaxUse=1G"
    _fake(tmp_path, "systemd-analyze", "printf '[Journal]\\nSystemMaxUse=1G\\nMaxRetentionSec=1month\\n'")
    assert journal.journald_bound() == "age: MaxRetentionSec=1month, SystemMaxUse=1G"
    _fake(tmp_path, "systemd-analyze", "printf '[Journal]\\nMaxRetentionSec=0\\n'")
    assert journal.journald_bound() == "size caps, no age: MaxRetentionSec=0"
    _fake(tmp_path, "systemd-analyze", "exit 3")
    assert journal.journald_bound().startswith("unreadable")


def test_journal_first_entry_from_journalctl(tmp_path, monkeypatch):
    fake = tmp_path / "journalctl"
    fake.write_text('#!/bin/sh\necho \'{"__REALTIME_TIMESTAMP":"1773000000000000"}\'\n'
                    'echo \'{"__REALTIME_TIMESTAMP":"1774000000000000"}\'\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(tmp_path))
    at, note = journal.first_entry()
    assert at == datetime.fromtimestamp(1773000000, timezone.utc) and note == ""
    monkeypatch.setenv("PATH", str(tmp_path / "none"))
    assert journal.first_entry()[0] is None


def test_journal_first_entry_is_bounded_in_time(tmp_path, monkeypatch):
    _fake(tmp_path, "journalctl", "sleep 30")
    monkeypatch.setenv("PATH", f"{tmp_path}:/bin:/usr/bin")
    monkeypatch.setattr(journal, "READ_TIMEOUT", 1)
    at, note = journal.first_entry()
    assert at is None and "no entry within" in note


def test_crowdsec_bound_merges_local(tmp_path):
    cfg = tmp_path / "config.yaml"
    assert "does not exist" in crowdsec.crowdsec_bound(cfg)
    cfg.write_text("db_config:\n  type: sqlite\n")
    assert crowdsec.crowdsec_bound(cfg) == crowdsec.DEFAULT_BOUND
    (tmp_path / "config.yaml.local").write_text("db_config:\n  flush:\n    max_age: 30d\n")
    assert crowdsec.crowdsec_bound(cfg) == "flush: max_age=30d"
    cfg.write_text(": : bad")
    assert crowdsec.crowdsec_bound(cfg).startswith("unreadable")


def test_crowdsec_oldest_alert_read_only(tmp_path):
    db = tmp_path / "crowdsec.db"
    assert crowdsec.oldest_alert(db)[0] is None   # absent: reported, and not created
    assert not db.exists()
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE alerts (created_at text)")
    assert crowdsec.oldest_alert(db) == (None, "no alerts")
    conn.executemany("INSERT INTO alerts VALUES (?)", [("2026-11-20 10:00:00.1+00:00",),
                                                       ("2026-11-07 10:00:00.123456789+00:00",)])
    conn.commit()
    conn.close()
    at, _ = crowdsec.oldest_alert(db)
    assert at.date().isoformat() == "2026-11-07"
    row = crowdsec.collect(timedelta(days=20), tmp_path / "c.yaml", db)
    assert row.exceeds_by(NOW) is not None and "does not exist" in row.bound


def test_boxmunge_log_oldest_archive(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.logs.mkdir()
    (paths.logs / "boxmunge.log.2026-11-01").write_text(
        json.dumps({"ts": "2026-11-01T01:02:03.000000Z", "msg": "x"}) + "\n")
    paths.log_file.write_text(json.dumps({"ts": "2026-12-07T01:00:00.000000Z"}) + "\n")
    row = boxlogs.collect(paths, timedelta(days=30))
    assert row.oldest.date().isoformat() == "2026-11-01"
    assert row.exceeds_by(NOW).days == 5
    paths.log_file.unlink()
    (paths.logs / "boxmunge.log.2026-11-01").unlink()
    os.symlink("/etc/hostname", paths.log_file)
    assert "refused" in boxlogs.collect(paths, None).oldest_note


def _snap(paths, project, ts, kind):
    d = paths.project_dir(project) / "backups"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{project}-{ts}-abcdef01-{kind}.tar.gz.age").write_bytes(b"x")


def test_local_snapshots_per_kind(tmp_path):
    paths = BoxPaths(tmp_path)
    (paths.projects / "not_a_project.dir").mkdir(parents=True)
    assert snapshots.collect_local(paths, None, NOW)[0].oldest_note == "no snapshots"
    _snap(paths, "app", "2026-10-01T020000", "nightly")
    _snap(paths, "app", "2026-12-06T020000", "nightly")
    _snap(paths, "blog", "2026-11-15T020000", "manual")
    rows = {r.source: r for r in snapshots.collect_local(paths, timedelta(days=35), NOW)}
    nightly = rows["local snapshots: nightly"]
    assert nightly.oldest.month == 10 and nightly.newest.day == 6
    assert nightly.exceeds_by(NOW).days == 31
    assert any("1 snapshot(s)" in n for n in nightly.notes)
    assert rows["local snapshots: manual"].bound == "count: 5 per project, and backup_max_age"
    assert rows["local snapshots: manual"].exceeds_by(NOW) is None


def test_offsite_row_makes_no_network_claim():
    assert snapshots.collect_offsite(None, None, False).oldest_note == "nothing off-site"
    row = snapshots.collect_offsite("b2:bucket", None, False)
    assert "never deleted" in row.bound and "does not contact the network" in row.oldest_note
    assert "lifecycle" in snapshots.collect_offsite("b2:bucket", None, True).bound
    assert "35d" == snapshots.collect_offsite("b2:b", timedelta(days=35), False).target


def test_a_projects_only_snapshot_is_kept_not_flagged(tmp_path):
    paths = BoxPaths(tmp_path)
    _snap(paths, "quiet", "2026-08-01T020000", "nightly")     # only snapshot, far past the limit
    _snap(paths, "busy", "2026-09-01T020000", "manual")       # older extra: would go
    _snap(paths, "busy", "2026-12-06T020000", "nightly")      # newest of busy: kept
    rows = {r.source: r for r in snapshots.collect_local(paths, timedelta(days=35), NOW)}
    nightly, manual = rows["local snapshots: nightly"], rows["local snapshots: manual"]
    assert nightly.exceeds_by(NOW) is None and "newest, kept" in " ".join(nightly.notes)
    assert nightly.oldest.month == 8                           # still shown as measured
    assert manual.exceeds_by(NOW) is not None and "1 snapshot(s)" in manual.notes[0]


def test_one_projects_unlistable_backups_does_not_hide_the_rest(tmp_path):
    paths = BoxPaths(tmp_path)
    _snap(paths, "good", "2026-12-06T020000", "nightly")
    (paths.project_dir("bad")).mkdir(parents=True)
    (paths.project_dir("bad") / "backups").write_text("a file, not a directory")
    rows = {r.source: r for r in snapshots.collect_local(paths, None, NOW)}
    assert "cannot list backups/" in rows["local snapshots: bad"].oldest_note
    assert rows["local snapshots: nightly"].oldest is not None


def test_a_future_dated_name_is_reported_and_does_not_become_the_newest(tmp_path):
    paths = BoxPaths(tmp_path)
    _snap(paths, "app", "2026-08-01T020000", "nightly")   # the real newest: kept
    _snap(paths, "app", "2027-01-01T020000", "manual")    # planted, ahead of the clock
    rows = {r.source: r for r in snapshots.collect_local(paths, timedelta(days=35), NOW)}
    assert "local snapshots: manual" not in rows
    assert "1 found" in rows["local snapshots dated ahead of the clock"].oldest_note
    assert rows["local snapshots: nightly"].exceeds_by(NOW) is None   # still its newest


def test_journald_values_are_printable_and_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(journal, "CONF_ENV", {"LC_ALL": "C", "PATH": str(tmp_path)})
    _fake(tmp_path, "systemd-analyze", "printf '[Journal]\\nSystemMaxUse=1G\\033[2J%s\\n' " + "x" * 200)
    shown = journal.journald_bound()
    assert "\033" not in shown and shown.endswith("...") and len(shown) < 90
    _fake(tmp_path, "systemd-analyze", "/usr/bin/head -c 400000 /dev/zero")
    assert "over 256 KiB" in journal.journald_bound()


def test_whole_file_sources_explain_lines_past_the_limit(tmp_path):
    from boxmunge.retention.rows import Row
    old = NOW - timedelta(days=30, hours=5)
    row = Row("boxmunge.log", "boxmunge", "b", timedelta(days=30), old, whole_files=True,
              file_newest=NOW - timedelta(hours=5))
    text = row.status(NOW)
    assert text.startswith("kept: holds lines older than the limit; removable on 2027-")
    assert "retention-apply --purge-now" in text and "EXCEEDS" not in text
    due = Row("boxmunge.log", "boxmunge", "b", timedelta(days=30), old, whole_files=True,
              file_newest=NOW - timedelta(days=40))
    assert due.status(NOW).startswith("EXCEEDS") and "next retention-apply run" in due.status(NOW)
    unknown = Row("journal", "d", "b", timedelta(days=30), old, whole_files=True)
    assert "removed once its newest line passes the limit" in unknown.status(NOW)
    assert Row("caddy", "b", "b", timedelta(days=30), old).status(NOW).startswith("EXCEEDS")


def test_boxmunge_log_archive_is_a_whole_file_row(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.logs.mkdir()
    (paths.logs / "boxmunge.log.2026-11-01").write_text(
        json.dumps({"ts": "2026-11-01T01:02:03.000000Z"}) + "\n")
    row = boxlogs.collect(paths, timedelta(days=30))
    assert row.whole_files and row.file_newest.date().isoformat() >= "2026-11-02"
    assert row.status(NOW).startswith("EXCEEDS") and "next retention-apply run" in row.status(NOW)
