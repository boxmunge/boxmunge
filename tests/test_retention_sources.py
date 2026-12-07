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


def test_journald_bound(tmp_path):
    conf, drop = tmp_path / "journald.conf", tmp_path / "d"
    assert journal.journald_bound(conf, drop).startswith("size caps, no age")
    conf.write_text("[Journal]\n#SystemMaxUse=\nSystemMaxUse=1G\n")
    drop.mkdir()
    assert journal.journald_bound(conf, drop) == "size caps, no age: SystemMaxUse=1G"
    (drop / "50-age.conf").write_text("[Journal]\nMaxRetentionSec=1month\n")
    assert journal.journald_bound(conf, drop) == "age: MaxRetentionSec=1month, SystemMaxUse=1G"
    conf.write_text("[Journal\nbroken")
    assert journal.journald_bound(conf, drop).startswith("unreadable")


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
    assert snapshots.collect_local(paths, None)[0].oldest_note == "no snapshots"
    _snap(paths, "app", "2026-10-01T020000", "nightly")
    _snap(paths, "app", "2026-12-06T020000", "nightly")
    _snap(paths, "blog", "2026-11-15T020000", "manual")
    rows = {r.source: r for r in snapshots.collect_local(paths, timedelta(days=35), NOW)}
    nightly = rows["local snapshots: nightly"]
    assert nightly.oldest.month == 10 and nightly.newest.day == 6
    assert nightly.exceeds_by(NOW).days == 31
    assert any("1 snapshot(s)" in n for n in nightly.notes)
    assert rows["local snapshots: manual"].bound == "count: 5 per project"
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
