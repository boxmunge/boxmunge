# SPDX-License-Identifier: Apache-2.0
"""The retention command: registration, who may run it, text and JSON output."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import cli, shell
from boxmunge.commands import retention_cmd
from boxmunge.commands.usage import USAGE
from boxmunge.retention.render import render_text, to_json_doc
from boxmunge.retention.rows import Report, Row

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


def _report():
    old = NOW - timedelta(days=40)
    rows = (Row("caddy access and runtime log", "boxmunge", "size: 5 x 50 MB", timedelta(days=30), old),
            Row("journal", "Debian default", "size caps, no age", timedelta(days=30), None,
                "journalctl returned no entry"),
            Row("local snapshots: nightly", "boxmunge", "count", None, old, newest=NOW))
    return Report(NOW, timedelta(days=30), rows, "holds: none (not available yet)", ("x",))


def test_text_flags_exceeding_and_unmeasured():
    text = render_text(_report())
    assert "Log retention: logging.max_age 30d" in text
    assert "EXCEEDS max_age by 10 d" in text
    assert "not measured: journalctl returned no entry" in text
    assert "target:  unset: no age limit" in text
    assert "holds: none (not available yet)" in text


def test_json_document():
    doc = to_json_doc(_report())
    caddy, journal, snap = doc["rows"]
    assert caddy["exceeds_by_days"] == 10 and caddy["oldest_age_days"] == 40
    assert journal["oldest"] is None and journal["oldest_note"]
    assert snap["target"] == "unset: no age limit" and snap["exceeds_by_days"] is None
    json.dumps(doc)


def test_registered_and_documented_but_not_in_the_deploy_shell():
    assert cli.COMMANDS["retention"] is retention_cmd.cmd_retention
    assert "retention" in USAGE
    assert not {"retention", "retention-apply"} & shell.ALLOWED_COMMANDS


def test_refuses_non_root(monkeypatch, capsys):
    monkeypatch.setattr(retention_cmd, "running_as_root", lambda: False)
    with pytest.raises(SystemExit) as e:
        retention_cmd.cmd_retention([])
    assert e.value.code == 1 and "sudo boxmunge-server retention" in capsys.readouterr().err


def test_output_and_exit_status(monkeypatch, capsys):
    monkeypatch.setattr(retention_cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(retention_cmd, "load_config", lambda paths: {})
    monkeypatch.setattr("boxmunge.retention.collect.collect_report", lambda paths, config: _report())
    retention_cmd.cmd_retention(["--json"])
    assert json.loads(capsys.readouterr().out)["rows"][0]["source"].startswith("caddy")
    retention_cmd.cmd_retention([])
    assert "EXCEEDS" in capsys.readouterr().out


def test_wrong_setting_is_an_error_exit(monkeypatch, capsys):
    monkeypatch.setattr(retention_cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(retention_cmd, "load_config", lambda paths: {"logging": {"max_age": "30"}})
    with pytest.raises(SystemExit) as e:
        retention_cmd.cmd_retention([])
    assert e.value.code == 1 and "logging.max_age" in capsys.readouterr().err


def test_hostile_boxmunge_log_and_a_raising_collector_do_not_kill_the_report(tmp_path, monkeypatch):
    from boxmunge.paths import BoxPaths
    from boxmunge.retention import collect, crowdsec, docker_logs, journal
    paths = BoxPaths(tmp_path)
    paths.logs.mkdir()
    paths.log_file.write_bytes(b"[" * 30000 + b"]" * 30000 + b"\n")
    monkeypatch.setattr(docker_logs, "list_containers", lambda: [])
    monkeypatch.setattr(journal, "collect", lambda age: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(crowdsec, "collect", lambda age: Row("crowdsec alerts", "x", "b", None, None, "n"))
    report = collect.collect_report(paths, {})
    by = {r.source: r for r in report.rows}
    assert by["journal"].oldest_note == "cannot read: RuntimeError"
    assert "boxmunge.log" in " ".join(by) and any("no readable" in r.oldest_note for r in report.rows)
    assert "less than a day" in render_text(Report(NOW, None, (Row("s", "o", "b", timedelta(days=1), NOW - timedelta(days=1, hours=2)),), "h", ()))
