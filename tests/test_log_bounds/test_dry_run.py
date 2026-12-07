# SPDX-License-Identifier: Apache-2.0
"""retention-apply --dry-run: the same plan a run executes, printed, with
nothing written, removed, rotated or restarted."""
from __future__ import annotations

import gzip
import os

import pytest

from boxmunge.commands.retention_apply_cmd import print_outcome
from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.plan import Config, Remove, Rotate
from tests.test_log_bounds.conftest import (
    MID, NOW, ago, archived_name, audit_line, fail2ban_line, journal_header, logrus_line,
    set_age, snapshot,
)


def _old_box(root, paths) -> None:
    """A box with months of logs, as before logging.max_age is first set (and
    no packaged CrowdSec flush, so the database is bounded too)."""
    from tests.test_log_bounds.conftest import CROWDSEC_YAML_NO_FLUSH
    (root / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML_NO_FLUSH)
    j = root / f"var/log/journal/{MID}"
    (j / "system.journal").write_bytes(journal_header(int(ago(3) * 1e6), state=1))
    span = journal_header(int(ago(250) * 1e6), state=2)
    span = span[:192] + int(ago(6) * 1e6).to_bytes(8, "little") + span[200:]
    (j / archived_name(int(ago(250) * 1e6))).write_bytes(span)
    (j / archived_name(int(ago(10) * 1e6), 2)).write_bytes(journal_header(int(ago(10) * 1e6),
                                                                          state=2))
    (root / "var/log/crowdsec.log").write_text(logrus_line(ago(40)))
    with gzip.open(root / "var/log/fail2ban.log.2.gz", "wt") as f:
        f.write(fail2ban_line(ago(35)))
    (root / "var/log/audit/audit.log").write_text(audit_line(ago(2)))
    (root / "var/log/audit/audit.log.1").write_text(audit_line(ago(60)))
    (paths.logs / "boxmunge.log.2026-09-01").write_text("{}\n")


def _plan_view(outcome) -> tuple[set, list, set]:
    """(files removed, by inode; managed files written or removed; rotations)."""
    removes = {a.ident for r in outcome.sources for a in r.plan.actions if isinstance(a, Remove)}
    configs = [str(a.path) for r in outcome.sources for a in r.plan.actions
               if isinstance(a, Config)]
    rotations = {a.what for r in outcome.sources for a in r.plan.actions if isinstance(a, Rotate)}
    return removes, configs, rotations


def _hold(root, paths) -> dict[tuple[int, int], tuple[str, int]]:
    """Every file, held open: (dev, ino) -> (path, descriptor). An open
    descriptor keeps its inode allocated, so no file the run creates can
    reuse it (Linux reuses freed inode numbers at once), and a file the run
    unlinked is told by its link count dropping to 0."""
    held = {}
    for base in (root, paths.logs):
        for p in base.rglob("*"):
            if p.is_file() and not p.is_symlink():
                fd = os.open(p, os.O_RDONLY)
                st = os.fstat(fd)
                held[(st.st_dev, st.st_ino)] = (str(p), fd)
    return held


def _unlinked(held) -> dict[tuple[int, int], str]:
    try:
        return {ident: path for ident, (path, fd) in held.items() if os.fstat(fd).st_nlink == 0}
    finally:
        for _path, fd in held.values():
            os.close(fd)


@pytest.mark.parametrize("purge", [False, True], ids=["safe", "purge"])
@pytest.mark.parametrize("age", ["30d", "1d"])
def test_the_plan_is_exactly_what_the_run_does(paths, layout, host, root, age, purge) -> None:
    _old_box(root, paths)
    set_age(paths, age)
    dry = bounds.run(paths, dry_run=True, purge=purge, layout=layout, host=host, now=NOW)
    assert host.calls == ["fail2ban get logtarget"]       # a read, nothing else
    held = _hold(root, paths)
    real = bounds.run(paths, purge=purge, layout=layout, host=host, now=NOW)
    unlinked = _unlinked(held)
    assert real.ok, real.problems
    planned_removes, planned_configs, planned_rotations = _plan_view(dry)
    # Managed config files are replaced atomically (the old inode unlinked): compared by path.
    gone = {i for i, path in unlinked.items() if path not in planned_configs}
    assert gone == planned_removes and gone
    assert _plan_view(real) == (planned_removes, planned_configs, planned_rotations)
    done = [d for r in real.sources for d in r.done]
    assert len(done) == sum(len(r.plan.actions) for r in dry.sources)


def test_a_dry_run_changes_nothing_and_logs_nothing(paths, layout, host, root) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    before, log_before = snapshot(root), snapshot(paths.root)
    outcome = bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW)
    assert outcome.ok and outcome.planned and not outcome.changed
    assert snapshot(root) == before and snapshot(paths.root) == log_before
    assert not bounds.lock_path(paths).exists() and not bounds.record_path(paths).exists()


def test_the_dry_run_report_names_spans_sizes_and_services(paths, layout, host, root,
                                                           capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    print_outcome(bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW))
    out = capsys.readouterr().out
    assert out.startswith("dry run, nothing changed: logging.max_age 30d")
    assert "would write" in out and "boxmunge-retention.conf; restart systemd-journald" in out
    assert "restart crowdsec" in out and "auditd re-reads it (SIGHUP)" in out
    span = next(line for line in out.splitlines() if archived_name(int(ago(250) * 1e6)) in line)
    assert span.strip().startswith("kept ") and "holds lines older than the limit" in span
    assert "removable on 2026-12-30 04:30 UTC, or now with --purge-now" in span
    assert "would rotate: rename" in out
    set_age(paths, "30d")
    print_outcome(bounds.run(paths, dry_run=True, purge=True, layout=layout, host=host,
                             now=NOW))
    out = capsys.readouterr().out
    assert "--purge-now: every file holding a line older than 29 day(s) goes" in out
    span = next(line for line in out.splitlines() if archived_name(int(ago(250) * 1e6)) in line)
    assert "would remove" in span and "(244.0 days)" in span and "bytes;" in span
    assert "23.0 days of it are within the limit" in span
    assert "(after rotating crowdsec.log)" in out


def test_a_dry_run_shows_the_revert_when_unset(paths, layout, host, root, capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    assert bounds.run(paths, layout=layout, host=host, now=NOW).ok
    set_age(paths, None)
    host.calls.clear()
    before = snapshot(root)
    outcome = bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW)
    print_outcome(outcome)
    out = capsys.readouterr().out
    assert host.calls == [] and snapshot(root) == before
    assert "is unset: reverting boxmunge's earlier bounds" in out
    assert "would remove" in out and "config.yaml.local; restart crowdsec" in out
    assert "would write" in out and "auditd.conf; auditd re-reads it" in out


def test_nothing_to_do_is_said_plainly(paths, layout, host, root, capsys) -> None:
    set_age(paths, None)
    print_outcome(bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW))
    assert capsys.readouterr().out == "logging.max_age unset: nothing to do.\n"
    set_age(paths, "30d")
    assert bounds.run(paths, layout=layout, host=host, now=NOW).ok
    print_outcome(bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW))
    assert capsys.readouterr().out.startswith("logging.max_age 30d, already applied: nothing to do.")


def test_the_real_run_prints_what_it_did(paths, layout, host, root, capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    print_outcome(bounds.run(paths, layout=layout, host=host, now=NOW))
    out = capsys.readouterr().out
    assert out.startswith("logging.max_age 30d: files whose newest line is older than 29 "
                          "day(s) go")
    assert "wrote" in out and "removed" in out and "would" not in out


def test_a_wrong_value_in_a_dry_run_alerts_nobody(paths, layout, host, root,
                                                  monkeypatch) -> None:
    from boxmunge import host_config_alert
    monkeypatch.setattr(host_config_alert, "_tell", lambda *a: pytest.fail("alerted"))
    set_age(paths, "12h")
    assert bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW).refused


def test_the_command_takes_dry_run(monkeypatch, capsys) -> None:
    from boxmunge.commands import retention_apply_cmd
    seen = {}
    monkeypatch.setattr(retention_apply_cmd, "running_as_root", lambda: True)

    def run(_paths, *, dry_run, purge):
        seen["dry"] = dry_run
        return bounds.Outcome(None, dry_run)
    monkeypatch.setattr(retention_apply_cmd, "run", run)
    retention_apply_cmd.cmd_retention_apply(["--dry-run"])
    assert seen == {"dry": True}


def _purge_cmd(monkeypatch, paths, layout, host, args, answer=None):
    """retention-apply --purge-now, as root, on the fake root."""
    import functools
    import sys as _sys
    from boxmunge.commands import retention_apply_cmd as cmd
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(cmd, "run", functools.partial(bounds.run, layout=layout, host=host,
                                                      now=NOW))
    if answer is not None:
        monkeypatch.setattr(_sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr("builtins.input", lambda _prompt: answer)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_retention_apply(args)
    return e.value.code


def _audit(paths) -> list[dict]:
    import json
    return [json.loads(line) for line in paths.audit_log.read_text().splitlines()]


@pytest.fixture
def audit_log(paths):
    paths.audit_log.write_text("")
    return paths.audit_log


def test_purge_needs_a_yes_and_is_audited(paths, layout, host, root, monkeypatch,
                                          audit_log, capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    spanning = root / f"var/log/journal/{MID}" / archived_name(int(ago(250) * 1e6))
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now"], answer="n") == 1
    assert spanning.exists() and audit_log.read_text() == ""
    assert "Aborted." in capsys.readouterr().out
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now"], answer="y") == 0
    assert not spanning.exists()
    records = _audit(paths)
    assert [r["outcome"] for r in records] == ["accepted", "succeeded"]
    assert records[0]["action"] == "retention.purge_now"
    assert records[0]["principal"].startswith("operator")
    assert records[0]["params"]["files_previewed"] > 0
    done = records[1]["params"]
    assert done["files_planned"] == done["removed"] + done["already_gone"] > 0


def test_purge_without_a_terminal_needs_yes(paths, layout, host, root, monkeypatch,
                                            audit_log, capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    monkeypatch.setattr("sys.stdin", None)
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now"]) == 1
    assert "--yes" in capsys.readouterr().err and audit_log.read_text() == ""
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now", "--yes"]) == 0
    assert [r["outcome"] for r in _audit(paths)] == ["accepted", "succeeded"]


def test_purge_refuses_when_it_cannot_be_audited(paths, layout, host, root, monkeypatch,
                                                 capsys) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    spanning = root / f"var/log/journal/{MID}" / archived_name(int(ago(250) * 1e6))
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now", "--yes"]) == 1
    assert spanning.exists() and "audit log could not record it" in capsys.readouterr().err


def test_purge_dry_run_changes_nothing_and_asks_nothing(paths, layout, host, root,
                                                        monkeypatch, audit_log) -> None:
    _old_box(root, paths)
    set_age(paths, "30d")
    before = snapshot(root)
    monkeypatch.setattr("builtins.input", lambda _p: pytest.fail("asked"))
    from boxmunge.commands import retention_apply_cmd as cmd
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    import functools
    monkeypatch.setattr(cmd, "run", functools.partial(bounds.run, layout=layout, host=host,
                                                      now=NOW))
    cmd.cmd_retention_apply(["--purge-now", "--dry-run"])
    assert snapshot(root) == before and audit_log.read_text() == ""


def test_the_timer_and_the_upgrade_never_purge() -> None:
    from pathlib import Path
    unit = (Path(__file__).resolve().parents[2] / "systemd" /
            "boxmunge-log-retention.service").read_text()
    assert "ExecStart=/opt/boxmunge/bin/boxmunge-server retention-apply\n" in unit
    import inspect

    from boxmunge.commands import upgrade_cmd
    assert "purge" not in inspect.getsource(upgrade_cmd._apply_log_bounds)
    assert inspect.signature(bounds.run).parameters["purge"].default is False


def test_yes_without_purge_is_a_usage_error(monkeypatch) -> None:
    from boxmunge.commands import retention_apply_cmd as cmd
    with pytest.raises(SystemExit) as e:
        cmd.cmd_retention_apply(["--yes"])
    assert e.value.code == 2


def test_purge_with_nothing_to_remove_asks_and_audits_nothing(paths, layout, host, root,
                                                             monkeypatch, audit_log,
                                                             capsys) -> None:
    set_age(paths, "30d")          # only config writes are planned: no file to purge
    monkeypatch.setattr("builtins.input", lambda _p: pytest.fail("asked"))
    assert _purge_cmd(monkeypatch, paths, layout, host, ["--purge-now"]) == 0
    assert "Nothing to purge" in capsys.readouterr().out and audit_log.read_text() == ""


def test_a_purge_that_raises_is_recorded_as_failed(paths, layout, host, root, monkeypatch,
                                                   audit_log, capsys) -> None:
    import functools
    from boxmunge.commands import retention_apply_cmd as cmd
    _old_box(root, paths)
    set_age(paths, "30d")
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    real = functools.partial(bounds.run, layout=layout, host=host, now=NOW)

    def run(p, *, dry_run=False, purge=False, only=None):
        if not dry_run:
            raise RuntimeError("disk on fire")
        return real(p, dry_run=dry_run, purge=purge)
    monkeypatch.setattr(cmd, "run", run)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_retention_apply(["--purge-now", "--yes"])
    assert e.value.code == 1
    records = _audit(paths)
    assert [r["outcome"] for r in records] == ["accepted", "failed"]
    assert records[1]["message"] == "RuntimeError: disk on fire"
