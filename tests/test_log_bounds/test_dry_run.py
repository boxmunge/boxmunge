# SPDX-License-Identifier: Apache-2.0
"""retention-apply --dry-run: the same plan a run executes, printed, with
nothing written, removed, rotated or restarted."""
from __future__ import annotations

import gzip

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


def _inodes(root, paths) -> dict[tuple[int, int], str]:
    found = {}
    for base in (root, paths.logs):
        for p in base.rglob("*"):
            if p.is_file():
                st = p.stat()
                found[(st.st_dev, st.st_ino)] = str(p)
    return found


@pytest.mark.parametrize("age", ["30d", "1d"])
def test_the_plan_is_exactly_what_the_run_does(paths, layout, host, root, age) -> None:
    _old_box(root, paths)
    set_age(paths, age)
    dry = bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW)
    assert host.calls == ["fail2ban get logtarget"]       # a read, nothing else
    before = _inodes(root, paths)
    real = bounds.run(paths, layout=layout, host=host, now=NOW)
    assert real.ok, real.problems
    after = _inodes(root, paths)
    planned_removes, planned_configs, planned_rotations = _plan_view(dry)
    # Managed config files are replaced atomically (a new inode): compared by path below.
    gone = {i for i in set(before) - set(after) if before[i] not in planned_configs}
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
    assert "would remove" in span and "(244.0 days)" in span and "bytes;" in span
    assert "23.0 days of it are within the limit" in span
    assert "(after rotating crowdsec.log)" in out and "would rotate: rename" in out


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
    assert out.startswith("logging.max_age 30d: anything older than 29 day(s) goes")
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

    def run(_paths, *, dry_run):
        seen["dry"] = dry_run
        return bounds.Outcome(None, dry_run)
    monkeypatch.setattr(retention_apply_cmd, "run", run)
    retention_apply_cmd.cmd_retention_apply(["--dry-run"])
    assert seen == {"dry": True}
