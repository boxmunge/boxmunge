# SPDX-License-Identifier: Apache-2.0
"""Regressions from the second review of the log retention bounds."""
from __future__ import annotations

import os
import subprocess
from datetime import timedelta

import pytest

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds import crowdsec_local
from boxmunge.log_bounds.base import BoundsError, InvalidConfig
from boxmunge.log_bounds.host import Host
from tests.test_log_bounds.conftest import (
    CROWDSEC_YAML_NO_FLUSH, MID, NOW, aged, ago, archived_name, journal_header, logrus_line,
    set_age,
)

LOCAL = "etc/crowdsec/config.yaml.local"


def _run(paths, layout, host, age="30d", **kw):
    set_age(paths, age)
    kw.setdefault("now", NOW)
    return bounds.run(paths, layout=layout, host=host, **kw)


@pytest.fixture
def no_packaged_flush(root):
    (root / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML_NO_FLUSH)


def test_a_hard_link_planted_in_logs_is_never_removed(paths, layout, host, root) -> None:
    """deploy can `ln` an old archive: two links, planned by nobody, no crash."""
    old = paths.logs / "boxmunge.log.2026-10-01"
    old.write_text("{}\n")
    os.link(old, paths.logs / "x")
    for dry in (True, False):
        outcome = _run(paths, layout, host, dry_run=dry)
        assert outcome.ok and old.exists()
        assert any("has 2 links" in n for r in outcome.sources for n in r.plan.notes)


def test_a_file_swapped_for_a_link_before_the_run_is_a_problem_not_a_crash(
        paths, layout, host, root, tmp_path, monkeypatch) -> None:
    from boxmunge.log_bounds import plan as plan_mod
    old = paths.logs / "boxmunge.log.2026-10-01"
    old.write_text("{}\n")
    real_execute = plan_mod.execute

    def swap_then_execute(plan, *a, **kw):
        if plan.source == "boxmunge.log" and old.exists() and not old.is_symlink():
            old.unlink()
            os.symlink(tmp_path / "elsewhere", old)       # swapped in after planning
        return real_execute(plan, *a, **kw)
    monkeypatch.setattr(bounds, "execute", swap_then_execute)
    outcome = _run(paths, layout, host)
    assert any("not removed" in p and "boxmunge.log.2026-10-01" in p for p in outcome.problems)
    assert old.is_symlink()
    assert bounds.read_record(paths)["problems"] == outcome.problems     # recorded all the same


def test_the_record_and_log_are_written_whatever_fails(paths, layout, host, root,
                                                       monkeypatch) -> None:
    def boom(*_a, **_kw):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(bounds, "execute", boom)
    outcome = _run(paths, layout, host)
    assert any("Too many open files" in p for p in outcome.problems)
    assert bounds.read_record(paths)["problems"]


def _purge_cmd(monkeypatch, paths, layout, host, answer_after):
    """retention-apply --purge-now where `answer_after` runs while the
    question waits (the clock moves, files change), then answers y."""
    import sys as _sys

    from boxmunge.commands import retention_apply_cmd as cmd
    clock = {"now": NOW}
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(cmd, "run", lambda p, **kw: bounds.run(p, layout=layout, host=host,
                                                               now=clock["now"], **kw))
    monkeypatch.setattr(_sys.stdin, "isatty", lambda: True, raising=False)

    def answer(_prompt):
        answer_after(clock)
        return "y"
    monkeypatch.setattr("builtins.input", answer)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_retention_apply(["--purge-now"])
    return e.value.code


def test_purge_removes_only_what_the_operator_saw(paths, layout, host, root, monkeypatch,
                                                  capsys) -> None:
    """The cutoff moves while 'Proceed?' waits: a file that crosses it then is
    reported, never removed without being shown."""
    import json
    paths.audit_log.write_text("")
    set_age(paths, "30d")
    aged(root / "var/log/audit/audit.log.1", "type=X msg=audit(%d.0:1): a\n"
                % ago(40), 35)
    aged(root / "var/log/audit/audit.log.2", "type=X msg=audit(%d.0:1): b\n"
                 % ago(28.5), 28)

    def wait(clock):
        clock["now"] = NOW + timedelta(days=1)       # `later` crosses the limit meanwhile
    assert _purge_cmd(monkeypatch, paths, layout, host, wait) == 0
    left = [p.read_text() for p in (root / "var/log/audit").iterdir()]   # by content:
    assert not any(t.endswith(": a\n") for t in left)                   # the run rotates
    assert any(t.endswith(": b\n") for t in left)
    out = capsys.readouterr().out
    assert "new since the preview you confirmed" in out
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    done = records[-1]["params"]
    assert done["files_previewed"] == done["removed"] == 1 and done["skipped_new"] >= 1


def test_crowdsec_is_checked_before_its_logs_are_renamed(paths, layout, host, root) -> None:
    log = aged(root / "var/log/crowdsec.log", logrus_line(ago(3)), 0.1)
    calls = {"n": 0}
    real = host.crowdsec_check

    def check(config):
        calls["n"] += 1
        if calls["n"] > 1:            # passes at plan time, fails just before the rotation
            host.invalid_crowdsec = "bad"
        real(config)
    host.crowdsec_check = check
    outcome = _run(paths, layout, host)
    assert any("crowdsec -t" in p for p in outcome.problems)
    assert log.exists() and log.read_text() == logrus_line(ago(3))
    assert not list((root / "var/log").glob("crowdsec.log.2*"))
    assert "reload crowdsec" not in host.calls


def test_removals_alone_need_no_crowdsec_check(paths, layout, host, root) -> None:
    host.invalid_crowdsec = "broken by something else"
    old = aged(root / "var/log/crowdsec.log.20261001T000000Z", logrus_line(ago(40)), 35)
    outcome = _run(paths, layout, host)
    assert not old.exists()
    assert not [p for p in outcome.problems if p.startswith("crowdsec logs")]


def test_merge_keys_are_read_as_crowdsec_reads_them(paths, layout, host, root,
                                                    no_packaged_flush) -> None:
    text = "base: &b\n  use_wal: true\ndb_config:\n  <<: *b\n  log_level: info\n"
    (root / LOCAL).write_text(text)
    assert _run(paths, layout, host, "3d").ok
    assert crowdsec_local.load((root / LOCAL).read_text(), LOCAL)["db_config"] == {
        "use_wal": True, "log_level": "info", "flush": {"max_age": "72h"}}
    assert _run(paths, layout, host, None).ok and (root / LOCAL).read_text() == text


@pytest.mark.parametrize("text", ["db_config:\n  use_wal: true", "", "  \n"])
def test_revert_restores_the_file_byte_for_byte(paths, layout, host, root, no_packaged_flush,
                                               text) -> None:
    (root / LOCAL).write_text(text)
    assert _run(paths, layout, host, "3d").ok
    assert _run(paths, layout, host, None).ok
    assert (root / LOCAL).read_text() == text


def test_a_file_boxmunge_made_goes_on_revert(paths, layout, host, root,
                                             no_packaged_flush) -> None:
    assert not (root / LOCAL).exists()
    assert _run(paths, layout, host, "3d").ok and (root / LOCAL).exists()
    assert _run(paths, layout, host, None).ok and not (root / LOCAL).exists()


def test_an_edit_inside_boxmunges_markers_is_refused(paths, layout, host, root,
                                                    no_packaged_flush) -> None:
    (root / LOCAL).write_text("db_config:\n  use_wal: true\n")
    assert _run(paths, layout, host, "3d").ok
    edited = (root / LOCAL).read_text().replace("    max_age: 72h\n",
                                                "    max_age: 72h\n    max_items: 10\n")
    (root / LOCAL).write_text(edited)
    host.calls.clear()
    outcome = _run(paths, layout, host, None)
    assert any("not as boxmunge wrote them" in p for p in outcome.problems)
    assert (root / LOCAL).read_text() == edited and "restart crowdsec" not in host.calls


def test_an_unattended_run_does_not_retry_a_failed_change_daily(paths, layout, host, root,
                                                                no_packaged_flush,
                                                                monkeypatch) -> None:
    host.inactive.add("crowdsec")
    assert not _run(paths, layout, host, "3d").ok
    assert host.calls.count("restart crowdsec") == 2          # tried, then put back
    monkeypatch.setenv("BOXMUNGE_RETENTION_UNATTENDED", "1")
    host.calls.clear()
    outcome = _run(paths, layout, host, "3d", now=NOW + timedelta(days=1))
    assert "restart crowdsec" not in host.calls
    assert any("not retried" in p and "crowdsec is not active" in p for p in outcome.problems)
    host.calls.clear()
    _run(paths, layout, host, "3d", now=NOW + timedelta(days=8))
    assert "restart crowdsec" in host.calls                   # a week on: tried again
    monkeypatch.delenv("BOXMUNGE_RETENTION_UNATTENDED")
    host.calls.clear()
    _run(paths, layout, host, "3d", now=NOW + timedelta(days=9))
    assert "restart crowdsec" in host.calls                   # by hand: always tried


def test_the_dry_run_says_journald_may_remove_files_itself(paths, layout, host, root,
                                                           capsys) -> None:
    from boxmunge.commands.retention_apply_cmd import print_outcome
    j = root / f"var/log/journal/{MID}"
    (j / archived_name(int(ago(40) * 1e6))).write_bytes(journal_header(int(ago(40) * 1e6),
                                                                       state=2))
    print_outcome(_run(paths, layout, host, dry_run=True))
    assert "journald may then remove some of the files listed below itself" in \
        capsys.readouterr().out


def test_modes_are_restored_before_the_service_check(paths, layout, host, root) -> None:
    log = aged(root / "var/log/fail2ban.log",
               "2026-12-04 00:00:00,000 fail2ban.server [1]: INFO x\n", 0.1)
    log.chmod(0o640)
    real = host.fail2ban

    def fail2ban(*args):
        out = real(*args)
        if args == ("flushlogs",):
            log.chmod(0o600)
        return out
    host.fail2ban = fail2ban
    host.inactive.add("fail2ban")
    outcome = _run(paths, layout, host)
    assert any("fail2ban is not active" in p for p in outcome.problems)
    assert log.stat().st_mode & 0o777 == 0o640


def test_real_host_crowdsec_check_names_the_first_error_line(monkeypatch) -> None:
    def fake(argv, **_kw):
        return subprocess.CompletedProcess(argv, 1, stdout="",
                                           stderr="\nFATA[0000] yaml: line 3: bad\nmore\n")
    monkeypatch.setattr(subprocess, "run", fake)
    with pytest.raises(InvalidConfig, match=r"exit 1\): FATA\[0000\] yaml: line 3: bad$"):
        Host().crowdsec_check("/etc/crowdsec/config.yaml")
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **_kw: subprocess.CompletedProcess(argv, 1, "", ""))
    with pytest.raises(InvalidConfig, match="writes its error to /var/log/crowdsec.log"):
        Host().crowdsec_check("/etc/crowdsec/config.yaml")


def test_real_host_ensure_active_checks_twice(monkeypatch) -> None:
    import time
    results = iter([0, 3])
    sleeps = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    monkeypatch.setattr(subprocess, "run", lambda argv, **_kw: subprocess.CompletedProcess(
        argv, next(results), "", "inactive"))
    with pytest.raises(BoundsError, match="crowdsec is not active"):
        Host().ensure_active("crowdsec")
    assert sleeps == [3.0]
