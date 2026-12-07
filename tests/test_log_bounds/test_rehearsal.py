# SPDX-License-Identifier: Apache-2.0
"""Regressions from the Debian 13 VM rehearsal of the log retention bounds."""
from __future__ import annotations

import os
from datetime import date

import pytest

from boxmunge.log_bounds import apply as bounds
from tests.test_log_bounds.conftest import (
    CROWDSEC_YAML_NO_FLUSH, MID, NOW, aged, ago, archived_name, fail2ban_line,
    journal_header, logrus_line, set_age, snapshot,
)

LOCAL = "etc/crowdsec/config.yaml.local"
# What Debian's crowdsec 1.4.6 postinst writes on every box.
DEBIAN_LOCAL = "db_config:\n  use_wal: true\n"


def _run(paths, layout, host, age="30d", **kw):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW, **kw)


@pytest.fixture
def debian_crowdsec(root):
    (root / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML_NO_FLUSH)
    (root / LOCAL).write_text(DEBIAN_LOCAL)


def test_flush_goes_inside_debians_db_config_and_leaves_with_it(
        paths, layout, host, root, debian_crowdsec) -> None:
    """R5: the packaged .local holds db_config.use_wal; the flush joins it."""
    assert _run(paths, layout, host, "3d").ok
    text = (root / LOCAL).read_text()
    assert text == ("db_config:\n"
                    "  # >>> boxmunge retention (logging.max_age; managed by retention-apply, "
                    "do not edit)\n"
                    "  flush:\n    max_age: 72h\n"
                    "  # <<< boxmunge retention\n"
                    "  use_wal: true\n")
    assert "restart crowdsec" in host.calls and "crowdsec -t" in host.checks
    host.calls.clear()
    assert _run(paths, layout, host, "3d").ok and "restart crowdsec" not in host.calls
    assert _run(paths, layout, host, None).ok
    assert (root / LOCAL).read_text() == DEBIAN_LOCAL


@pytest.mark.parametrize("text", ["", "# only a comment\n", "\n\n"])
def test_an_empty_or_comment_only_local_is_an_empty_mapping(paths, layout, host, root,
                                                            debian_crowdsec, text) -> None:
    (root / LOCAL).write_text(text)
    assert _run(paths, layout, host, "3d").ok
    assert "max_age: 72h" in (root / LOCAL).read_text()
    assert _run(paths, layout, host, None).ok
    assert not (root / LOCAL).exists() or (root / LOCAL).read_text() == text


def test_comments_and_other_keys_survive(paths, layout, host, root, debian_crowdsec) -> None:
    mine = "# set by me\ndb_config:\n    use_wal: true   # keep\n    log_level: warning\napi:\n  x: 1\n"
    (root / LOCAL).write_text(mine)
    assert _run(paths, layout, host, "3d").ok
    assert "    flush:\n      max_age: 72h\n" in (root / LOCAL).read_text()
    assert _run(paths, layout, host, None).ok
    assert (root / LOCAL).read_text() == mine


def test_journald_removals_are_all_accounted_for(paths, layout, host, root,
                                                 monkeypatch, capsys) -> None:
    """R3c: journald itself vacuums some planned files when restarted on the
    new drop-in; the run reports them as already gone, not silence."""
    from boxmunge.commands.retention_apply_cmd import print_outcome
    j = root / f"var/log/journal/{MID}"
    old = []
    for i in range(3):
        head = int(ago(40 + i) * 1e6)
        old.append(j / archived_name(head, i + 1))
        old[-1].write_bytes(journal_header(head, state=2))
    real_restart = host.restart

    def restart(unit):
        real_restart(unit)
        if unit == "systemd-journald":       # journald's own MaxRetentionSec vacuum
            old[0].unlink()
            old[1].unlink()
    monkeypatch.setattr(host, "restart", restart)
    outcome = _run(paths, layout, host)
    assert outcome.ok, outcome.problems
    assert outcome.planned_removals == outcome.removed + outcome.already_gone
    assert (outcome.removed, outcome.already_gone) >= (1, 2)
    print_outcome(outcome)
    out = capsys.readouterr().out
    assert out.count("already gone:") == 2 and "removed by journald" in out


def test_no_reload_or_restart_on_a_config_crowdsec_refuses(paths, layout, host, root,
                                                           debian_crowdsec) -> None:
    """R9b: a reload on a broken config crashed CrowdSec."""
    host.invalid_crowdsec = "yaml: line 3: did not find expected key"
    aged(root / "var/log/crowdsec.log", logrus_line(ago(3)), 0.1)
    outcome = _run(paths, layout, host, "3d")
    problems = " ".join(outcome.problems)
    assert "did not find expected key" in problems
    assert "reload crowdsec" not in host.calls and "restart crowdsec" not in host.calls
    assert (root / LOCAL).read_text() == DEBIAN_LOCAL
    assert (root / "var/log/crowdsec.log").exists()                 # not renamed either


def test_boxmunges_change_rejected_by_crowdsec_is_put_back(paths, layout, host, root,
                                                           debian_crowdsec,
                                                           monkeypatch) -> None:
    calls = {"n": 0}
    real = host.crowdsec_check

    def check(config):
        calls["n"] += 1
        if calls["n"] > 1:                    # valid as it was, invalid with our change
            host.invalid_crowdsec = "unknown key flush"
        real(config)
    monkeypatch.setattr(host, "crowdsec_check", check)
    outcome = _run(paths, layout, host, "3d")
    assert any("unknown key flush" in p and "nothing was restarted" in p
               for p in outcome.problems)
    assert (root / LOCAL).read_text() == DEBIAN_LOCAL and "restart crowdsec" not in host.calls


@pytest.mark.parametrize("unit", ["crowdsec", "systemd-journald", "auditd.service", "fail2ban"])
def test_a_service_not_active_afterwards_is_a_failure(paths, layout, host, root,
                                                      debian_crowdsec, unit) -> None:
    aged(root / "var/log/crowdsec.log", logrus_line(ago(3)), 0.1)
    aged(root / "var/log/fail2ban.log", fail2ban_line(ago(3)), 0.1)
    host.inactive.add(unit)
    outcome = _run(paths, layout, host, "3d")
    assert any(f"{unit} is not active" in p for p in outcome.problems)


def test_fail2bans_log_gets_its_owner_and_mode_back(paths, layout, host, root) -> None:
    log = aged(root / "var/log/fail2ban.log", fail2ban_line(ago(3)), 0.1)
    log.chmod(0o640)
    real = host.fail2ban

    def fail2ban(*args):
        out = real(*args)
        if args == ("flushlogs",):
            log.chmod(0o600)                  # as fail2ban recreates it
        return out
    host.fail2ban = fail2ban
    assert _run(paths, layout, host).ok
    assert log.stat().st_mode & 0o777 == 0o640


def test_an_invalid_archive_date_is_noted(paths, layout, host, root) -> None:
    (paths.logs / "boxmunge.log.2026-02-30").write_text("{}\n")
    outcome = _run(paths, layout, host)
    assert outcome.ok
    notes = [n for r in outcome.sources for n in r.plan.notes]
    assert any("boxmunge.log.2026-02-30" in n and "not a valid date" in n for n in notes)


def test_the_purge_preview_says_it_will_delete(paths, layout, host, root, capsys) -> None:
    from boxmunge.commands.retention_apply_cmd import print_outcome
    (paths.logs / f"boxmunge.log.{date(2026, 9, 1).isoformat()}").write_text("{}\n")
    set_age(paths, "30d")
    print_outcome(bounds.run(paths, dry_run=True, purge=True, layout=layout, host=host,
                             now=NOW), preview=True)
    out = capsys.readouterr().out
    assert out.startswith("this will delete, if you go on:") and "dry run" not in out


def test_revert_removes_the_directory_boxmunge_made(paths, layout, host, root) -> None:
    d = root / "etc/systemd/journald.conf.d"
    assert not d.exists()
    assert _run(paths, layout, host).ok and d.is_dir()
    assert _run(paths, layout, host, None).ok and not d.exists()


def test_revert_keeps_a_directory_that_was_there(paths, layout, host, root) -> None:
    d = root / "etc/systemd/journald.conf.d"
    d.mkdir()
    assert _run(paths, layout, host).ok
    assert _run(paths, layout, host, None).ok and d.is_dir()
    assert snapshot(d) == {}
    assert os.listdir(d) == []
