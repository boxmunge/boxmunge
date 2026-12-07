# SPDX-License-Identifier: Apache-2.0
"""_retention-apply's managed files: exact content, written only on change,
services restarted only then, removed again when the setting is unset, and
someone else's settings never clobbered."""
from __future__ import annotations

import pytest

from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.base import MARK
from tests.test_log_bounds.conftest import AUDITD_CONF, NOW, set_age, snapshot

DROPIN = "etc/systemd/journald.conf.d/boxmunge-retention.conf"
LOCAL = "etc/crowdsec/config.yaml.local"
AUDITD = "etc/audit/auditd.conf"
CONFIG_CHANGES = ["restart systemd-journald", "restart crowdsec", "signal HUP auditd.service"]


def _run(paths, layout, host, age):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW)


def _dropin(days: int) -> str:
    return (f"{MARK}\n"
            "# Age bounds; journald's size caps are unchanged. The daily run removes\n"
            "# archived files whose first entry is past max_age minus one day.\n"
            f"[Journal]\nMaxRetentionSec={days}day\nMaxFileSec=1day\n")


def _local(hours: int) -> str:
    return ("# >>> boxmunge retention (logging.max_age; managed by _retention-apply, do not edit)\n"
            f"db_config:\n  flush:\n    max_age: {hours}h\n"
            "# <<< boxmunge retention\n")


def _auditd(num_logs: int) -> str:
    return AUDITD_CONF.replace(
        "num_logs = 5\n",
        f"# boxmunge retention (logging.max_age) replaced: num_logs = 5\nnum_logs = {num_logs}\n"
    ).replace(
        "max_log_file_action = ROTATE\n",
        "# boxmunge retention (logging.max_age) replaced: max_log_file_action = ROTATE\n"
        "max_log_file_action = ROTATE\n")


@pytest.mark.parametrize(("age", "days", "num_logs"), [("30d", 30, 32), ("1d", 1, 3),
                                                       ("3650d", 3650, 99), ("4w", 28, 30)])
def test_each_file_holds_exactly_the_bound(paths, layout, host, root, age, days,
                                           num_logs) -> None:
    outcome = _run(paths, layout, host, age)
    assert outcome.ok, outcome.report.problems
    assert (root / DROPIN).read_text() == _dropin(days)
    assert (root / LOCAL).read_text() == _local(days * 24)
    assert (root / AUDITD).read_text() == _auditd(num_logs)
    assert [c for c in host.calls if c in CONFIG_CHANGES] == CONFIG_CHANGES
    assert bounds.read_record(paths)["max_age"] == f"{days}d"


def test_modes_new_files_0644_existing_ones_keep_theirs(paths, layout, host, root) -> None:
    (root / LOCAL).write_text("api:\n  server:\n    enable: true\n")
    (root / LOCAL).chmod(0o600)
    assert _run(paths, layout, host, "30d").ok
    assert (root / DROPIN).stat().st_mode & 0o777 == 0o644
    assert (root / DROPIN).parent.stat().st_mode & 0o777 == 0o755
    assert (root / LOCAL).stat().st_mode & 0o777 == 0o600
    assert (root / AUDITD).stat().st_mode & 0o777 == 0o640


def test_a_second_run_writes_and_restarts_nothing(paths, layout, host, root) -> None:
    assert _run(paths, layout, host, "30d").ok
    before, host.calls[:] = snapshot(root), []
    outcome = _run(paths, layout, host, "30d")
    assert outcome.ok and not outcome.report.changed
    assert host.calls == ["fail2ban get logtarget"]   # a read, never a restart
    assert snapshot(root) == before


def test_unset_writes_nothing_and_restarts_nothing(paths, layout, host, root) -> None:
    before = snapshot(root)
    outcome = _run(paths, layout, host, None)
    assert outcome.ok and outcome.max_age is None and not outcome.report.done
    assert host.calls == [] and snapshot(root) == before
    assert not bounds.record_path(paths).exists()


def test_unsetting_reverts_every_file_then_goes_quiet(paths, layout, host, root) -> None:
    before = snapshot(root)
    assert _run(paths, layout, host, "30d").ok
    host.calls.clear()
    outcome = _run(paths, layout, host, None)
    assert outcome.ok and outcome.report.changed
    assert host.calls == CONFIG_CHANGES
    assert not (root / DROPIN).exists() and not (root / LOCAL).exists()
    assert (root / AUDITD).read_text() == AUDITD_CONF
    assert bounds.read_record(paths)["max_age"] is None
    # The run's log rotations stay (data the operator may keep); every config is as it was.
    after = snapshot(root)
    for name in (AUDITD, "etc/crowdsec/config.yaml"):
        assert after[name] == before[name]
    host.calls.clear()
    assert _run(paths, layout, host, None).ok
    assert host.calls == [] and not bounds.record_path(paths).exists()


def test_unsetting_keeps_the_operators_own_local_keys(paths, layout, host, root) -> None:
    mine = "# mine\napi:\n  server:\n    enable: true\n"
    (root / LOCAL).write_text(mine)
    assert _run(paths, layout, host, "30d").ok
    assert (root / LOCAL).read_text() == mine + _local(720)
    assert _run(paths, layout, host, None).ok
    assert (root / LOCAL).read_text() == mine


def test_an_absent_auditd_key_is_added_and_removed_again(paths, layout, host, root) -> None:
    original = AUDITD_CONF.replace("num_logs = 5\n", "")
    (root / AUDITD).write_text(original)
    assert _run(paths, layout, host, "30d").ok
    assert (root / AUDITD).read_text().endswith(
        "# boxmunge retention (logging.max_age) replaced: (nothing)\nnum_logs = 32\n")
    assert _run(paths, layout, host, None).ok
    assert (root / AUDITD).read_text() == original


def test_a_changed_age_rewrites_and_restarts_once(paths, layout, host, root) -> None:
    assert _run(paths, layout, host, "30d").ok
    host.calls.clear()
    assert _run(paths, layout, host, "60d").ok
    assert [c for c in host.calls if c in CONFIG_CHANGES] == CONFIG_CHANGES
    assert (root / LOCAL).read_text() == _local(1440)
    assert "num_logs = 62\n" in (root / AUDITD).read_text()


@pytest.mark.parametrize(("local", "says"), [
    ("db_config:\n  flush:\n    max_items: 5000\n", "sets its own db_config.flush"),
    ("db_config:\n  use_wal: true\n", "has its own db_config block"),
    ("api: [unclosed\n", "is not valid YAML"),
    ("- a list\n", "is not a YAML mapping"),
])
def test_an_operators_local_is_never_clobbered(paths, layout, host, root, local, says) -> None:
    (root / LOCAL).write_text(local)
    outcome = _run(paths, layout, host, "30d")
    assert not outcome.ok
    assert any(p.startswith("crowdsec database: ") and says in p for p in outcome.report.problems)
    assert (root / LOCAL).read_text() == local
    assert "restart crowdsec" not in host.calls
    assert (root / DROPIN).exists()                  # the other sources were still bounded
    assert bounds.read_record(paths)["problems"] == outcome.report.problems


def test_a_foreign_journald_dropin_is_refused(paths, layout, host, root) -> None:
    (root / DROPIN).parent.mkdir()
    (root / DROPIN).write_text("[Journal]\nMaxRetentionSec=1week\n")
    outcome = _run(paths, layout, host, "30d")
    assert any("someone else's" in p for p in outcome.report.problems)
    assert (root / DROPIN).read_text() == "[Journal]\nMaxRetentionSec=1week\n"
    assert "restart systemd-journald" not in host.calls


def test_a_missing_config_is_reported_and_the_rest_applied(paths, layout, host, root) -> None:
    (root / AUDITD).unlink()
    outcome = _run(paths, layout, host, "30d")
    assert not outcome.ok
    assert [p.split(":")[0] for p in outcome.report.problems] == ["auditd"]
    assert (root / DROPIN).exists() and (root / LOCAL).exists()


def test_a_failed_restart_is_reported_and_retried_next_run(paths, layout, host, root) -> None:
    host.fail.add("restart crowdsec")
    outcome = _run(paths, layout, host, "30d")
    assert any("restart crowdsec failed" in p for p in outcome.report.problems)
    assert not (root / LOCAL).exists()           # put back, so the next run sees the change
    host.fail.clear()
    host.calls.clear()
    assert _run(paths, layout, host, "30d").ok
    assert "restart crowdsec" in host.calls and (root / LOCAL).read_text() == _local(720)


def test_a_wrong_setting_refuses_the_whole_run(paths, layout, host, root) -> None:
    before = snapshot(root)
    outcome = _run(paths, layout, host, "12h")
    assert outcome.refused and "logging.max_age" in outcome.refused
    assert host.calls == [] and snapshot(root) == before


def test_the_command_is_root_only(capsys, monkeypatch) -> None:
    from boxmunge.commands import retention_apply_cmd
    monkeypatch.setattr(retention_apply_cmd, "running_as_root", lambda: False)
    with pytest.raises(SystemExit) as e:
        retention_apply_cmd.cmd_retention_apply([])
    assert e.value.code == 1 and "sudo boxmunge-server _retention-apply" in capsys.readouterr().err


def test_a_link_at_a_managed_file_is_refused_not_followed(paths, layout, host, root,
                                                          tmp_path) -> None:
    target = tmp_path / "elsewhere.conf"
    target.write_text("keep me\n")
    (root / DROPIN).parent.mkdir()
    (root / DROPIN).symlink_to(target)
    outcome = _run(paths, layout, host, "30d")
    assert any(p.startswith("journal: cannot read") for p in outcome.report.problems)
    assert target.read_text() == "keep me\n" and (root / DROPIN).is_symlink()
