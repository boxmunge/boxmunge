# SPDX-License-Identifier: Apache-2.0
"""upgrade --apply's "Not started" warning leaves out the identity timers on a box where sign-in is off."""
import subprocess
from types import SimpleNamespace

import pytest

from boxmunge.commands import upgrade_cmd
from boxmunge.health_checks import hardening
from boxmunge.health_checks.hardening import IDENTITY_TIMERS

OTHER = "boxmunge-backup.timer"


def _run_step(paths, monkeypatch, capsys, disabled, probe):
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    monkeypatch.setattr("boxmunge.platform_services.restart", lambda *a, **kw: None)
    monkeypatch.setattr(upgrade_cmd, "_update_dashboard", lambda paths: None)
    monkeypatch.setattr(upgrade_cmd, "SystemdTimers",
                        lambda: SimpleNamespace(restart_enabled=lambda: (["boxmunge-health.timer"], list(disabled))))
    monkeypatch.setattr(hardening, "_run", probe)
    assert upgrade_cmd._start_timers(paths, 6, 6) == 0
    return capsys.readouterr().err


def _idp(returncode):
    return lambda args, timeout: SimpleNamespace(returncode=returncode)


def test_identity_timers_not_warned_when_sign_in_is_off(paths, monkeypatch, capsys):
    err = _run_step(paths, monkeypatch, capsys, [*IDENTITY_TIMERS, OTHER], _idp(1))
    assert OTHER in err
    assert "identity" not in err


def test_nothing_printed_when_only_identity_timers_are_disabled_and_sign_in_is_off(paths, monkeypatch, capsys):
    assert _run_step(paths, monkeypatch, capsys, list(IDENTITY_TIMERS), _idp(1)) == ""


def test_identity_timers_warned_when_sign_in_is_on(paths, monkeypatch, capsys):
    err = _run_step(paths, monkeypatch, capsys, list(IDENTITY_TIMERS), _idp(0))
    assert all(t in err for t in IDENTITY_TIMERS)


@pytest.mark.parametrize("error", [FileNotFoundError("systemctl"), subprocess.TimeoutExpired("systemctl", 5)])
def test_unknown_sign_in_state_keeps_the_warning_and_says_so(paths, monkeypatch, capsys, error):
    def probe(args, timeout):
        raise error
    err = _run_step(paths, monkeypatch, capsys, list(IDENTITY_TIMERS), probe)
    assert all(t in err for t in IDENTITY_TIMERS)
    assert "could not tell whether sign-in is on" in err
