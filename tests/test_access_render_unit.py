# SPDX-License-Identifier: Apache-2.0
"""The gate's route to the SSH key files: a root unit writes them, and the gate waits."""
from __future__ import annotations

import configparser
import subprocess
from pathlib import Path

import pytest

from boxmunge.access import keys_file, render_unit, store
from boxmunge.access.ids import AccessFileError
from tests.test_access_keys_file import accepted, live, revoke_key  # noqa: F401
from tests.test_access_migration import box, keys  # noqa: F401

UNITS = Path(__file__).resolve().parents[1] / "systemd"


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read(UNITS / name)
    return parser


@pytest.fixture
def systemctl(live, monkeypatch):  # noqa: F811
    """Each start runs the next step in place of the unit."""
    steps, calls = [], []

    def run(argv, **options):
        calls.append((argv, options["timeout"]))
        return subprocess.CompletedProcess(argv, *(steps.pop(0)() or (0, "", "")))
    monkeypatch.setattr(render_unit.subprocess, "run", run)
    return steps, calls


def test_the_unit_is_started_and_the_files_are_looked_at(live, systemctl):  # noqa: F811
    steps, calls = systemctl
    revoke_key(live, 2)

    def write():
        with store.consent_lock(live, timeout=0):          # the gate does not hold it while it waits
            keys_file.render(live, store.load_view(live))
    steps.append(write)
    render_unit.refresh(live)
    [(argv, seconds)] = calls
    assert argv == ["systemctl", "start", "boxmunge-access-render.service"] and 0 < seconds <= 10
    assert accepted(live) == {1}


def test_a_start_that_joined_an_earlier_run_is_repeated_once(live, systemctl):  # noqa: F811
    steps, calls = systemctl
    revoke_key(live, 2)
    steps += [lambda: None, lambda: keys_file.refresh(live)]
    render_unit.refresh(live)
    assert len(calls) == 2
    revoke_key(live, 1)
    steps += [lambda: None, lambda: None]
    with pytest.raises(AccessFileError, match="not in force"):
        render_unit.refresh(live)


def late():
    raise subprocess.TimeoutExpired("systemctl", 10)


def missing():
    raise FileNotFoundError("systemctl")


@pytest.mark.parametrize("step,said", [(lambda: (1, "", "Job failed."), "Job failed.*journalctl"),
                                       (late, "did not finish within 10 seconds"), (missing, "systemctl")])
def test_a_unit_that_does_not_do_it_is_an_error(live, systemctl, step, said):  # noqa: F811
    systemctl[0].append(step)
    with pytest.raises((AccessFileError, OSError), match=said):
        render_unit.refresh(live)


def test_a_box_without_a_deploy_user_starts_nothing(live, systemctl, monkeypatch):  # noqa: F811
    monkeypatch.setattr(render_unit.version1, "authorized_keys", lambda: None)
    render_unit.refresh(live)
    assert systemctl[1] == []


def test_the_units_fit_each_other():
    service = unit(render_unit.UNIT)
    assert service["Service"]["Type"] == "oneshot" and service["Service"]["User"] == "root"
    assert service["Service"]["ExecStart"] == "/opt/boxmunge/bin/boxmunge access render"
    assert service["Unit"]["StartLimitIntervalSec"] == "0" and "Install" not in service
    # What the gate writes in an approval, and no release slot.
    assert unit("boxmunge-apid-gate.service")["Service"]["ReadWritePaths"].split() == [
        "/opt/boxmunge/state", "/opt/boxmunge/logs", "/opt/boxmunge/config", "/var/lib/boxmunge/access"]
