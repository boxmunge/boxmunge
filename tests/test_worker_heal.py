# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts a failed dashboard worker, with bounded tries."""
import os
from subprocess import CompletedProcess

import pytest

from boxmunge import worker_heal
from boxmunge.worker_heal import MAX_TRIES, heal

SOCKET, SERVICE = worker_heal.WORKER_SOCKET, worker_heal.WORKER_SERVICE


@pytest.fixture
def units(paths, monkeypatch):
    """A fake systemd: state[unit] is 'active', 'inactive' or 'failed'; starting works unless blocked."""
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid())
    monkeypatch.setattr(worker_heal, "get_release_semver", lambda: "0.13.6")
    monkeypatch.setattr("boxmunge.root_record.dir_ok", lambda paths, create, what: paths.upgrade_root.mkdir(exist_ok=True) or True)
    state = {SOCKET: "failed", SERVICE: "inactive"}
    calls = []
    box = type("Box", (), {"state": state, "calls": calls, "start_works": True, "enabled": True})()

    def systemctl(*args):
        calls.append(args)
        verb, unit = args[0], args[-1]
        if verb == "is-enabled":
            return CompletedProcess(args, 0 if box.enabled else 1)
        if verb == "is-failed":
            return CompletedProcess(args, 0 if state[unit] == "failed" else 1)
        if verb == "is-active":
            return CompletedProcess(args, 0 if state[unit] == "active" else 1)
        if verb == "reset-failed":
            for u in args[1:]:
                if state[u] == "failed":
                    state[u] = "inactive"
        if verb == "start":
            if not box.start_works:
                return CompletedProcess(args, 1)
            state[unit] = "active"
            if unit == SOCKET:
                state[SERVICE] = "active"
        return CompletedProcess(args, 0)
    monkeypatch.setattr(worker_heal, "_systemctl", systemctl)
    monkeypatch.setattr("boxmunge.platform_services._systemctl", systemctl)
    return box


def test_failed_socket_is_reset_and_started(paths, units):
    heal(paths)
    assert units.state[SOCKET] == "active" and units.state[SERVICE] == "active"
    assert worker_heal.failures(paths) == 0


def test_three_failed_heals_then_it_stops_trying(paths, units):
    units.start_works = False
    for expected in (1, 2, 3):
        heal(paths)
        assert worker_heal.failures(paths) == expected
    assert worker_heal.gave_up(paths)
    units.calls.clear()
    units.start_works = True
    heal(paths)
    assert not any(c[0] == "start" for c in units.calls)  # given up: no more tries
    assert units.state[SOCKET] == "failed" or units.state[SOCKET] == "inactive"


def test_a_new_release_tries_again(paths, units, monkeypatch):
    units.start_works = False
    for _ in range(MAX_TRIES):
        heal(paths)
    monkeypatch.setattr(worker_heal, "get_release_semver", lambda: "0.13.7")
    units.start_works = True
    heal(paths)
    assert units.state[SOCKET] == "active" and worker_heal.failures(paths) == 0


def test_a_socket_that_is_off_on_purpose_is_never_started(paths, units):
    units.state[SOCKET] = "inactive"
    heal(paths)
    assert not any(c[0] in ("start", "reset-failed") for c in units.calls)
    assert units.state[SOCKET] == "inactive"
    assert not worker_heal.gave_up(paths)


def test_a_stopped_worker_behind_an_active_socket_is_started(paths, units):
    units.state.update({SOCKET: "active", SERVICE: "failed"})
    heal(paths)
    assert units.state[SERVICE] == "active"


def test_a_failed_socket_the_owner_disabled_is_never_started(paths, units):
    units.enabled = False   # ui disable: `disable --now` leaves a failed unit failed
    heal(paths)
    assert not any(c[0] in ("start", "reset-failed") for c in units.calls)
    assert units.state[SOCKET] == "failed" and not worker_heal.gave_up(paths)


def test_start_worker_units_refuses_a_disabled_socket(units):
    from boxmunge.platform_services import start_worker_units
    units.enabled = False
    assert start_worker_units(socket_wanted=True) is None
    assert not any(c[0] == "start" for c in units.calls)


def test_a_disabled_socket_mid_heal_is_dropped_not_retried(paths, units):
    units.start_works = False
    heal(paths)
    units.enabled = False
    units.calls.clear()
    heal(paths)
    assert not any(c[0] == "start" for c in units.calls)


def test_an_enabled_inactive_socket_with_app_keys_is_started(paths, units):
    (paths.config / "app-keys").mkdir(parents=True)
    (paths.config / "app-keys" / "myapp.key").write_text("k")
    units.state[SOCKET] = "inactive"
    heal(paths)
    assert units.state[SOCKET] == "active" and worker_heal.failures(paths) == 0
