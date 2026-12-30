# SPDX-License-Identifier: Apache-2.0
"""Root's tick restarts the identity service when a container stopped (idp_heal): the
containers have no restart policy, so the unit is the only starter. Bounded tries,
never while the unit starts or stops, never when it is disabled; the health row
names the container and whether the heal is still trying. No systemd or Docker."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge.health_checks import identity_box
from boxmunge.health_checks.identity_findings import Findings
from boxmunge.heal_tries import MAX_TRIES
from boxmunge.identity import host_paths, idp_heal, maintenance
from boxmunge.staging_access import StagingAccess

SIGNER, ADMIN, FRONT = host_paths.CONTAINERS


class Ctl:
    def __init__(self, enabled=True, state="active"):
        self.enabled, self.state, self.calls = enabled, state, []

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] == "is-enabled":
            return subprocess.CompletedProcess(args, 0 if self.enabled else 1, "", "")
        if args[0] == "show":
            return subprocess.CompletedProcess(args, 0, self.state + "\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    @property
    def restarts(self):
        return [c for c in self.calls if c[0] == "restart"]


@pytest.fixture
def root(paths, monkeypatch):
    paths.upgrade_root.mkdir(parents=True, exist_ok=True)
    paths.upgrade_root.chmod(0o700)
    monkeypatch.setattr("boxmunge.identity.idp_heal.log_warning", lambda *a, **k: None)
    return paths


def _states(**over):
    return lambda: {SIGNER: "running", ADMIN: "running", FRONT: "running", **over}


def test_a_stopped_container_restarts_the_unit_once_per_tick(root):
    ctl = Ctl()
    idp_heal.heal(root, systemctl=ctl, statuses=_states(**{FRONT: "exited"}))
    assert ctl.restarts == [("restart", "--no-block", host_paths.UNIT)]
    assert idp_heal.failures(root) == 1


def test_the_cap_stops_the_restarts_and_a_running_stack_resets_it(root):
    ctl = Ctl()
    for _ in range(MAX_TRIES + 2):
        idp_heal.heal(root, systemctl=ctl, statuses=_states(**{ADMIN: "exited"}))
    assert len(ctl.restarts) == MAX_TRIES and idp_heal.gave_up(root)
    idp_heal.heal(root, systemctl=ctl, statuses=_states())
    assert idp_heal.failures(root) == 0


@pytest.mark.parametrize("state", idp_heal.BUSY)
def test_no_restart_while_the_unit_starts_or_stops(root, state):
    ctl = Ctl(state=state)
    idp_heal.heal(root, systemctl=ctl, statuses=_states(**{FRONT: "exited"}))
    assert ctl.restarts == [] and idp_heal.failures(root) == 0


def test_a_disabled_unit_is_never_started(root):
    ctl = Ctl(enabled=False)
    idp_heal.heal(root, systemctl=ctl, statuses=lambda: pytest.fail("asked Docker"))
    assert ctl.restarts == []


def test_a_missing_container_counts_as_stopped(root):
    ctl = Ctl()
    idp_heal.heal(root, systemctl=ctl, statuses=_states(**{SIGNER: None}))
    assert len(ctl.restarts) == 1


# ---- never during a restore or switch, nor after one left it stopped -------------------------------

def test_heal_holds_the_lock_through_its_decision_not_a_check_then_release(root):
    """A restore or switch that starts while the heal looks waits until the restart is queued."""
    seen = []

    def statuses():
        with maintenance.try_held(root) as free:        # a concurrent holder, mid-decision
            seen.append(free)
        return {SIGNER: "running", ADMIN: "running", FRONT: "exited"}
    ctl = Ctl()

    def systemctl(*args):
        if args[0] == "restart":
            with maintenance.try_held(root) as free:
                seen.append(free)
        return ctl(*args)
    idp_heal.heal(root, systemctl=systemctl, statuses=statuses)
    assert seen == [False, False] and len(ctl.restarts) == 1
    assert not maintenance.busy(root)                  # let go once the restart is queued


def test_no_heal_while_a_restore_or_switch_holds_the_maintenance_lock(root):
    ctl = Ctl()
    with maintenance.held(root):
        idp_heal.heal(root, systemctl=ctl, statuses=_states(**{FRONT: "exited", ADMIN: "exited"}))
    assert ctl.calls == [] and idp_heal.failures(root) == 0
    idp_heal.heal(root, systemctl=ctl, statuses=_states(**{FRONT: "exited"}))   # released: heals again
    assert len(ctl.restarts) == 1


def test_no_heal_and_no_try_counted_while_the_service_is_left_stopped(root):
    host_paths.identity_root(root).mkdir(parents=True)
    maintenance.mark_left_stopped(root, "restore", "Placing failed.", "Run the restore again.", realm="shop",
                                  store_schema=1)
    ctl = Ctl()
    for _ in range(MAX_TRIES + 1):
        idp_heal.heal(root, systemctl=ctl, statuses=_states(**{SIGNER: "exited"}))
    assert ctl.calls == [] and idp_heal.failures(root) == 0


@pytest.mark.parametrize("body", [b"{", b'{"by": "nobody"}'])
def test_a_marker_that_cannot_be_read_is_refused_not_ignored(root, body):
    from boxmunge.state import StateError
    host_paths.identity_root(root).mkdir(parents=True)
    maintenance.marker_path(root).write_bytes(body)
    with pytest.raises(StateError, match="stays stopped"):
        maintenance.left_stopped(root)
    ctl = Ctl()
    with pytest.raises(StateError):
        idp_heal.heal(root, systemctl=ctl, statuses=_states(**{FRONT: "exited"}))
    assert ctl.calls == []


def test_a_marker_others_could_have_written_is_refused(root, monkeypatch):
    import os

    from boxmunge.state import StateError
    host_paths.identity_root(root).mkdir(parents=True)
    maintenance.mark_left_stopped(root, "switch", "The old image did not start.", "Restart the unit.")
    assert maintenance.left_stopped(root)["by"] == "switch"
    os.chmod(maintenance.marker_path(root), 0o620)
    with pytest.raises(StateError, match="not writable by group or others"):
        maintenance.left_stopped(root)
    os.chmod(maintenance.marker_path(root), 0o600)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)     # not the reader's (root's) own file
    with pytest.raises(StateError, match="must be root's"):
        maintenance.left_stopped(root)


@pytest.mark.parametrize("schema", [True, -1, "2", 2.0, None])
def test_a_restore_marker_needs_a_whole_store_schema(root, schema):
    host_paths.identity_root(root).mkdir(parents=True)
    with pytest.raises(ValueError):
        maintenance.mark_left_stopped(root, "restore", "why", "fix", realm="shop", store_schema=schema)
    assert maintenance.left_stopped(root) is None


def test_the_row_says_a_restore_or_switch_is_at_work():
    text = " ".join(t for _s, t in _row(_state(states={FRONT: "exited"}, maintenance_held=True)).items)
    assert "restore or an image switch has the identity service stopped" in text and "sudo" not in text


def test_the_row_says_it_was_left_stopped_on_purpose_with_the_real_recovery():
    left = {"by": "restore", "why": "Placing the snapshot of realm shop failed.", "fix": "Run the restore again.",
            "at": "2026-12-22T10:00:00Z"}
    text = " ".join(t for _s, t in _row(_state(active=False, left=left)).items)
    assert "left stopped on purpose" in text and "Placing the snapshot of realm shop failed." in text
    assert "Run the restore again." in text and "on its own (" not in text


def test_a_start_refuses_while_a_restore_left_it_stopped(root):
    from boxmunge.identity import service
    host_paths.identity_root(root).mkdir(parents=True)
    maintenance.mark_left_stopped(root, "restore", "Placing failed.", "Run the restore again.", realm="shop",
                                  store_schema=1)
    with pytest.raises(service.ServiceError, match="Placing failed. Fix: Run the restore again."):
        service.start(root, docker=object())


# ---- the health row --------------------------------------------------------------------------------

def _state(tries=0, enabled=True, active=True, states: dict[str, str] | None = None,
           maintenance_held=False, left=None):
    image = "ghcr.io/boxmunge/niobiumm@sha256:" + "c" * 64
    states = states or {}
    return {"active": active, "starting": False, "stopping": False, "enabled": enabled, "digest": "sha256:" + "c" * 64, "version": "0.1.0",
            "containers": {n: image for n in host_paths.CONTAINERS},
            "states": {n: states.get(n, "running") for n in host_paths.CONTAINERS}, "heal_tries": tries,
            "maintenance": maintenance_held, "left_stopped": left}


def _row(state):
    found = Findings()
    identity_box.service_findings(state, found)
    return found


def test_the_row_names_the_stopped_container_and_that_the_heal_is_trying_without_sudo():
    found = _row(_state(tries=1, states={FRONT: "exited"}))
    assert found.status == "error"
    text = " ".join(t for _s, t in found.items)
    assert f"{FRONT} (exited) is not running" in text
    assert f"tried 1 of {MAX_TRIES} times" in text and "sudo" not in text


def test_once_the_heal_gave_up_the_row_says_so_and_names_the_restart():
    found = _row(_state(tries=MAX_TRIES, states={ADMIN: "exited"}))
    text = " ".join(t for _s, t in found.items)
    assert f"Automatic restarts stopped after {MAX_TRIES} tries" in text
    assert identity_box.RESTART in text and ADMIN in text
    assert (f"To see why, read journalctl -u {identity_box.UNIT} and the docker logs of {ADMIN} (both may need "
            f"root). Once the cause is fixed, run sudo systemctl restart") in text
    assert "says why" not in text and "Read journalctl" not in text


def test_a_disabled_service_is_not_promised_a_heal():
    found = _row(_state(enabled=False, active=False))
    text = " ".join(t for _s, t in found.items)
    assert identity_box.ENABLE in text and "on its own (" not in text


# ---- stage says the truth about a gated staging --------------------------------------------------

def test_a_gated_staging_is_not_called_unprotected():
    line = StagingAccess().describe(("/admin*",))
    assert "NOT protected" not in line
    assert line.startswith("gated where production is: /admin* needs a sign-in through the identity realm")
    assert StagingAccess().describe() == "NOT protected: anyone who can reach staging.<host> can use it"
    assert StagingAccess(auth=("u", "h")).describe(("/a*", "/b*")).endswith(
        "/a*, /b* need a sign-in through the identity realm as well")
