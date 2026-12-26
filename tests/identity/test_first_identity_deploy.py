# SPDX-License-Identifier: Apache-2.0
"""A fresh box deploys its first identity project with no root step (rehearsal
checks 5a, 5b, 18 and 22): root's helper starts the identity service, runs
the gate probe when no result stands for the Caddy that runs, and serves the
realms' auth hosts before the deploy's own probe asks for them; the unit is
the only thing that starts the containers. No systemd, Docker or Caddy."""
from __future__ import annotations

import os

import pytest

from boxmunge import ui_sites
from boxmunge.commands import identity_ensure as helper
from boxmunge.identity import auth_sites, gate_probe, gate_probe_cmd, host_paths, realms, service
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.gate_probe_checks import Problem
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from tests.identity.conftest import REAL_SERVE_AUTH_HOSTS, REAL_START_SERVICE
from tests.identity.test_gate_probe import IMAGE, run_digest
from tests.identity.test_reconcile import Box, manifest

SIGNER, ADMIN, FRONT = host_paths.CONTAINERS
CADDYFILE = "{\n    local_certs\n}\n\nimport /etc/caddy/sites/*.conf\n"


class ProbeUnit:
    """systemctl for the gate probe's unit: a start runs the probe `after` polls later."""

    def __init__(self, paths, problems=(), after=2, starts=True, fails_unrecorded=False):
        self.paths, self.problems, self.after = paths, list(problems), after
        self.starts, self.fails_unrecorded = starts, fails_unrecorded
        self.calls: list[tuple] = []
        self.running = None

    def __call__(self, *args):
        self.calls.append(args)
        if args == ("start", "--no-block", service.PROBE_UNIT):
            self.running = self.after if self.starts else None
            return 0 if self.starts else 1
        if args == ("is-failed", "--quiet", service.PROBE_UNIT):
            if self.running is not None:
                self.running -= 1
                if self.running <= 0:
                    self.running = None
                    if self.fails_unrecorded:
                        return 0
                    gate_probe.record(self.paths, IMAGE, self.problems)
            return 1
        return 0


@pytest.fixture
def probe_paths(tmp_path) -> BoxPaths:
    p = BoxPaths(tmp_path)
    p.caddy.mkdir(parents=True)
    p.state.mkdir(parents=True)
    p.config.mkdir(parents=True, exist_ok=True)
    run_digest(p, IMAGE)
    return p


def _probed(paths, unit, monkeypatch, deadline=100.0):
    monkeypatch.setattr(service, "systemctl", unit)
    ticks = iter(range(1000))
    return service.ensure_probed(paths, deadline=deadline, sleep=lambda s: None, clock=lambda: next(ticks))


# ---- 5a: the probe runs after the service starts, and still refuses ------------------------------

def test_with_no_result_for_the_running_caddy_the_probe_runs_now_and_its_pass_lets_the_deploy_on(
        probe_paths, monkeypatch):
    unit = ProbeUnit(probe_paths)
    assert _probed(probe_paths, unit, monkeypatch) == ["Gate probe passed on the Caddy that runs."]
    assert unit.calls[:2] == [("reset-failed", service.PROBE_UNIT), ("start", "--no-block", service.PROBE_UNIT)]
    assert gate_probe.deploy_blocked(probe_paths) is None


def test_a_result_of_another_caddy_digest_is_probed_again(probe_paths, monkeypatch):
    gate_probe.record(probe_paths, "docker.io/library/caddy@sha256:" + "9" * 64, [])
    unit = ProbeUnit(probe_paths)
    assert _probed(probe_paths, unit, monkeypatch) == ["Gate probe passed on the Caddy that runs."]


def test_a_probe_that_fails_now_still_refuses_the_deploy(probe_paths, monkeypatch):
    unit = ProbeUnit(probe_paths, problems=[Problem("cookie", "cookie check: a gate cookie reached the app.")])
    with pytest.raises(service.ServiceError, match="gate probe failed.*cookie check: a gate cookie reached"):
        _probed(probe_paths, unit, monkeypatch)
    assert gate_probe.deploy_blocked(probe_paths) is not None


def test_a_recorded_failure_for_the_running_caddy_is_not_run_again(probe_paths, monkeypatch):
    gate_probe.record(probe_paths, IMAGE, [Problem("xff", "xff check: two X-Forwarded-For entries.")])
    unit = ProbeUnit(probe_paths)
    with pytest.raises(service.ServiceError, match="two X-Forwarded-For entries"):
        _probed(probe_paths, unit, monkeypatch)
    assert unit.calls == []


def test_a_pass_for_the_running_caddy_needs_no_probe(probe_paths, monkeypatch):
    gate_probe.record(probe_paths, IMAGE, [])
    unit = ProbeUnit(probe_paths)
    assert _probed(probe_paths, unit, monkeypatch) == [] and unit.calls == []


def test_a_slow_probe_tells_the_deploy_to_run_again_and_keeps_running(probe_paths, monkeypatch):
    unit = ProbeUnit(probe_paths, after=10_000)
    with pytest.raises(service.ServiceError, match="still checking the Caddy that runs.*Deploy again in a minute"):
        _probed(probe_paths, unit, monkeypatch, deadline=5)
    assert ("stop", service.PROBE_UNIT) not in unit.calls


@pytest.mark.parametrize("starts, unrecorded", [(False, False), (True, True)])
def test_a_probe_unit_that_cannot_start_or_run_refuses_naming_its_journal(probe_paths, monkeypatch,
                                                                          starts, unrecorded):
    unit = ProbeUnit(probe_paths, starts=starts, fails_unrecorded=unrecorded)
    with pytest.raises(service.ServiceError, match=f"journalctl -u {service.PROBE_UNIT}"):
        _probed(probe_paths, unit, monkeypatch)
    assert gate_probe.deploy_blocked(probe_paths) is not None


@pytest.mark.parametrize("cause", ["restore", "damaged"])
def test_a_probe_that_ended_without_a_result_says_what_it_waits_for(probe_paths, monkeypatch, cause):
    def waiting(paths):
        if cause == "damaged":
            raise StateError("realms.json is not valid JSON")
        return gate_probe_cmd.Waiting(["shop"], ["shop"], False)
    monkeypatch.setattr(gate_probe_cmd, "waiting_restores", waiting)
    with pytest.raises(service.ServiceError) as no:
        _probed(probe_paths, ProbeUnit(probe_paths, fails_unrecorded=True), monkeypatch)
    said = str(no.value)
    if cause == "restore":
        assert "a restore of realm shop is not finished" in said and "boxmunge health names the command" in said
        assert gate_probe.probe_command(probe_paths) in said and "journalctl" not in said
    else:
        assert "realms.json is not valid JSON" in said and f"journalctl -u {service.PROBE_UNIT}" in said


def test_the_start_hook_starts_the_service_before_the_probe_inside_the_helper_budget(paths, monkeypatch):
    events = []
    monkeypatch.setattr(service, "ensure_running", lambda p: events.append("start") or [service.STARTED_FIRST])
    monkeypatch.setattr(service, "ensure_probed",
                        lambda p, deadline: events.append(("probe", deadline)) or ["Gate probe passed."])
    monkeypatch.setattr("time.monotonic", lambda: 1000.0)
    assert REAL_START_SERVICE(paths) == [service.STARTED_FIRST, "Gate probe passed."]
    assert events == ["start", ("probe", 1000.0 + helper.SETUP_SECONDS)]


def test_a_probe_refusal_reaches_the_deploy_as_one_line_with_its_fix(paths, monkeypatch):
    monkeypatch.setattr(service, "ensure_running", lambda p: [])

    def refuse(p, deadline):
        raise service.ServiceError("The gate probe could not run. Fix: read its journal.")
    monkeypatch.setattr(service, "ensure_probed", refuse)
    with pytest.raises(helper.HelperError) as err:
        REAL_START_SERVICE(paths)
    assert err.value.line() == "The gate probe could not run. Fix: read its journal."


def test_a_refused_probe_provisions_nothing(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)

    def refuse(paths):
        raise helper.HelperError(helper.EXIT_TRANSPORT, "Identity deploys are stopped: the probe failed.",
                                 "Revert the Caddy approval.")
    monkeypatch.setattr(helper, "start_service", refuse)
    box.write("shop", manifest("shop"))
    box.install("shop", "r1")
    assert box.run("ensure", "shop") != 0
    assert realms.load(box.paths) is None and box.fake.realms == {}


# ---- 5b: the auth host's site is written by root's helper and kept --------------------------------

@pytest.fixture
def caddy(tmp_path, monkeypatch):
    """The root-only parts of the UI sites directory, as test_ui_sites fakes them."""
    paths = BoxPaths(tmp_path)
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_sites.chmod(0o1775)
    paths.caddy_ui_sites.mkdir(mode=0o755)
    paths.caddy_ui_sites.chmod(0o755)
    paths.caddyfile.write_text(CADDYFILE)
    monkeypatch.setattr(ui_sites, "OWNER", (os.getuid(), os.getgid()))
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [
        {"Source": str(paths.caddy_ui_sites), "Destination": ui_sites.MOUNT, "RW": False}])
    reloads = []
    monkeypatch.setattr(auth_sites, "caddy_reload_locked", lambda d, force: reloads.append(
        auth_sites.site(paths).read_text() if auth_sites.site(paths).exists() else None))
    return reloads


def _boxed(tmp_path, monkeypatch, caddy_reloads):
    box = Box(tmp_path, monkeypatch)       # the same root as the caddy fixture's
    monkeypatch.setattr(helper, "serve_auth_hosts", REAL_SERVE_AUTH_HOSTS)
    return box


def test_the_first_identity_deploy_serves_its_auth_host_before_the_deploy_probes_it(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.write("shop", manifest("shop"))
    box.install("shop", "r1")
    assert box.run("ensure", "shop") == 0            # before the deploy writes its own site and probes
    site = auth_sites.site(box.paths)
    assert site.read_text() == auth_sites.generate(["auth.example.com"])
    assert caddy == [auth_sites.generate(["auth.example.com"])]
    assert ui_sites.IMPORT in box.paths.caddyfile.read_text()
    assert site.parent == box.paths.caddy_ui_sites and box.paths.caddy_sites not in site.parents


def test_a_later_deploy_keeps_the_auth_host_site_without_a_reload(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    before = auth_sites.site(box.paths).stat()
    box.deploy("shop", manifest("shop"), ref="r2")
    box.deploy("blog", manifest("blog", realm="shop"))         # another member, the same auth host
    after = auth_sites.site(box.paths).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert len(caddy) == 1


def test_a_realm_on_another_auth_host_adds_its_site(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", auth="auth.example.org"))
    assert caddy[-1] == auth_sites.generate(["auth.example.com", "auth.example.org"])


def test_a_lost_site_is_written_again_by_the_next_identity_deploy(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    auth_sites.site(box.paths).unlink()
    box.deploy("shop", manifest("shop"), ref="r2")
    assert auth_sites.site(box.paths).read_text() == auth_sites.generate(["auth.example.com"])


def test_sync_serves_only_realms_that_are_not_retired(tmp_path, monkeypatch, caddy):
    paths = BoxPaths(tmp_path)
    paths.state.mkdir(parents=True, exist_ok=True)
    paths.config.mkdir(parents=True, exist_ok=True)
    data = realms.empty()
    for name, host, state in (("shop", "auth.example.com", "ready"), ("old", "auth.example.net", "retired")):
        entry = realms.new_entry(f"01hz{len(data['realms']):022d}", host, 1)
        entry["state"] = state
        data["realms"][name] = entry
    realms.save(paths, data)
    assert auth_sites.sync(paths) is True
    assert auth_sites.site(paths).read_text() == auth_sites.generate(["auth.example.com"])
    data["realms"]["shop"]["state"] = "retired"
    realms.save(paths, data)
    assert auth_sites.sync(paths) is True and not auth_sites.site(paths).exists()
    assert auth_sites.sync(paths) is False


def test_a_site_caddy_cannot_take_fails_the_ensure_with_a_fix(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [])
    box.write("shop", manifest("shop"))
    box.install("shop", "r1")
    assert box.run("ensure", "shop") == helper.EXIT_TRANSPORT
    assert not auth_sites.site(box.paths).exists() and caddy == []


# ---- 18 and 22: the unit is the only starter ------------------------------------------------------

class Stack(service.Docker):
    def __init__(self, states):
        self.states, self.calls = dict(states), []

    def status(self, name):
        return self.states.get(name)

    def last_end(self, name):
        return None

    def stop(self, name):
        self.calls.append(("stop", name))

    def bring_up(self, compose_file):
        self.calls.append(("up",))


@pytest.fixture
def rendered(paths, monkeypatch):
    host_paths.identity_root(paths).mkdir(parents=True)
    service._write_compose(paths, "ghcr.io/boxmunge/niobiumm@sha256:" + "2" * 64)
    return paths


@pytest.mark.parametrize("states, stopped", [
    ({FRONT: "running", SIGNER: "running", ADMIN: "exited"}, [FRONT, SIGNER]),   # dockerd revived two
    ({FRONT: "running", ADMIN: "exited", SIGNER: "exited"}, [FRONT]),
    ({FRONT: "exited", ADMIN: "exited", SIGNER: "exited"}, []),
    ({FRONT: "running", ADMIN: "running", SIGNER: "running"}, []),
])
def test_a_partly_running_stack_is_stopped_in_order_before_the_unit_starts_it(rendered, states, stopped):
    docker = Stack(states)
    service._up(rendered, "ghcr.io/boxmunge/niobiumm@sha256:" + "2" * 64, docker, exists=True)
    assert docker.calls == [("stop", n) for n in stopped] + [("up",)]


def test_a_changed_definition_stops_what_runs_so_compose_recreates_without_a_restart_policy(rendered):
    docker = Stack({FRONT: "running", ADMIN: "running", SIGNER: "running"})
    service._up(rendered, "ghcr.io/boxmunge/niobiumm@sha256:" + "3" * 64, docker, exists=True)
    assert docker.calls == [("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER), ("up",)]


# ---- retire and reconcile refresh the auth-host sites (review 36) ---------------------------------

def _admin(box, *argv, typed):
    return helper.main(list(argv), paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                       ask=lambda prompt: typed)


def test_retiring_the_only_realm_removes_its_site_and_reloads_before_the_stop(tmp_path, monkeypatch, caddy):
    from boxmunge.commands import identity_admin_cmd
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    seen_at_stop = []
    monkeypatch.setattr(identity_admin_cmd, "stop_service",
                        lambda paths: seen_at_stop.append(auth_sites.site(paths).exists()) or [])
    assert _admin(box, "retire", "shop", typed="shop") == 0
    assert not auth_sites.site(box.paths).exists()
    assert caddy[-1] is None                       # the reload after the removal
    assert seen_at_stop == [False]


def test_retiring_one_of_two_realms_keeps_the_others_host(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", auth="auth.example.org"))
    assert _admin(box, "retire", "shop", typed="shop") == 0
    assert auth_sites.site(box.paths).read_text() == auth_sites.generate(["auth.example.org"])
    assert caddy[-1] == auth_sites.generate(["auth.example.org"])


def test_a_site_caddy_cannot_take_at_retire_refuses_before_the_stop_and_a_rerun_finishes(
        tmp_path, monkeypatch, caddy, capsys):
    from boxmunge.commands import identity_admin_cmd
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", auth="auth.example.org"))
    mounts = ui_sites._caddy_mounts
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [])
    stops = []
    monkeypatch.setattr(identity_admin_cmd, "stop_service", lambda paths: stops.append(paths) or [])
    assert _admin(box, "retire", "shop", typed="shop") == helper.EXIT_TRANSPORT
    assert "identity retire shop again to finish it" in capsys.readouterr().err and stops == []
    monkeypatch.setattr(ui_sites, "_caddy_mounts", mounts)
    assert _admin(box, "retire", "shop", typed="shop") == 0
    assert auth_sites.site(box.paths).read_text() == auth_sites.generate(["auth.example.org"])
    assert len(stops) == 1


def test_reconcile_serves_a_rebuilt_realms_host(tmp_path, monkeypatch, caddy):
    box = _boxed(tmp_path, monkeypatch, caddy)
    box.deploy("shop", manifest("shop"))
    realms.realms_path(box.paths).unlink()
    auth_sites.site(box.paths).unlink()
    assert _admin(box, "reconcile", "shop", typed="") == 0
    assert auth_sites.site(box.paths).read_text() == auth_sites.generate(["auth.example.com"])
