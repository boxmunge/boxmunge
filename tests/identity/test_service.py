# SPDX-License-Identifier: Apache-2.0
"""The identity service's lifecycle: compose, start and stop order, the start
hook, the stop with the last realm, the units, and nothing on a box without identity."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import platform_services
from boxmunge.commands import identity_admin_cmd
from boxmunge.commands import identity_ensure as helper
from boxmunge.health_checks.hardening import IDENTITY_TIMERS
from boxmunge.identity import host_paths, realms, service
from boxmunge.identity.admin_starts import AdminStarts
from boxmunge.identity.image_check import Verified
from boxmunge.identity.seccomp import role_profiles, security_opts
from tests.identity.conftest import REAL_START_SERVICE, REAL_STOP_SERVICE
from tests.identity.test_reconcile import Box, manifest

REPO = Path(__file__).resolve().parents[2]
UNITS = REPO / "systemd"
OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
SIGNER, ADMIN, FRONT = host_paths.CONTAINERS


class FakeDocker(service.Docker):
    """Records calls; containers report healthy at once."""

    def __init__(self, image=None, *, network=True, health="healthy"):
        self.calls: list[tuple] = []
        self.image, self.network, self.health_status = image, network, health

    def container_image(self, name):
        return self.image

    def status(self, name):
        return "running" if self.image else None

    def last_end(self, name):
        return None

    def health(self, name):
        self.calls.append(("health", name))
        return self.health_status

    def stop(self, name):
        self.calls.append(("stop", name))

    def start(self, name):
        self.calls.append(("start", name))

    def network_exists(self, name):
        return self.network

    def bring_up(self, compose_file):
        self.calls.append(("up", Path(compose_file).read_text()))


class Systemctl:
    def __init__(self, active=False, enabled=False, failing=(), failed=False, slow=False):
        self.calls: list[tuple] = []
        self.active, self.enabled, self.failing, self.failed, self.slow = active, enabled, failing, failed, slow

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] == "is-active":
            return 0 if self.active else 3
        if args[0] == "is-enabled":
            return 0 if self.enabled else 1
        if args[0] in self.failing:
            return 1
        if args[0] == "is-failed":
            return 0 if self.failed else 1
        if args[:2] == ("enable", "--now"):
            self.enabled = True
            self.active = not self.failed and not self.slow
        if args[:2] == ("disable", "--now"):
            self.active = self.enabled = False
        return 0


@pytest.fixture
def ctl(monkeypatch):
    fake = Systemctl()
    monkeypatch.setattr(service, "systemctl", fake)
    return fake


def _verified(digest=NEW, local=False):
    return Verified(digest, "0.1.0", local)


# ---- compose -------------------------------------------------------------------------------------

def _rendered(paths, verified=None) -> dict:
    return yaml.safe_load(service.render_compose(paths, (verified or _verified()).reference))


def test_compose_runs_three_roles_from_one_digest_with_the_contract_limits(paths):
    doc = _rendered(paths)
    assert doc["name"] == host_paths.COMPOSE_PROJECT
    services = doc["services"]
    assert set(services) == {"signer", "admin", "front"}
    assert {s["image"] for s in services.values()} == {"ghcr.io/boxmunge/niobiumm@" + NEW}
    expect = {"signer": ("64102:64102", "32m", 16, SIGNER), "admin": ("64103:64100", "64m", 32, ADMIN),
              "front": ("64101:64100", "96m", 64, FRONT)}
    for role, (user, mem, pids, name) in expect.items():
        s = services[role]
        assert (s["user"], s["mem_limit"], s["pids_limit"], s["container_name"]) == (user, mem, pids, name)
        assert s["read_only"] is True and s["cap_drop"] == ["ALL"] and "cap_add" not in s
        assert s["security_opt"] == security_opts(host_paths.identity_root(paths), role_profiles())[role] and "tmpfs" not in s
        assert s["command"] == [role] and s["healthcheck"]["test"] == ["CMD", "/niobiumm", "healthcheck", role]
    assert services["signer"]["group_add"] == ["64100"]
    assert services["signer"]["network_mode"] == services["admin"]["network_mode"] == "none"
    assert services["front"]["networks"] == ["ingress"]
    assert doc["networks"]["ingress"] == {"name": "boxmunge-idp-ingress", "external": True}
    assert services["admin"]["depends_on"] == {"signer": {"condition": "service_healthy"}}
    assert set(services["front"]["depends_on"]) == {"signer", "admin"}


def test_compose_mounts_follow_the_contract(paths):
    services = _rendered(paths)["services"]
    root = host_paths.identity_root(paths)

    def mounts(role):
        return {v["target"]: (v["source"], v.get("read_only", False)) for v in services[role]["volumes"]}
    assert mounts("signer") == {"/var/lib/niobiumm/keys": (f"{root}/keys", False),
                                "/run/niobiumm/signer": ("/run/boxmunge-idp/signer", False)}
    admin = mounts("admin")
    assert admin["/run/niobiumm/admin"] == ("/run/boxmunge-idp/admin", False)
    assert admin["/run/niobiumm/signer"][1] is True
    assert all(not ro for t, (_s, ro) in admin.items() if t.startswith("/var/lib"))
    front = mounts("front")
    assert "/var/lib/niobiumm/journal" not in front and "/var/lib/niobiumm/keys" not in front
    assert front["/var/lib/niobiumm/config"][1] and front["/var/lib/niobiumm/witness"][1]
    assert front["/etc/niobiumm"] == (str(host_paths.token_dir(paths)), True)    # caddy/idp, read-only
    assert all(v["bind"] == {"create_host_path": False} for s in services.values() for v in s["volumes"])


def test_compose_names_images_by_digest_only(paths):
    """No tag reference reaches the IdP's compose, from the template or a render."""
    template = (REPO / "src/boxmunge/identity/compose.yml").read_text()
    assert re.findall(r"^\s*image:(.*)$", template, re.M) == [" ${IMAGE}"]
    for verified in (_verified(), _verified(local=True)):
        images = {s["image"] for s in _rendered(paths, verified)["services"].values()}
        assert all(re.fullmatch(r"(ghcr\.io/boxmunge/niobiumm@)?sha256:[0-9a-f]{64}", i) for i in images)


# ---- stop and start order ------------------------------------------------------------------------

def test_stop_is_front_then_admin_then_signer():
    docker = FakeDocker()
    service.stop_containers(docker)
    assert docker.calls == [("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER)]


def test_start_is_signer_admin_front_each_healthy_first():
    docker = FakeDocker()
    service.start_idp_in_order(AdminStarts(docker, None))
    assert docker.calls == [("start", SIGNER), ("health", SIGNER), ("start", ADMIN), ("health", ADMIN),
                            ("start", FRONT), ("health", FRONT)]


def test_an_unhealthy_container_stops_the_start_naming_it():
    docker = FakeDocker(health="unhealthy")
    with pytest.raises(service.ServiceError, match=f"{SIGNER} did not become healthy.*docker logs"):
        service.start_idp_in_order(AdminStarts(docker, None))
    assert ("start", ADMIN) not in docker.calls


def test_the_restore_runtime_stops_and_starts_in_the_same_order(monkeypatch, paths):
    from boxmunge.identity.idp_runtime import HostRuntime
    docker = FakeDocker()
    monkeypatch.setattr(service, "Docker", lambda: docker)
    prepared = []
    monkeypatch.setattr(service, "_prepare_host", lambda p: prepared.append(docker.calls[:]))
    HostRuntime(paths).stop()
    HostRuntime(paths).start()
    assert prepared == [[("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER)]]   # the host first, then the starts
    assert [c for c in docker.calls if c[0] != "health"] == [
        ("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER), ("start", SIGNER), ("start", ADMIN), ("start", FRONT)]


def test_the_unit_stops_front_first_without_python():
    unit = (UNITS / "boxmunge-idp.service").read_text()
    stops = re.findall(r"^ExecStop=(.*)$", unit, re.M)
    # "-": a missing container (an orphaned or half-made stack) must not keep the others running.
    assert stops == [f"-/usr/bin/docker stop --time 30 {n}" for n in (FRONT, ADMIN, SIGNER)]
    assert "ExecStart=/opt/boxmunge/env-active/bin/python -I -m boxmunge.identity.service start" in unit
    assert "Type=oneshot" in unit and "RemainAfterExit=yes" in unit and "WantedBy=multi-user.target" in unit
    assert "PartOf=docker.service" in unit.splitlines()          # a Docker restart comes back through the unit


def test_dockerd_never_restarts_the_containers_so_only_the_unit_starts_them(paths):
    """A container SIGKILLed at a stop exits 137: any restart policy would let dockerd
    revive it on its own, out of order, even with the unit gone (rehearsal checks 18, 22)."""
    services = _rendered(paths)["services"]
    assert {s["restart"] for s in services.values()} == {"no"}
    template = (REPO / "src/boxmunge/identity/compose.yml").read_text()
    assert re.findall(r"^\s*restart:(.*)$", template, re.M) == [' "no"']


# ---- start ---------------------------------------------------------------------------------------

@pytest.fixture
def started(paths, monkeypatch):
    host_paths.identity_root(paths).mkdir(parents=True)
    monkeypatch.setattr(service, "ensure_image", lambda paths, pin, release: _verified())
    monkeypatch.setattr(service, "box_pin", lambda: None)
    monkeypatch.setattr(service, "_release", lambda: "0.14.0")
    monkeypatch.setattr(service, "_admin", lambda: SwitchBackups(HEALTH))
    return paths


def test_a_first_start_brings_compose_up_and_writes_nothing_else(started):
    docker = FakeDocker(image=None)
    assert service.start(started, docker=docker, prepare_host=lambda p: None) == []
    assert [c[0] for c in docker.calls] == ["up"]
    assert host_paths.compose_file(started).stat().st_mode & 0o777 == 0o600


def test_the_same_digest_and_definition_is_not_stopped(started):
    docker = FakeDocker(image="ghcr.io/boxmunge/niobiumm@" + NEW)
    service.start(started, docker=docker, prepare_host=lambda p: None)   # no definition yet: stopped first
    docker.calls.clear()
    service.start(started, docker=docker, prepare_host=lambda p: None)
    service.start(started, docker=docker, prepare_host=lambda p: None)
    assert [c[0] for c in docker.calls] == ["up", "up"]


def test_a_changed_definition_stops_in_order_before_compose_recreates(started):
    host_paths.compose_file(started).write_text("an older definition\n")
    docker = FakeDocker(image="ghcr.io/boxmunge/niobiumm@" + NEW)
    service.start(started, docker=docker, prepare_host=lambda p: None)
    assert docker.calls[:3] == [("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER)]
    assert docker.calls[3][0] == "up"


def test_without_the_ingress_network_nothing_starts(started):
    docker = FakeDocker(network=False)
    with pytest.raises(service.ServiceError, match="boxmunge-idp-ingress network does not exist"):
        service.start(started, docker=docker, prepare_host=lambda p: pytest.fail("prepared"))
    assert docker.calls == []


class SwitchBackups:
    def __init__(self, health):
        self.health, self.idp = health, self
        self.store = SimpleNamespace(read_json=lambda name, default: default)      # no switch recorded yet

    def call(self, op, args):
        assert op == "health"
        return self.health


@pytest.fixture
def switching(monkeypatch):
    from boxmunge.identity import image_switch
    events = []
    monkeypatch.setattr(image_switch, "pre_upgrade",
                        lambda backups, pin, progress: events.append(("snapshots", pin)) or [])
    monkeypatch.setattr(image_switch, "record_switch",
                        lambda store, a, b, at, reused, state, kept, release, schemas: events.append(("record", a, b, reused, state)))
    monkeypatch.setattr(image_switch, "finish_switch", lambda store, state, at: events.append(("finish", state)))
    monkeypatch.setattr(image_switch, "alert", lambda paths, alerts: events.append(("alert", alerts)))
    return events


HEALTH = {"version": "0.1.0", "warnings": [], "realms": [{"realm": "shop", "realm_id": "rlm_shop", "state": "ready", "store_schema": 4}]}


def test_another_digest_is_a_switch_snapshots_before_the_stop(started, switching):
    docker = FakeDocker(image="ghcr.io/boxmunge/niobiumm@" + OLD)
    lines = service.start(started, docker=docker, prepare_host=lambda p: None,
                          backups_factory=lambda p: SwitchBackups(HEALTH), progress=lambda t: None)
    assert switching[0] == ("snapshots", NEW)
    assert switching[1] == ("record", OLD, NEW, {}, "pending")
    names = [c for c in docker.calls if c[0] in ("stop", "up")]
    assert [c[:2] for c in names[:3]] == [("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER)]
    assert names[3][0] == "up" and NEW in names[3][1]
    assert switching[2] == ("finish", "done")
    assert lines == ["Realm shop: serving on identity service 0.1.0."] and switching[3] == ("alert", [])


class FailingNew(FakeDocker):
    def bring_up(self, compose_file):
        text = Path(compose_file).read_text()
        self.calls.append(("up", text))
        if NEW in text:
            raise service.ServiceError("boxmunge-idp-admin is unhealthy")


def _recorded(paths, digest):
    """The old image was started by a release that recorded its (default) seccomp profiles."""
    from boxmunge.identity import seccomp_record
    seccomp_record.remember(paths, digest, {})


def test_a_new_image_that_goes_unhealthy_is_stopped_and_the_old_one_serves_again(started, switching):
    from boxmunge.identity.image_switch import SwitchFailed
    _recorded(started, OLD)
    docker = FailingNew(image="ghcr.io/boxmunge/niobiumm@" + OLD)
    with pytest.raises(SwitchFailed, match="did not start .*unhealthy.*the old one .* runs again"):
        service.start(started, docker=docker, prepare_host=lambda p: None,
                      backups_factory=lambda p: SwitchBackups(HEALTH), progress=lambda t: None)
    ups = [c[1] for c in docker.calls if c[0] == "up"]
    assert NEW in ups[0] and OLD in ups[1] and NEW not in ups[1]
    after_failure = docker.calls[docker.calls.index(("up", ups[0])) + 1:]
    assert after_failure[:3] == [("stop", FRONT), ("stop", ADMIN), ("stop", SIGNER)]
    assert ("finish", "failed") in switching and ("finish", "done") not in switching
    assert OLD in host_paths.compose_file(started).read_text()


def test_unhealthy_containers_are_switched_away_from_without_asking_them(started, switching, monkeypatch):
    """The containers run another image and never got healthy, and no recorded switch is undone
    (test_switch_back has those): nothing can be snapshotted through them, so
    pre_upgrade_offline decides what stands in."""
    monkeypatch.setattr(service, "ensure_image", lambda paths, pin, release: _verified(OLD))
    offline = []
    monkeypatch.setattr(service, "offline_snapshots",
                        lambda backups, pin, ids, progress: offline.append((pin, ids)) or [])
    monkeypatch.setattr(service, "_realm_ids", lambda paths: {"shop": "rlm_x"})
    docker = FakeDocker(image="ghcr.io/boxmunge/niobiumm@" + NEW, health="unhealthy")
    service.start(started, docker=docker, prepare_host=lambda p: None,
                  backups_factory=lambda p: SwitchBackups(HEALTH), progress=lambda t: None)
    assert offline == [(NEW, {"shop": "rlm_x"})]
    assert not any(e[0] == "snapshots" for e in switching)            # nothing asked of the sick service
    ups = [c[1] for c in docker.calls if c[0] == "up"]
    assert len(ups) == 1 and OLD in ups[0]
    assert ("finish", "done") in switching


# ---- the start hook and the stop -----------------------------------------------------------------

def test_ensure_running_starts_a_stopped_service_once(paths, ctl):
    assert service.ensure_running(paths) == [service.STARTED_FIRST]
    assert ("enable", "--now", "--no-block", host_paths.UNIT) in ctl.calls
    assert service.ensure_running(paths) == []


def test_the_first_start_enables_the_identity_timers_and_a_failure_is_loud(paths, ctl):
    service.ensure_running(paths)
    assert ("enable", "--now", *IDENTITY_TIMERS) in ctl.calls


def test_identity_timers_that_cannot_be_enabled_fail_the_start(paths, ctl, monkeypatch):
    monkeypatch.setattr(service, "systemctl",
                        lambda *a: 1 if a == ("enable", "--now", *IDENTITY_TIMERS) else ctl(*a))
    with pytest.raises(service.ServiceError, match="identity timers could not be enabled"):
        service.ensure_running(paths)


def test_an_already_running_service_still_gets_its_timers(paths, ctl, monkeypatch):
    ctl.active = ctl.enabled = True
    assert service.ensure_running(paths) == []
    assert ("enable", "--now", *IDENTITY_TIMERS) in ctl.calls
    monkeypatch.setattr(service, "systemctl",
                        lambda *a: 1 if a == ("enable", "--now", *IDENTITY_TIMERS) else ctl(*a))
    with pytest.raises(service.ServiceError, match="identity timers could not be enabled"):
        service.ensure_running(paths)


def test_ensure_running_says_when_it_was_only_stopped(paths, ctl):
    ctl.enabled = True
    assert service.ensure_running(paths) == ["Started the identity service again (it was stopped)."]


def test_a_failed_start_names_the_journal(paths, ctl):
    ctl.failed = True
    with pytest.raises(service.ServiceError, match="did not start. Read journalctl -u boxmunge-idp.service"):
        service.ensure_running(paths, sleep=lambda s: None)


def test_a_slow_first_start_tells_the_deploy_to_run_again_inside_the_helper_budget(paths, ctl):
    ctl.slow = True
    ticks = iter(range(100))
    with pytest.raises(service.ServiceError, match="still starting.*Deploy again in a minute"):
        service.ensure_running(paths, sleep=lambda s: None, clock=lambda: next(ticks))
    assert service.START_WAIT < helper.SETUP_SECONDS < helper.RUNTIME_LIMIT_SECONDS


def test_first_ensure_on_a_fresh_box_starts_the_service_exactly_once(tmp_path, monkeypatch, ctl):
    box = Box(tmp_path, monkeypatch)
    monkeypatch.setattr(helper, "start_service", REAL_START_SERVICE)
    monkeypatch.setattr("boxmunge.identity.gate_probe.deploy_blocked", lambda paths: None)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    box.write("shop", manifest("shop"))
    assert box.run("ensure", "shop") == 0
    enables = [c for c in ctl.calls if c[0] == "enable"]
    assert enables.count(("enable", "--now", "--no-block", host_paths.UNIT)) == 1
    # The timers' enable is idempotent and repeats with each ensure, nothing else enables.
    assert set(enables) == {("enable", "--now", "--no-block", host_paths.UNIT), ("enable", "--now", *IDENTITY_TIMERS)}


def test_ensure_without_identity_never_touches_the_service(tmp_path, monkeypatch, ctl):
    box = Box(tmp_path, monkeypatch)
    monkeypatch.setattr(helper, "start_service", REAL_START_SERVICE)
    box.install("shop", "r1")
    assert box.run("ensure", "shop") == 0
    assert ctl.calls == []


def _realms(paths, states):
    data = realms.empty()
    for i, (name, state) in enumerate(states.items()):
        entry = realms.new_entry(f"01hz{i:022d}", f"auth{i}.example.com", 1)
        entry["state"] = state
        data["realms"][name] = entry
    realms.save(paths, data)


def test_the_last_retire_ships_the_journals_then_stops_the_service(paths, ctl):
    _realms(paths, {"shop": "retired", "blog": "retired"})
    lines = service.stop_after_last_retire(paths)
    assert ctl.calls == [("start", service.JOURNAL_UNIT), ("disable", "--now", host_paths.UNIT),
                         ("disable", "--now", *IDENTITY_TIMERS)]
    assert lines[-1].startswith("Stopped the identity service: no realm is left")


def test_a_retire_with_realms_left_keeps_the_service(paths, ctl):
    _realms(paths, {"shop": "retired", "blog": "ready"})
    assert service.stop_after_last_retire(paths) == [] and ctl.calls == []


def test_retire_wires_the_stop(monkeypatch):
    monkeypatch.setattr(identity_admin_cmd, "stop_service", REAL_STOP_SERVICE)
    called = []
    monkeypatch.setattr(service, "stop_after_last_retire", lambda paths: called.append(paths) or ["stopped"])
    assert identity_admin_cmd.stop_service("p") == ["stopped"] and called == ["p"]


# ---- nothing on a box without identity -----------------------------------------------------------

def test_platform_services_leaves_a_box_without_identity_alone(paths, monkeypatch):
    seen = []
    monkeypatch.setattr(platform_services, "_systemctl",
                        lambda *a: seen.append(a) or subprocess.CompletedProcess(a, 1, "", ""))
    monkeypatch.setattr(service, "start", lambda *a, **k: pytest.fail("started"))
    platform_services._apply_identity_pin(paths)
    assert seen == [("is-enabled", "--quiet", host_paths.UNIT)]


def test_platform_services_moves_an_enabled_service_to_the_pin(paths, monkeypatch, capsys):
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(service, "start", lambda paths, progress: ["Realm shop: serving."])
    platform_services._apply_identity_pin(paths)
    assert "Realm shop: serving." in capsys.readouterr().out


@pytest.mark.parametrize("result", ["ok", "fails", "times out"])
def test_an_inactive_unit_is_started_once_the_containers_run(paths, monkeypatch, capsys, result):
    """After a rollback to a release without the service, only the unit is still missing."""
    seen = []

    def systemctl(*args):
        seen.append(args[0])
        if args[0] == "start" and result == "times out":
            raise subprocess.TimeoutExpired(args, 300)
        failed = args[0] == "is-active" or (args[0] == "start" and result == "fails")
        return subprocess.CompletedProcess(args, 3 if failed else 0, "", "")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(service, "start", lambda paths, progress: seen.append("containers") or [])
    platform_services._apply_identity_pin(paths)
    assert seen == ["is-enabled", "containers", "is-active", "reset-failed", "start"]
    err = capsys.readouterr().err
    assert (f"{host_paths.UNIT} did not start" in err) == (result != "ok")
    assert "was not moved to this release's image" not in err  # slots.sh goes by those words


def test_an_active_unit_is_left_alone(paths, monkeypatch):
    seen = []
    monkeypatch.setattr(platform_services, "_systemctl",
                        lambda *a: seen.append(a[0]) or subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(service, "start", lambda paths, progress: [])
    platform_services._apply_identity_pin(paths)
    assert seen == ["is-enabled", "is-active"]


def test_a_failed_switch_does_not_start_the_unit(paths, monkeypatch):
    seen = []
    monkeypatch.setattr(platform_services, "_systemctl",
                        lambda *a: seen.append(a[0]) or subprocess.CompletedProcess(a, 0, "", ""))

    def refuse(paths, progress):
        raise service.ServiceError("off-box copy failed")
    monkeypatch.setattr(service, "start", refuse)
    platform_services._apply_identity_pin(paths)
    assert seen == ["is-enabled"]


def test_a_failed_switch_is_reported_and_does_not_fail_the_apply(paths, monkeypatch, capsys):
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))

    def refuse(paths, progress):
        raise service.ServiceError("off-box copy failed")
    monkeypatch.setattr(service, "start", refuse)
    platform_services._apply_identity_pin(paths)
    assert "was not moved to this release's image: off-box copy failed" in capsys.readouterr().err


def test_the_installer_never_enables_or_starts_the_identity_service():
    script = (REPO / "bootstrap/systemd-units.sh").read_text()
    started = script[script.index("STARTED_UNITS=(\n"):].split("\n)\n")[0]
    assert "boxmunge-idp.service" not in started
    assert "boxmunge-idp" not in (REPO / "scripts/boxmunge-upgrade.d/units.sh").read_text()


@pytest.mark.parametrize("unit", ["boxmunge-identity-journal.service", "boxmunge-identity-probe.service"])
def test_identity_timers_run_nothing_unless_the_service_is_enabled(unit):
    text = (UNITS / unit).read_text()
    assert ("ConditionPathExists=/etc/systemd/system/multi-user.target.wants/boxmunge-idp.service"
            in text.splitlines())


@pytest.mark.parametrize("unit", ["boxmunge-identity-journal.service", "boxmunge-identity-probe.service"])
def test_identity_jobs_wait_for_a_service_that_is_still_starting(unit):
    """At boot the timers fire while the service starts. Ordering only: with Requires= or
    Requisite= a service that is down would skip the job, and nothing would record a failure."""
    lines = (UNITS / unit).read_text().splitlines()
    [after] = [line for line in lines if line.startswith("After=")]
    assert host_paths.UNIT in after.removeprefix("After=").split()
    assert not [line for line in lines if line.startswith(("Requires=", "Requisite=", "BindsTo="))]


@pytest.mark.parametrize("unit", ["boxmunge-apid-worker.service", "boxmunge-apid@.service",
                                  "boxmunge-apid-gate.service"])
def test_no_plugin_api_unit_can_reach_the_admin_socket_or_identity_data(unit):
    lines = (UNITS / unit).read_text().splitlines()
    # No "-": a missing path fails the unit instead of leaving it unmasked (bootstrap/identity-dirs.sh makes both).
    assert "InaccessiblePaths=/run/boxmunge-idp/admin /opt/boxmunge/identity" in lines
    from boxmunge.identity.admin_client import ADMIN_SOCKET
    assert ADMIN_SOCKET.startswith("/run/boxmunge-idp/admin/")
    assert json.dumps(str(host_paths.RUN_ROOT)) == '"/run/boxmunge-idp"'


def test_an_offline_switch_covers_every_realm_that_is_not_retired(paths, monkeypatch):
    _realms(paths, {"shop": "ready", "old": "retired"})
    data = realms.load(paths)
    data["realms"]["shop"]["state"] = "not-ready-yet"          # any state but retired must be covered
    monkeypatch.setattr(realms, "load", lambda p: data)
    assert service._realm_ids(paths) == {"shop": data["realms"]["shop"]["id"]}


def test_after_a_failed_switch_the_old_images_paused_realms_are_alerted(started, switching):
    """The new image migrated shop before it failed: on the old image shop is store_too_new."""
    from boxmunge.identity.image_switch import SwitchFailed
    _recorded(started, OLD)
    docker = FailingNew(image="ghcr.io/boxmunge/niobiumm@" + OLD)
    health = {"version": "0.1.0", "warnings": [], "realms": [{"realm": "shop", "realm_id": "rlm_shop",
                                                              "state": "store_too_new", "store_schema": None}]}
    seen = []
    with pytest.raises(SwitchFailed):
        service.start(started, docker=docker, prepare_host=lambda p: None,
                      backups_factory=lambda p: SwitchBackups(health), progress=seen.append)
    (alert,) = [e for e in switching if e[0] == "alert"]
    assert "identity restore shop --pre-upgrade" in alert[1][0]
    assert any("Sign-in for realm shop is paused" in line for line in seen)
