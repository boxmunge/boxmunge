"""Quiesce order; bring-up keeps failed projects on the maintenance page."""
from __future__ import annotations

import json

import pytest

from boxmunge.commands.health_state import MONITOR_STOPPED
from boxmunge.lifecycle import Block, BlockReason
from boxmunge.userns import bringup as bu
from boxmunge.userns.inventory import ContainerEntry, Inventory
from boxmunge.userns.journal import FORWARD, Journal


def _c(name, project, service="app", running=True):
    return ContainerEntry(name, name, project, service, "sha256:i", running, False, "", "", "",
                          "", [])


def _inv():
    return Inventory("overlay2", "", "/v", "29.9.0", projects=["good", "bad", "held"],
                     containers=[_c("boxmunge-caddy", "caddy"), _c("boxmunge-system", "system"),
                                 _c("good-app-1", "good"), _c("bad-app-1", "bad"),
                                 _c("idle", "good", "worker", running=False)])


def test_quiesce_stops_projects_system_then_caddy(monkeypatch) -> None:
    calls = []

    def run(cmd, capture=False, timeout=None):
        if cmd[:2] == ["docker", "ps"]:  # idle is stopped; bad-app-1 is gone already
            return type("R", (), {"stdout": "boxmunge-caddy\nboxmunge-system\ngood-app-1\n"})()
        calls.append(cmd[4:])
    monkeypatch.setattr(bu, "_run", run)
    assert bu.quiesce(_inv()) == ["good-app-1", "boxmunge-system", "boxmunge-caddy"]
    assert calls == [["good-app-1"], ["boxmunge-system"], ["boxmunge-caddy"]]


@pytest.fixture
def box(paths, monkeypatch):
    for p in ("good", "bad", "held"):
        paths.project_dir(p).mkdir(parents=True)
        paths.project_manifest(p).write_text(f"project: {p}\nhosts: [{p}.example.com]\n")
    events = []

    def run(cmd, capture=False, timeout=None):
        if cmd[:2] == ["docker", "ps"]:  # what the daemon now answering runs
            return type("R", (), {"stdout": "held-app-1\n" if "=held" in cmd[3] else ""})()
        if cmd[:2] == ["docker", "stop"]:
            events.append(("stopped", *cmd[4:]))
    monkeypatch.setattr(bu, "_run", run)
    monkeypatch.setattr(bu, "hold_pause_policies", lambda p, paths: events.append(("hold", p)))
    monkeypatch.setattr(bu, "compose_up_platform",
                        lambda d, f, stack, build: events.append(("platform", stack, build)))
    monkeypatch.setattr(bu, "connect", lambda paths: events.append(("connect",)))
    monkeypatch.setattr(bu, "caddy_reload", lambda *a: events.append(("reload",)))
    monkeypatch.setattr(bu, "load_manifest", lambda path: {"project": path.parent.name,
                                                           "hosts": [f"{path.parent.name}.x"]})
    monkeypatch.setattr(bu, "prepare_compose_override",
                        lambda paths, m, component: events.append(("overlay", m["project"])))
    held = Block(reason=BlockReason.PAUSED, detail={}, refuse_message="", skip_message="")
    monkeypatch.setattr(bu, "lifecycle_block", lambda p, paths: held if p == "held" else None)

    def up(paths, p, **kw):
        events.append(("up", p, tuple(kw["services"]), kw["record"]))
        if p == "bad":
            raise bu.DockerError("container exited")
    monkeypatch.setattr(bu, "compose_up_checked", up)
    monkeypatch.setattr(bu, "smoke_ok", lambda *a: True)
    monkeypatch.setattr(bu, "prepare_caddy_config",
                        lambda paths, m: events.append(("route", m["project"])))
    return events


def test_bring_up_routes_healthy_projects_and_keeps_failures_on_maintenance(paths, box) -> None:
    events = box
    j = Journal(FORWARD, "rebuilt", 1048576)
    saved = []
    results = bu.bring_up(paths, _inv(), j, lambda: saved.append(dict(j.items)),
                          component="userns-migrate")
    assert results["good"] == "up" and results["bad"] == "failed: container exited"
    assert results["held"] == "left paused" and ("overlay", "held") in events
    assert ("route", "good") in events and ("route", "bad") not in events
    assert events[:2] == [("platform", "system", False), ("connect",)]
    assert events.index(("platform", "caddy", False)) < events.index(("up", "good", ("app",),
                                                                      True))
    maintenance = paths.project_caddy_site("bad").read_text()
    assert "    rewrite * /index.html\n" in maintenance
    assert "    method @maintenance_body GET\n" in maintenance
    assert "    header Retry-After 3600\n" in maintenance
    assert "      status 503\n" in maintenance
    assert not paths.project_caddy_site("held").exists()  # pause's own page stays
    assert len(saved) == 3


def test_a_held_project_is_stopped_again_and_held_on_the_daemon_now_answering(
        paths, box) -> None:
    """After a rollback the old daemon has restarted every restart-policy
    container of its root, a paused project's included."""
    j = Journal(FORWARD, "rebuilt", 1048576)
    bu.bring_up(paths, _inv(), j, lambda: None, component="userns-rollback")
    assert [e for e in box if e[0] in ("hold", "stopped")] == [
        ("stopped", "held-app-1"), ("hold", "held")]


def test_a_held_project_whose_control_files_changed_is_still_stopped(
        paths, box, monkeypatch) -> None:
    monkeypatch.setattr(bu, "_changed_since_deploy",
                        lambda paths, projects, journal, prefix, component:
                        {"held": "compose.yml changed since its deploy"})
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-rollback")
    assert results["held"].startswith("failed: compose.yml changed")
    assert [e for e in box if e[0] in ("hold", "stopped")] == [
        ("stopped", "held-app-1"), ("hold", "held")]
    assert ("overlay", "held") not in box


def test_a_held_project_is_stopped_even_when_holding_its_policies_fails(
        paths, box, monkeypatch) -> None:
    def broken(p, paths):
        raise bu.QuarantineError("no record")
    monkeypatch.setattr(bu, "hold_pause_policies", broken)
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-rollback")
    assert results["held"] == "failed: no record"
    assert ("stopped", "held-app-1") in box


def test_a_held_project_is_stopped_even_when_its_overlay_cannot_be_rendered(
        paths, box, monkeypatch) -> None:
    def broken(paths, manifest, component):
        if manifest["project"] == "held":
            raise bu.ComposeError("cannot render")
    monkeypatch.setattr(bu, "prepare_compose_override", broken)
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-rollback")
    assert results["held"] == "failed: cannot render"
    assert ("stopped", "held-app-1") in box


@pytest.mark.parametrize("record", ["project_paused_state", "project_quarantine_state"])
def test_a_project_whose_record_cannot_be_read_is_stopped_not_held(
        paths, box, monkeypatch, tmp_path, record) -> None:
    from boxmunge.lifecycle import lifecycle_block
    monkeypatch.setattr(bu, "lifecycle_block", lifecycle_block)
    getattr(paths, record)("held").symlink_to(tmp_path / "gone.json")
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-rollback")
    assert results["held"].startswith("failed: ")
    assert [e for e in box if e[0] in ("hold", "stopped")] == [("stopped", "held-app-1")]


@pytest.mark.parametrize("record", ["project_paused_state", "project_quarantine_state"])
def test_an_unreadable_lifecycle_record_fails_that_project_only(
        paths, box, monkeypatch, tmp_path, record) -> None:
    """userns-finish and the rollback bring every project up after the
    daemon switch: a pause or quarantine record that cannot be read (here a
    dangling link) is that project's failure, journalled, never a raise
    that strands the rest of the migration."""
    from boxmunge.lifecycle import lifecycle_block
    monkeypatch.setattr(bu, "lifecycle_block", lifecycle_block)
    getattr(paths, record)("held").symlink_to(tmp_path / "gone.json")
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-finish")
    assert results["held"].startswith("failed: ") and "symlink" in results["held"]
    assert results["good"] == "up" and j.items["project:held"] == results["held"]
    assert not [e for e in box if e[0] in ("up", "overlay") and e[1] == "held"]


def test_a_resumed_bring_up_never_redoes_a_project_that_came_up(paths, box) -> None:
    events = box
    j = Journal(FORWARD, "rebuilt", 1048576, items={"project:good": "up"})
    bu.bring_up(paths, _inv(), j, lambda: None, component="userns-migrate")
    assert not [e for e in events if e[0] == "up" and e[1] == "good"]
    assert not paths.project_caddy_site("good").exists()  # its routes were left alone


def test_a_project_whose_smoke_fails_stays_behind_the_page(paths, box, monkeypatch) -> None:
    monkeypatch.setattr(bu, "smoke_ok", lambda p, *a: p != "good")
    j = Journal(FORWARD, "rebuilt", 1048576)
    assert bu.bring_up(paths, _inv(), j, lambda: None,
                       component="userns-migrate")["good"].startswith("failed: its smoke")
    assert "maintenance" in paths.project_caddy_site("good").read_text()


def test_a_missing_system_image_is_rebuilt(paths, box, monkeypatch) -> None:
    def missing(cmd, capture=False, timeout=None):
        raise bu.DockerError("No such image")
    monkeypatch.setattr(bu, "_run", missing)
    bu.bring_up(paths, _inv(), Journal(FORWARD, "rebuilt", 1048576), lambda: None,
                component="userns-migrate")
    assert box[0] == ("platform", "system", True)


def _monitor_stop(paths, project) -> None:
    paths.project_health_state(project).parent.mkdir(parents=True, exist_ok=True)
    paths.project_health_state(project).write_text(json.dumps(
        {"status": MONITOR_STOPPED, "stopped_at": "2026-10-19T00:00:00+00:00"}))


def test_a_project_the_health_monitor_stopped_stays_down(paths, box) -> None:
    """The monitor can stop a project while the box runs on before the switch; its
    stop marker stands until `recover`, so starting it would leave a running project
    marked stopped (nothing bumps last_started_at)."""
    _monitor_stop(paths, "good")
    results = bu.bring_up(paths, _inv(), Journal(FORWARD, "rebuilt", 1048576), lambda: None,
                          component="userns-migrate")
    assert results["good"] == "left stopped by the health monitor"
    assert not [e for e in box if e[0] == "up" and e[1] == "good"]
    assert ("overlay", "good") in box and ("route", "good") not in box
    assert not paths.project_caddy_site("good").exists()  # its own page stays


def _running(monkeypatch, running: dict[str, set[str]]) -> None:
    """The containers Docker reports now: project -> the services running."""
    def containers(project):
        return [type("C", (), {"service": svc, "running": True, "oneoff": False})()
                for svc in sorted(running.get(project, ()))]
    monkeypatch.setattr(bu.docker_containers, "project_containers", containers)


def _carried_on_inv():
    return Inventory("overlay2", "", "/v", "29.9.0", projects=["good", "bad", "held"],
                     containers=[_c("good-app-1", "good"), _c("good-worker-1", "good", "worker"),
                                 _c("bad-app-1", "bad")])


def test_an_abort_starts_only_the_services_that_are_not_running_now(
        paths, box, monkeypatch) -> None:
    _running(monkeypatch, {"good": {"app"}})
    results = bu.bring_up(paths, _carried_on_inv(), Journal(FORWARD, "started", 1048576),
                          lambda: None, component="userns-rollback", prefix="abort",
                          only_stopped=True)
    assert results["good"] == "up" and ("up", "good", ("worker",), True) in box


def test_an_abort_leaves_a_healthy_running_project_alone(paths, box, monkeypatch) -> None:
    """Putting it behind the maintenance page and running its smoke tests could strand
    a healthy project there when a smoke test fails."""
    _running(monkeypatch, {"good": {"app", "worker"}})
    smoked = []
    monkeypatch.setattr(bu, "smoke_ok", lambda p, *a: smoked.append(p) or False)
    results = bu.bring_up(paths, _carried_on_inv(), Journal(FORWARD, "started", 1048576),
                          lambda: None, component="userns-rollback", prefix="abort",
                          only_stopped=True)
    assert results["good"] == "already running"
    assert not [e for e in box if e[0] in ("up", "route") and e[1] == "good"]
    assert "good" not in smoked and not paths.project_caddy_site("good").exists()
    assert results["bad"] == "failed: container exited"  # a stopped one is still started


def test_an_abort_never_restarts_a_monitor_stopped_project(paths, box, monkeypatch) -> None:
    _running(monkeypatch, {})
    _monitor_stop(paths, "good")
    results = bu.bring_up(paths, _carried_on_inv(), Journal(FORWARD, "started", 1048576),
                          lambda: None, component="userns-rollback", prefix="abort",
                          only_stopped=True)
    assert results["good"] == "left stopped by the health monitor"
    assert not [e for e in box if e[0] == "up" and e[1] == "good"]


def test_a_rerun_migration_does_not_restart_a_project_stopped_since_the_first_attempt(
        paths, box) -> None:
    """with_running_from carries "was running" over from the earlier inventory, and
    the monitor's stop removed the containers since: the bring-up still holds it."""
    earlier = _carried_on_inv()
    fresh = Inventory("overlay2", "", "/v", "29.9.0", projects=["good", "bad", "held"],
                      containers=[_c("bad-app-1", "bad")])
    inv = fresh.with_running_from(earlier)
    assert [c.name for c in inv.containers if c.service and c.running] \
        == ["bad-app-1", "good-app-1", "good-worker-1"]
    _monitor_stop(paths, "good")
    results = bu.bring_up(paths, inv, Journal(FORWARD, "rebuilt", 1048576), lambda: None,
                          component="userns-migrate")
    assert results["good"] == "left stopped by the health monitor"
    assert not [e for e in box if e[0] == "up" and e[1] == "good"]


@pytest.mark.parametrize("failed_key", ["restart:good", "abort:good", "project:good"])
def test_an_abort_redoes_a_project_an_earlier_bring_up_left_failed(
        paths, box, monkeypatch, failed_key) -> None:
    """After an undone switch the restart puts the project behind the page; its
    containers may run while its smoke tests failed. All services running is not
    "healthy": the full bring-up gives it its routes back."""
    _running(monkeypatch, {"good": {"app", "worker"}})
    j = Journal(FORWARD, "started", 1048576, items={failed_key: "failed: its smoke tests failed"})
    results = bu.bring_up(paths, _carried_on_inv(), j, lambda: None,
                          component="userns-rollback", prefix="abort", only_stopped=True)
    assert results["good"] == "up" and ("route", "good") in box
    assert ("up", "good", ("app", "worker"), True) in box


def test_a_project_whose_files_changed_since_its_deploy_is_left_as_it_was(
        paths, box, monkeypatch) -> None:
    """D-02: nothing is regenerated from files a deploy did not record (no
    maintenance page, overlay or route from them); the project stays down,
    journalled failed, until a redeploy."""
    from boxmunge.compose_guard import ComposeRefused

    def check(paths, p, *, component):
        if p in ("good", "held"):
            raise ComposeRefused(f"control file manifest.yml changed ({p})")
    monkeypatch.setattr(bu, "check_kept_files", check)
    events = box
    j = Journal(FORWARD, "rebuilt", 1048576)
    results = bu.bring_up(paths, _inv(), j, lambda: None, component="userns-migrate")
    for p in ("good", "held"):
        assert results[p] == f"failed: control file manifest.yml changed ({p})"
        # Nothing is regenerated from the changed files; a held project is
        # still stopped, which needs none of them.
        assert not any(len(e) > 1 and e[1] == p and e[0] not in ("hold", "stopped")
                       for e in events), events
        assert not paths.project_caddy_site(p).exists()
    assert ("route", "bad") not in events and results["bad"] == "failed: container exited"


def test_once_caddy_runs_a_reserved_host_site_file_is_set_aside_before_the_first_reload(
        paths, box, monkeypatch, capsys) -> None:
    """Before Caddy starts there is no Caddy on the remapped daemon to read
    the files with: they are read by the one just started."""
    from boxmunge import caddy_site_guard
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com/* {\n}\n")

    def found(p):
        box.append(("checked",))
        return [("zz.conf", "/etc/caddy/sites/zz.conf serves auth.example.com")] \
            if (p.caddy_sites / "zz.conf").exists() else []
    monkeypatch.setattr(caddy_site_guard, "problems", found)
    reports = []
    monkeypatch.setattr(caddy_site_guard, "report", lambda p, level, text: reports.append((level, text)))
    bu.bring_up(paths, _inv(), Journal(FORWARD, "rebuilt", 1048576), lambda: None,
                component="userns-migrate")
    assert reports == [("error", reports[0][1])]          # one report through settle, alerted
    assert reports[0][1].startswith("After the migration started Caddy") and "zz.conf serves" in reports[0][1]
    started, checked = box.index(("platform", "caddy", False)), box.index(("checked",))
    assert started < checked < box.index(("reload",), checked)
    assert list(paths.caddy_sites.glob("zz.conf.refused-*")) and not (paths.caddy_sites / "zz.conf").exists()


def test_what_cannot_be_set_aside_is_reported_and_the_migration_goes_on(paths, box, monkeypatch, capsys) -> None:
    from boxmunge import caddy_site_guard
    reports = []
    monkeypatch.setattr(caddy_site_guard, "problems",
                        lambda p: [(None, "Caddy did not read the site files within 30s")])
    monkeypatch.setattr(caddy_site_guard, "report", lambda p, level, text: reports.append((level, text)))
    def refused(*a):
        raise bu.ReservedHostSites("Caddy was not reloaded: synthetic", [], "")
    monkeypatch.setattr(bu, "caddy_reload", refused)
    bu.bring_up(paths, _inv(), Journal(FORWARD, "rebuilt", 1048576), lambda: None,
                component="userns-migrate")
    assert ("platform", "caddy", False) in box
    assert reports[0] == ("warning", reports[0][1])          # the check could not run: a warning
    assert reports[0][1].startswith("After the migration started Caddy, the site files could not be checked")
    assert "its reload was refused" in reports[1][1]
