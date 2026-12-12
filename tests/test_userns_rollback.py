"""Rollback order: data back before the old daemon starts; soak volumes after."""
from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from boxmunge.compose import ComposeError
from boxmunge.system_container import SystemContainerError
from boxmunge.userns import inventory as inv_mod
from boxmunge.userns import bringup as bu
from boxmunge.userns import rollback as rb
from boxmunge.userns import switch as sw
from boxmunge.userns.inventory import ContainerEntry, Inventory, VolumeEntry
from boxmunge.userns.journal import FORWARD, ROLLBACK, Journal, load_journal, save_journal
from boxmunge.userns.preflight import Report
from tests.integration.userns.dockerd import FakeTimers

S = 1048576
_REFUSE_SOAK_EDIT = rb._refuse_soak_edit  # before the fixture stands it in
_LEFTOVERS = rb._leftovers
_PLATFORM = bu._platform


def _vol(name):
    return VolumeEntry(name, "local", {}, {"com.docker.compose.volume": name}, "/m", False, False,
                       True)


class _Daemon:
    def __init__(self, events):
        self.events = events

    def stop(self):
        self.events.append("daemon stop")

    def start(self):
        self.events.append("daemon start")


@pytest.fixture(autouse=True)
def flushes(monkeypatch):
    """The durability barrier, stood in for (it flushes real filesystems)."""
    monkeypatch.setattr(rb, "barrier", lambda paths, j, images_dir: None)


@pytest.fixture(autouse=True)
def no_mounts(monkeypatch):
    """No mount below the remapped root (a test host has no mountinfo)."""
    monkeypatch.setattr(sw, "mount_points_under", lambda root: [])


@pytest.fixture
def remapped(paths, monkeypatch, tmp_path):
    old_root = tmp_path / "docker"
    (old_root / "volumes" / "old_v").mkdir(parents=True)  # its _data left with the migration
    (old_root / "volumes" / "kept_v" / "_data").mkdir(parents=True)  # never moved
    new_root = old_root / f"{S}.{S}"
    new_root.mkdir()
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    finv = Inventory("overlayfs", "io.containerd.snapshotter.v1", str(old_root), "29.9.0",
                     projects=["shop"], volumes=[_vol("old_v"), _vol("kept_v")],
                     record_data=[str(uploads)])
    rinv = Inventory("overlay2", "", str(new_root), "29.9.0", projects=["shop"],
                     volumes=[_vol("old_v"), _vol("kept_v"), _vol("soak_v")])
    save_journal(paths, Journal(FORWARD, "applied", S, daemon_json='{"x": 1}',
                                prior_store={"driver": "overlayfs",
                                             "driver_type": "io.containerd.snapshotter.v1"},
                                inventory=finv.to_json(), timers={"t": True},
                                items={"caddyfile": "0644"}, caddyfile_mode=0o640,
                                applied_at="2026-10-16T00:00:00+00:00"))
    events: list[str] = []
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: {"shop"})
    monkeypatch.setattr(rb, "take_inventory", lambda p: rinv)
    monkeypatch.setattr(rb, "daemon_answers", lambda: True)
    monkeypatch.setattr(rb, "preflight", lambda *a, **kw: Report())
    monkeypatch.setattr(rb, "save_all", lambda *a, **kw: events.append("save-images"))
    monkeypatch.setattr(rb, "quiesce", lambda inv: events.append("quiesce"))
    monkeypatch.setattr(rb, "_remove_remapped_containers", lambda: events.append("rm containers"))
    monkeypatch.setattr(rb.uo, "remap_offset", lambda paths: S)
    monkeypatch.setattr(rb, "move", lambda src, dst, name: events.append(f"move {name}"))
    monkeypatch.setattr(rb, "shift_journalled", lambda j, tree, d, save, key, seed=None: events.append(
        f"unshift {tree.name if tree.name != '_data' else tree.parent.name}"))
    monkeypatch.setattr(rb, "set_caddyfile_mode", lambda p, mode: events.append(f"caddyfile {mode:o}"))
    monkeypatch.setattr(rb, "back_to_prior", lambda paths, text, s, daemon, owner=None: (
        events.append(f"daemon.json {text}"), daemon.stop(), daemon.start()))
    monkeypatch.setattr(rb, "_verify_prior_store", lambda j: events.append("prior store verified"))
    monkeypatch.setattr(rb, "recreate", lambda v: events.append(f"create {v.name}"))
    monkeypatch.setattr(rb, "load_all", lambda *a, **kw: events.append("load-images"))
    monkeypatch.setattr(rb, "_leftovers", lambda p, j, save: events.append("leftovers"))
    monkeypatch.setattr(rb, "bring_up", lambda *a, **kw: events.append("bring-up"))
    monkeypatch.setattr(rb, "remove_tars", lambda d: events.append("tars removed"))
    monkeypatch.setattr(rb, "notify", lambda *a, **kw: True)
    monkeypatch.setattr(rb, "_refuse_soak_edit", lambda j: None)
    monkeypatch.setattr(rb, "report_back", lambda paths, j, prefix, title, c: events.append(
        f"report {prefix}"))
    return events, new_root


def test_the_order_that_keeps_old_containers_safe(paths, remapped) -> None:
    events, new_root = remapped
    timers = FakeTimers()
    rb.rollback(paths, daemon=_Daemon(events), timers=timers)
    start = events.index("daemon start")
    assert events.index("quiesce") < events.index("rm containers") < events.index("daemon stop")
    for before in ("quiesce", "daemon stop", "move old_v", "unshift old_v", "unshift uploads",
                   "caddyfile 640", 'daemon.json {"x": 1}'):
        assert events.index(before) < start, before
    for after in ("prior store verified", "create soak_v", "move soak_v", "unshift soak_v",
                  "load-images", "leftovers", "bring-up", "tars removed"):
        assert events.index(after) > start, after
    assert "move kept_v" not in events and "unshift kept_v" not in events
    assert not new_root.exists()
    j = load_journal(paths)
    assert j.phase == "rolled-back" and j.items["rb-volume:kept_v"] == "stayed"
    assert timers.calls[-1][0] == "restore"


@pytest.fixture
def restart_box(paths, remapped, monkeypatch):
    """Real bring-up selection, with the daemon and compose execution stood in.
    The remapped daemon has no running project from the forward inventory."""
    def container(project, service, running=True):
        name = f"{project}-{service}-1"
        return ContainerEntry(name, name, project, service, "sha256:i", running,
                              False, "", "", "", "")

    j = load_journal(paths)
    inv = Inventory.from_json(j.inventory)
    inv.projects += ["idle"]
    inv.containers = [container("shop", "web"), container("shop", "db"),
                      container("shop", "worker", False), container("idle", "web", False),
                      container("caddy", "caddy"), container("system", "system")]
    j.inventory = inv.to_json()
    save_journal(paths, j)
    fresh = rb.take_inventory(paths)
    fresh.projects += ["soak"]
    fresh.containers = [replace(c, id=f"remapped-{c.id}", running=False)
                        for c in inv.containers]
    # A service started later must not become a rollback restart target.
    fresh.containers += [container("shop", "later"), container("soak", "web")]
    for project in inv.projects + ["soak"]:
        paths.project_dir(project).mkdir(parents=True, exist_ok=True)
        paths.project_manifest(project).write_text(
            f"project: {project}\nhosts: [{project}.example.com]\n")
    live, starts = [], []
    faults = {"mode": None}

    def platform(paths, behind_page, journal, prefix):
        live[:] = [c for c in live if c.compose_project not in {"caddy", "system"}]
        live.extend(c for c in inv.containers if c.compose_project in {"caddy", "system"})
        for name in behind_page:
            if journal.items.get(f"{prefix}:{name}") != "up":
                bu._maintenance(paths, name)

    def project(paths, name, services, component):
        starts.append((name, list(services)))
        if faults["mode"] == "error" and name == "shop":
            raise bu.BringUpError("db failed to start")
        for service in services:
            # Container IDs and names change across a recreation: verify labels.
            live.append(replace(container(name, service), id=f"restored-{name}-{service}",
                                name=f"custom-{name}-{service}",
                                running=not (service == "db" and faults["mode"] == "exited")))
        if faults["mode"] == "smoke" and name == "shop":
            raise bu.BringUpError("its smoke tests failed")

    monkeypatch.setattr(rb, "bring_up", bu.bring_up)
    monkeypatch.setattr(rb, "take_containers", lambda paths: list(live))
    monkeypatch.setattr(bu, "_platform", platform)
    monkeypatch.setattr(bu, "_project", project)
    # Exercise the real held-state and kept-files selection in every restart test.
    monkeypatch.setattr(bu, "check_kept_files", lambda *a, **kw: None)
    monkeypatch.setattr(bu, "_stop_running", lambda project: live.__setitem__(
        slice(None), [c for c in live if c.compose_project != project]))
    monkeypatch.setattr(bu, "_hold_policies", lambda *a: None)
    monkeypatch.setattr(bu, "prepare_compose_override", lambda *a, **kw: None)
    monkeypatch.setattr(bu.docker_containers, "project_containers", lambda project: [
        SimpleNamespace(service=c.service, running=c.running, oneoff=False)
        for c in live if c.compose_project == project])
    monkeypatch.setattr(rb, "ensure_prior", lambda *a: j.daemon_json)
    return live, starts, faults


@pytest.mark.parametrize("phase", ["switched", "rebuilt", "applied"])
@pytest.mark.parametrize("later_running", [False, True])
def test_rollback_restarts_only_forward_services_when_the_rebuild_started_nothing(
        paths, remapped, restart_box, monkeypatch, phase, later_running):
    _, starts, _ = restart_box
    for c in rb.take_inventory(paths).containers:
        c.running = c.running and later_running
    pulls = []
    monkeypatch.setattr(rb, "pull_approved", lambda paths, targets, *a, **kw: pulls.append(targets))
    j = load_journal(paths)
    j.phase = phase
    save_journal(paths, j)
    result = rb.rollback(paths, daemon=_Daemon(remapped[0]), timers=FakeTimers())
    assert result.phase == "rolled-back"
    assert starts == [("shop", ["db", "web"]), ("idle", [])]
    assert pulls == [{"shop": ["db", "web"], "idle": []}]
    assert "soak" not in {p for p, _ in starts}
    assert "report rb-project" in remapped[0]


@pytest.mark.parametrize("source, expected", [
    ("running", ["soak"]), ("registry", ["registered"]),
    ("both", ["registered", "soak"]), ("service", ["shop"]), ("none", []),
])
def test_successful_rollback_reports_projects_it_did_not_restart(
        paths, remapped, restart_box, monkeypatch, capsys, source, expected):
    from boxmunge.commands import userns_cmd
    from boxmunge.userns import daemon_ctl

    fresh = rb.take_inventory(paths)
    for c in fresh.containers:
        c.running = ((source in {"running", "both"} and c.compose_project == "soak")
                     or (source == "service" and c.service == "later"))
    registered = {"shop"} | ({"registered"} if source in {"registry", "both"} else set())
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: registered)
    monkeypatch.setattr(daemon_ctl, "SystemdDaemon", lambda: _Daemon(remapped[0]))
    monkeypatch.setattr(daemon_ctl, "SystemdTimers", FakeTimers)
    monkeypatch.setattr(userns_cmd, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(userns_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(userns_cmd, "require_upgrade_lock_held", lambda paths: None)
    paths.logs.mkdir(parents=True, exist_ok=True)

    # The CLI returns normally (exit 0) after verifying the forward services.
    assert userns_cmd.cmd_userns(["rollback"]) is None
    out = capsys.readouterr()
    assert "Rolled back to the prior store." in out.out
    assert load_journal(paths).phase == "rolled-back"
    notices = [line for line in out.out.splitlines() if line.startswith("Not started (")]
    records = ([json.loads(line) for line in paths.log_file.read_text().splitlines()]
               if paths.log_file.exists() else [])
    logged = [r for r in records if r["msg"].startswith("Not started (")]
    if expected:
        notice = (f"Not started (deployed after the migration began): {', '.join(expected)}. "
                  "Their data is restored. Start each with: "
                  + "; ".join(f"prod-deploy {name} --redeploy" for name in expected))
        assert notices == [notice]
        assert [r["msg"] for r in logged] == [notice]
        assert logged[0]["component"] == "userns-rollback"
        assert restart_box[1] == [("shop", ["db", "web"]), ("idle", [])]
    else:
        assert not notices and not logged
        assert "Not started (" not in out.err


@pytest.mark.parametrize("held, reason", [
    (None, None), ("paused", "paused"), ("quarantined", "quarantined"),
    ("monitor", "stopped by the health monitor"),
])
def test_late_deployed_project_gets_redeploy_advice_only_when_not_held(
        paths, remapped, restart_box, rollback_cli, capsys, held, reason):
    from boxmunge.commands.health_state import MONITOR_STOPPED

    for c in rb.take_inventory(paths).containers:
        c.running = c.compose_project == "soak"
    if held:
        record = {"paused": paths.project_paused_state,
                  "monitor": paths.project_health_state,
                  "quarantined": paths.project_quarantine_state}[held]("soak")
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text(json.dumps({"status": MONITOR_STOPPED} if held == "monitor" else {}))
    paths.logs.mkdir(parents=True, exist_ok=True)
    run, _ = rollback_cli
    assert run() is None
    out = capsys.readouterr()
    records = [json.loads(line) for line in paths.log_file.read_text().splitlines()]
    if held:
        notice = f"left down: soak ({reason})"
        assert notice in out.out
        assert notice in [r["msg"] for r in records]
        assert "prod-deploy soak" not in out.out + out.err
        assert "Not started (" not in out.out
    else:
        assert "Not started (deployed after the migration began): soak." in out.out
        assert "Start each with: prod-deploy soak --redeploy" in out.out
    assert not any(p == "soak" for p, _ in restart_box[1])


def test_unregistered_running_stack_name_does_not_break_the_late_notice(
        paths, remapped, restart_box, rollback_cli, capsys, monkeypatch):
    inv = rb.take_inventory(paths)
    odd = next(c for c in inv.containers if c.compose_project == "soak")
    odd.compose_project = "Hand_Run.Stack"
    odd.running = True
    monkeypatch.setattr(rb, "take_inventory", lambda p, *a, **k: inv)
    run, _ = rollback_cli
    assert run() is None
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    assert "left down: Hand_Run.Stack (a compose stack that is no boxmunge project" in out.out


@pytest.mark.parametrize("window", ["quiesced", "mid-switch"])
def test_abort_still_restarts_the_forward_services(paths, remapped, restart_box,
                                                  monkeypatch, window):
    from boxmunge.userns.daemon_config import merged_daemon_json

    _, starts, _ = restart_box
    j = load_journal(paths)
    j.phase = "quiesced"
    save_journal(paths, j)
    config = [j.daemon_json if window == "quiesced" else
              merged_daemon_json(j.daemon_json.encode()).decode()]
    monkeypatch.setattr(rb, "ensure_prior", sw.ensure_prior)
    monkeypatch.setattr(sw, "read_daemon_json", lambda: config[0])
    monkeypatch.setattr(sw, "write_daemon_json", lambda text, owner=None: config.__setitem__(0, text))
    monkeypatch.setattr(sw, "daemon_answers", lambda: True)
    monkeypatch.setattr(sw.uo, "recorded_offset", lambda paths: None)
    monkeypatch.setattr(sw.uo, "remove_offset_record", lambda paths, offset: None)
    assert rb.rollback(paths, daemon=_Daemon(remapped[0]), timers=FakeTimers()).phase == "rolled-back"
    assert config == [j.daemon_json]
    assert ("daemon stop" in remapped[0]) == (window == "mid-switch")
    assert starts == [("shop", ["db", "web"]), ("idle", [])]
    assert "quiesce" not in remapped[0]


@pytest.mark.parametrize("phase", ["quiesced", "switched", "rebuilt"])
def test_rollback_command_fails_loudly_and_can_resume_a_failed_service(
        paths, remapped, restart_box, monkeypatch, capsys, phase):
    from boxmunge.commands import userns_cmd
    from boxmunge.userns import daemon_ctl
    from boxmunge.userns.marker import set_marker

    _, starts, faults = restart_box
    faults["mode"] = "exited"
    j = load_journal(paths)
    j.phase = phase
    save_journal(paths, j)
    set_marker(paths, "userns-migrate (to resume) or userns-rollback")
    timers = FakeTimers()
    monkeypatch.setattr(daemon_ctl, "SystemdDaemon", lambda: _Daemon(remapped[0]))
    monkeypatch.setattr(daemon_ctl, "SystemdTimers", lambda: timers)
    monkeypatch.setattr(userns_cmd, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(userns_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(userns_cmd, "require_upgrade_lock_held", lambda paths: None)
    with pytest.raises(SystemExit) as error:
        userns_cmd.cmd_userns(["rollback"])
    assert error.value.code == 1
    out = capsys.readouterr()
    assert "Rolled back to the prior store" not in out.out
    assert "shop" in out.err and "db" in out.err
    assert "docker logs custom-shop-db" in out.err
    assert "sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback" in out.err
    failed = load_journal(paths)
    assert failed.phase == ("quiesced" if phase == "quiesced" else "rb-rebuilt")
    assert failed.failed and failed.items[f"{'abort' if phase == 'quiesced' else 'rb-project'}:shop"].startswith("failed")
    assert rb.migration_in_progress(paths) is not None
    assert not any(call[0] == "restore" for call in timers.calls)
    faults["mode"] = None
    assert rb.rollback(paths, daemon=_Daemon(remapped[0]), timers=timers).phase == "rolled-back"
    assert len([p for p, _ in starts if p == "shop"]) == 2
    assert rb.migration_in_progress(paths) is None


@pytest.fixture
def rollback_cli(paths, remapped, monkeypatch):
    from boxmunge.commands import userns_cmd
    from boxmunge.userns import daemon_ctl

    timers = FakeTimers()
    monkeypatch.setattr(daemon_ctl, "SystemdDaemon", lambda: _Daemon(remapped[0]))
    monkeypatch.setattr(daemon_ctl, "SystemdTimers", lambda: timers)
    monkeypatch.setattr(userns_cmd, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(userns_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(userns_cmd, "require_upgrade_lock_held", lambda paths: None)
    rb.set_marker(paths, "userns-migrate (to resume) or userns-rollback")
    return lambda: userns_cmd.cmd_userns(["rollback"]), timers


@pytest.mark.parametrize("phase", ["quiesced", "applied"])
@pytest.mark.parametrize("running_before", [False, True])
@pytest.mark.parametrize("held, reason", [
    ("paused", "paused"), ("monitor", "stopped by the health monitor"),
    ("quarantined", "quarantined"), ("deleted", "no manifest; deleted during the soak"),
])
def test_rollback_completes_without_verifying_projects_intentionally_left_down(
        paths, remapped, restart_box, rollback_cli, capsys, phase, running_before, held, reason):
    from boxmunge.commands.health_state import MONITOR_STOPPED

    live, starts, _ = restart_box
    # No later project in this case: shop must get only its left-down notice.
    for c in rb.take_inventory(paths).containers:
        c.running = False
    if held == "deleted":
        paths.project_manifest("shop").unlink()
    else:
        record = {"paused": paths.project_paused_state,
                  "monitor": paths.project_health_state,
                  "quarantined": paths.project_quarantine_state}[held]("shop")
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text(json.dumps({"status": MONITOR_STOPPED} if held == "monitor" else {}))
    j = load_journal(paths)
    j.phase = phase
    if not running_before:
        for c in j.inventory["containers"]:
            if c["compose_project"] == "shop":
                c["running"] = False
    save_journal(paths, j)
    run, timers = rollback_cli
    assert run() is None  # exit 0, even though shop's recorded services stay down
    out = capsys.readouterr()
    assert f"left down: shop ({reason})" in out.out
    assert "Not started (" not in out.out
    assert "prod-deploy shop" not in out.out + out.err
    assert "Rolled back to the prior store." in out.out
    assert not any(p == "shop" for p, _ in starts)
    assert not any(c.running and c.compose_project == "shop" for c in live)
    done = load_journal(paths)
    assert done.direction == ROLLBACK and done.phase == "rolled-back" and done.failed is None
    assert rb.migration_in_progress(paths) is None
    assert timers.calls[-1] == ("restore", '{"t": true}')
    if held != "deleted":
        assert done.items[f"{'abort' if phase == 'quiesced' else 'rb-project'}:shop"] == f"left {reason}"


@pytest.mark.parametrize("phase", ["quiesced", "applied"])
@pytest.mark.parametrize("fault", ["error", "smoke", "refused", "unreadable"])
def test_project_failure_completes_rollback_but_exits_nonzero_with_remedy(
        paths, remapped, restart_box, rollback_cli, monkeypatch, capsys, phase, fault):
    _, starts, faults = restart_box
    faults["mode"] = fault
    if fault == "refused":
        def check(paths, project, *, component):
            if project == "shop":
                raise bu.ComposeRefused("control file manifest.yml changed since deploy")
        monkeypatch.setattr(bu, "check_kept_files", check)
    elif fault == "unreadable":
        paths.project_paused_state("shop").parent.mkdir(parents=True, exist_ok=True)
        paths.project_paused_state("shop").write_text("not json")
    j = load_journal(paths)
    j.phase = phase
    save_journal(paths, j)
    run, timers = rollback_cli
    reports = []
    from boxmunge.userns import steps
    monkeypatch.setattr(rb, "report_back", steps.report_back)
    monkeypatch.setattr(steps, "crowdsec_tails_caddy", lambda: None)
    monkeypatch.setattr(steps, "notify", lambda p, title, body, **kw: reports.append(body))
    with pytest.raises(SystemExit) as error:
        run()
    assert error.value.code == 4
    out = capsys.readouterr()
    summary = "Rolled back to the prior store; 1 project(s) did not come back: shop"
    assert out.err.splitlines()[0] == summary
    assert all("shop" not in line for line in out.out.splitlines()
               if line.startswith("Not started ("))
    assert "left down: shop (failed:" in out.out
    assert "FAILED shop:" in out.err and "prod-deploy shop --redeploy" in out.err
    assert "boxmunge logs shop" in out.err
    assert "userns-rollback" not in out.err
    done = load_journal(paths)
    assert done.phase == "rolled-back" and done.direction == ROLLBACK and done.failed is None
    assert rb.migration_in_progress(paths) is None
    assert timers.calls[-1] == ("restore", '{"t": true}')
    prefix = "abort" if phase == "quiesced" else "rb-project"
    assert done.items[f"{prefix}:shop"].startswith("failed:")
    assert "shop: failed:" in reports[0]
    if fault in ("error", "smoke"):
        assert "status 503" in paths.project_caddy_site("shop").read_text()
        assert ("shop", ["db", "web"]) in starts
    else:
        assert not any(p == "shop" for p, _ in starts)
    if fault == "smoke":
        assert "smoke tests failed" in out.err
    # Repeating recovery reports the saved failures, without retrying starts,
    # changing the journal, restoring timers again, or repeating notifications.
    journal_before = (paths.userns_journal.read_bytes(), paths.userns_journal.stat().st_mtime_ns)
    events_before = list(remapped[0]), list(timers.calls), list(starts), list(reports)
    with pytest.raises(SystemExit) as retry:
        run()
    assert retry.value.code == 4
    repeated = capsys.readouterr()
    assert repeated.err.splitlines()[0] == summary
    assert repeated.err == out.err
    assert (paths.userns_journal.read_bytes(), paths.userns_journal.stat().st_mtime_ns) == journal_before
    assert (remapped[0], timers.calls, starts, reports) == events_before
    assert rb.migration_in_progress(paths) is None


@pytest.mark.parametrize("phase", ["quiesced", "applied"])
@pytest.mark.parametrize("missing", ["system", "caddy"])
@pytest.mark.parametrize("error_type", [bu.DockerError, ComposeError, OSError])
def test_platform_compose_failure_has_recovery_hint_and_can_resume(
        paths, remapped, restart_box, rollback_cli, monkeypatch, capsys,
        phase, missing, error_type):
    platform = bu._platform
    monkeypatch.setattr(bu, "_platform", _PLATFORM)
    monkeypatch.setattr(bu, "_run", lambda *a, **kw: None)
    monkeypatch.setattr(bu, "connect", lambda paths: None)
    monkeypatch.setattr(bu, "caddy_reload", lambda *a: None)

    def compose(directory, files, stack, *, build):
        if stack == missing:
            raise error_type("failed to bind host port 0.0.0.0:443: address already in use")

    monkeypatch.setattr(bu, "compose_up_platform", compose)
    j = load_journal(paths)
    j.phase = phase
    save_journal(paths, j)
    run, timers = rollback_cli
    with pytest.raises(SystemExit) as error:
        run()
    assert error.value.code == 1
    out = capsys.readouterr()
    assert f"{missing}: failed:" in out.err
    assert "address already in use" in out.err
    assert f"docker logs {missing}-{missing}-1" in out.err
    assert ("Fix the cause of the startup error (a port already in use is the usual one)"
            in out.err)
    assert out.err.rstrip().endswith(
        "Then re-run: sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback")
    assert "Rolled back to the prior store" not in out.out + out.err
    assert rb.migration_in_progress(paths) is not None
    failed = load_journal(paths)
    assert failed.phase == ("quiesced" if phase == "quiesced" else "rb-rebuilt")
    assert missing in failed.failed and "address already in use" in failed.failed
    assert not any(call[0] == "restore" for call in timers.calls)
    monkeypatch.setattr(bu, "_platform", platform)
    assert run() is None
    assert load_journal(paths).phase == "rolled-back"
    assert rb.migration_in_progress(paths) is None


@pytest.mark.parametrize("phase", ["quiesced", "applied"])
@pytest.mark.parametrize("missing", ["system", "caddy"])
def test_a_recorded_platform_service_must_also_be_running(
        paths, remapped, restart_box, rollback_cli, monkeypatch, capsys, phase, missing):
    live, _, _ = restart_box
    platform = bu._platform
    j = load_journal(paths)
    j.phase = phase
    save_journal(paths, j)

    def missing_platform(*args):
        platform(*args)
        live[:] = [c for c in live if c.compose_project != missing]

    monkeypatch.setattr(bu, "_platform", missing_platform)
    run, timers = rollback_cli
    with pytest.raises(SystemExit) as error:
        run()
    assert error.value.code == 1
    out = capsys.readouterr()
    assert f"{missing}: failed: services not running: {missing}" in out.err
    assert "Rolled back to the prior store." not in out.out
    assert rb.migration_in_progress(paths) is not None
    assert load_journal(paths).phase == ("quiesced" if phase == "quiesced" else "rb-rebuilt")
    assert not any(call[0] == "restore" for call in timers.calls)
    monkeypatch.setattr(bu, "_platform", platform)
    assert run() is None
    assert load_journal(paths).phase == "rolled-back"
    assert rb.migration_in_progress(paths) is None


@pytest.mark.parametrize("direction, phase", [(FORWARD, "quiesced"), (FORWARD, "switched"),
                                              (FORWARD, "rebuilt"), (ROLLBACK, "rb-rebuilt")])
@pytest.mark.parametrize("inventory", [{}, {"projects": ["shop"]}])
def test_old_journal_without_forward_inventory_refuses_before_touching_the_daemon(
        paths, monkeypatch, direction, phase, inventory):
    save_journal(paths, Journal(direction, phase, S, inventory=inventory))
    monkeypatch.setattr(rb, "take_inventory", lambda *a: pytest.fail("guessed from daemon"))
    monkeypatch.setattr(rb, "ensure_prior", lambda *a: pytest.fail("changed daemon"))
    timers = FakeTimers()
    with pytest.raises(rb.MigrationError, match="no forward inventory.*running before quiesce"):
        rb.rollback(paths, daemon=_Daemon([]), timers=timers)
    assert timers.calls == [] and load_journal(paths).phase == phase


def test_each_rollback_phase_is_flushed_before_the_journal_records_it(
        paths, remapped, monkeypatch) -> None:
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(rb, "barrier", lambda p, j, d: events.append(("flush", j.phase)))
    real = rb.save_journal
    monkeypatch.setattr(rb, "save_journal", lambda p, j: (events.append(("save", j.phase)),
                                                          real(p, j)))
    rb.rollback(paths, daemon=_Daemon([]), timers=FakeTimers())
    for phase in ("rb-quiesced", "rb-restored", "rb-switched", "rb-rebuilt", "rolled-back"):
        at = events.index(("save", phase))
        assert events[at - 1] == ("flush", phase), (phase, events)


def test_a_flush_that_fails_leaves_the_rollback_where_the_disk_is(paths, remapped,
                                                                  monkeypatch) -> None:
    def barrier(p, j, d):
        if j.phase == "rb-switched":
            raise rb.NotDurable("cannot flush the filesystem holding /var/lib/docker: EIO")
    monkeypatch.setattr(rb, "barrier", barrier)
    with pytest.raises(rb.NotDurable, match="EIO"):
        rb.rollback(paths, daemon=_Daemon([]), timers=FakeTimers())
    assert load_journal(paths).phase == "rb-restored"


def test_resume_after_a_crash_mid_restore(paths, remapped, monkeypatch) -> None:
    events, _ = remapped
    calls = {"n": 0}

    def crash_once(j, tree, d, save, key, seed=None):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("power cut")
        events.append(f"unshift {tree.name}")
    monkeypatch.setattr(rb, "shift_journalled", crash_once)
    with pytest.raises(RuntimeError, match="power cut"):
        rb.rollback(paths, daemon=_Daemon(events), timers=FakeTimers())
    j = load_journal(paths)
    assert j.phase == "rb-quiesced" and j.failed.endswith("power cut")
    events.clear()
    rb.rollback(paths, daemon=_Daemon(events), timers=FakeTimers())
    assert "quiesce" not in events and "move old_v" not in events  # done before the crash
    assert events[0] == "daemon stop"  # a reboot may have started the remapped daemon
    assert load_journal(paths).phase == "rolled-back"


def test_a_migration_stopped_before_the_switch_is_aborted(paths, monkeypatch, tmp_path) -> None:
    calls = []
    save_journal(paths, Journal(FORWARD, "quiesced", S, daemon_json=None, timers={"t": True},
                                inventory=Inventory("overlay2", "", str(tmp_path), "29").to_json()))
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: set())
    monkeypatch.setattr(rb, "ensure_prior", lambda *a: calls.append("ensure-prior"))  # -> None
    monkeypatch.setattr(rb, "bring_up", lambda *a, **kw: calls.append(kw["prefix"]))
    monkeypatch.setattr(rb, "remove_tars", lambda d: calls.append("tars"))
    timers = FakeTimers()
    rb.rollback(paths, daemon=_Daemon([]), timers=timers)
    assert calls == ["ensure-prior", "abort", "tars"] and load_journal(paths).phase == "rolled-back"
    assert timers.calls == [("restore", '{"t": true}')]


def test_an_abort_from_started_still_brings_up_what_is_not_running(paths, monkeypatch,
                                                                  tmp_path) -> None:
    """An undone switch journals `started`, but a project whose restart failed during
    the undo is still down: the abort starts every project that should be running."""
    save_journal(paths, Journal(FORWARD, "started", S,
                                inventory=Inventory("overlay2", "", str(tmp_path), "29").to_json()))
    calls = []
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: set())
    monkeypatch.setattr(rb, "ensure_prior", lambda *a: None)
    monkeypatch.setattr(rb, "bring_up", lambda *a, **kw: calls.append(
        (kw["prefix"], kw["only_stopped"])))
    monkeypatch.setattr(rb, "remove_tars", lambda d: None)
    assert rb.rollback(paths, daemon=_Daemon([]), timers=FakeTimers()).phase == "rolled-back"
    # The box ran on since the inventory: only what is not running now is started.
    assert calls == [("abort", True)]


def _alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(rb, "notify", lambda p, title, body, **kw: sent.append(
        (title, body, kw["priority"])) or True)
    return sent


def test_timers_are_disabled_only_after_the_image_save_and_the_marker(paths, remapped,
                                                                      monkeypatch) -> None:
    """stop_all is a persistent `disable --now`: before the marker says why, a kill
    during the (long) image save would leave the box running with no timers."""
    events, _ = remapped

    class Timers(FakeTimers):
        def stop_all(self):
            events.append(f"timers stopped, marker {rb.migration_in_progress(paths)}")

    rb.rollback(paths, daemon=_Daemon(events), timers=Timers())
    assert events.index("save-images") < events.index(
        "timers stopped, marker userns-rollback") < events.index("quiesce")


def test_a_failed_image_save_leaves_the_timers_and_sets_no_marker(paths, remapped,
                                                                  monkeypatch) -> None:
    events, _ = remapped
    sent = _alerts(monkeypatch)

    def fail(*a, **kw):
        raise rb.MigrationError("no space left")
    monkeypatch.setattr(rb, "save_all", fail)
    timers = FakeTimers()
    with pytest.raises(rb.MigrationError, match="no space left"):
        rb.rollback(paths, daemon=_Daemon(events), timers=timers)
    assert timers.calls == [] and rb.migration_in_progress(paths) is None
    assert load_journal(paths).failed.endswith("no space left")
    (title, body, priority), = sent
    assert title == "userns rollback stopped" and priority == 1
    assert "marker is set" not in body and "re-run userns-rollback" in body


def _abort_box(paths, monkeypatch, tmp_path):
    from boxmunge.userns.marker import set_marker
    save_journal(paths, Journal(FORWARD, "quiesced", S, timers={"t": True},
                                inventory=Inventory("overlay2", "", str(tmp_path), "29").to_json()))
    set_marker(paths, "userns-migrate (to resume) or userns-rollback")
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: set())
    monkeypatch.setattr(rb, "ensure_prior", lambda *a: None)
    monkeypatch.setattr(rb, "remove_tars", lambda d: None)
    return _alerts(monkeypatch)


def _bring_up_fails(error):
    def fail(*a, **kw):
        raise error
    return fail


@pytest.mark.parametrize("where, error", [
    ("ensure_prior", rb.MigrationError("dockerd would not start")),
    ("bring_up", SystemContainerError("the system container is down")),
    ("compose_up_platform", ComposeError("caddy would not start")),
])
def test_an_abort_that_fails_is_journalled_and_alerted(paths, monkeypatch, tmp_path, where,
                                                       error) -> None:
    sent = _abort_box(paths, monkeypatch, tmp_path)
    if where == "compose_up_platform":  # the real bring-up, whose platform step fails
        from boxmunge.userns import bringup
        monkeypatch.setattr(bringup, "_run", lambda *a, **kw: None)
        monkeypatch.setattr(bringup, "compose_up_platform", _bring_up_fails(error))
    else:
        monkeypatch.setattr(rb, where, _bring_up_fails(error))
    timers = FakeTimers()
    expected = rb.MigrationError if where == "compose_up_platform" else type(error)
    with pytest.raises(expected, match=str(error)) as raised:
        rb.rollback(paths, daemon=_Daemon([]), timers=timers)
    j = load_journal(paths)
    assert j.phase == "quiesced" and j.failed == f"quiesced: {raised.value}"
    assert timers.calls == [] and rb.migration_in_progress(paths) is not None
    (title, body, priority), = sent
    assert title == "userns rollback stopped" and priority == 1 and str(error) in body
    assert "marker is set" in body and "timers stay stopped" in body
    assert "re-run userns-rollback" in body


@pytest.mark.parametrize("journal, match", [
    (None, "no userns migration"),
    (Journal(FORWARD, "committed", S), "committed"),
    (Journal(FORWARD, "applied", S, items={"commit-before": "10"}), "finish it: userns-commit"),
])
def test_refusals(paths, journal, match) -> None:
    if journal is not None:
        save_journal(paths, journal)
    with pytest.raises(rb.MigrationError, match=match):
        rb.rollback(paths, daemon=_Daemon([]), timers=FakeTimers())


def test_where_each_volume_goes_back(tmp_path) -> None:
    (tmp_path / "volumes" / "moved").mkdir(parents=True)
    (tmp_path / "volumes" / "kept" / "_data").mkdir(parents=True)
    assert [rb._where(tmp_path, n) for n in ("moved", "kept", "new")] == ["old", "stayed", "soak"]


def test_a_rollback_on_another_daemon_than_the_journalled_one_is_refused(paths, remapped,
                                                                       monkeypatch) -> None:
    events, _ = remapped
    monkeypatch.setattr(rb.uo, "remap_offset", lambda paths: 0)
    with pytest.raises(rb.MigrationError, match="not remapped at offset"):
        rb.rollback(paths, daemon=_Daemon(events), timers=FakeTimers())
    assert "quiesce" not in events


def test_the_rollback_scans_the_forward_binds_too(paths, remapped, monkeypatch) -> None:
    seen = {}
    monkeypatch.setattr(rb, "preflight", lambda *a, **kw: seen.update(kw) or Report())
    rb.rollback(paths, daemon=_Daemon(remapped[0]), timers=FakeTimers())
    assert seen["extra_binds"] and seen["extra_binds"][0].endswith("uploads")


def test_a_daemon_json_changed_during_the_soak_stops_the_rollback(paths, remapped,
                                                                monkeypatch) -> None:
    from boxmunge.userns.daemon_config import merged_daemon_json
    j = load_journal(paths)
    (rb.uo.ETC / "docker").mkdir(exist_ok=True)
    (rb.uo.ETC / "docker" / "daemon.json").write_bytes(merged_daemon_json(j.daemon_json.encode()))
    _REFUSE_SOAK_EDIT(j)  # the migration's own file: fine
    (rb.uo.ETC / "docker" / "daemon.json").write_text('{"debug": true}')
    with pytest.raises(rb.MigrationError, match="would drop that change"):
        _REFUSE_SOAK_EDIT(j)


def test_the_original_daemon_json_comes_back_with_its_mode(monkeypatch) -> None:
    from boxmunge.userns import switch as sw
    written = []
    monkeypatch.setattr(sw, "atomic_write_bytes", lambda path, data, mode, owner:
                        written.append((mode, owner)))
    (sw.uo.ETC / "docker").mkdir(exist_ok=True)
    sw.write_daemon_json("{}", [0o600, 0, 0])
    sw.write_daemon_json("{}")
    assert written[0] == (0o600, (0, 0)) and written[1][0] == 0o644


def test_the_box_running_again_is_reported(paths, monkeypatch) -> None:
    from boxmunge.userns import steps
    sent = []
    monkeypatch.setattr(steps, "notify", lambda p, title, body, **kw: sent.append((title, body)))
    monkeypatch.setattr(steps, "crowdsec_tails_caddy", lambda: None)
    j = Journal(ROLLBACK, "rolled-back", S, items={"rb-project:a": "up",
                                                  "rb-project:b": "failed: smoke"})
    steps.report_back(paths, j, "rb-project", "userns migration rolled back", "userns-rollback")
    assert sent == [("userns migration rolled back; 1 project(s) did not come back",
                     "a: up\nb: failed: smoke")]


def test_files_left_with_unmapped_owners_are_in_the_rollback_alert(paths, monkeypatch) -> None:
    from boxmunge.userns import steps
    sent = []
    monkeypatch.setattr(steps, "notify", lambda p, title, body, **kw: sent.append((title, body)))
    monkeypatch.setattr(steps, "crowdsec_tails_caddy", lambda: None)
    j = Journal(ROLLBACK, "rolled-back", S, items={
        "rb-project:a": "up", "left:rb:/srv/a": "2 entries with ids outside both ranges ...",
        "left:/srv/b": "1 entry ..."})
    steps.report_back(paths, j, "rb-project", "userns migration rolled back", "userns-rollback")
    title, body = sent[0]
    assert title == ("userns migration rolled back; files in 2 tree(s) keep owners "
                     "outside both id ranges")
    assert "WARNING: /srv/b: 1 entry ..." in body  # a forward shift's key, too
    assert "a: up" in body
    assert "WARNING: /srv/a: 2 entries with ids outside both ranges ..." in body
    assert "chown" in body


def test_the_rollback_command_prints_what_was_left_alone(paths, monkeypatch, capsys) -> None:
    from boxmunge.commands import userns_cmd
    from boxmunge.userns import rollback as rbm
    j = Journal(ROLLBACK, "rolled-back", S, items={"left:rb:/srv/a": "1 entry ..."})
    monkeypatch.setattr(rbm, "rollback", lambda paths, **kw: j)
    userns_cmd._run(paths, "rollback")
    out = capsys.readouterr().out
    assert "Rolled back to the prior store." in out
    assert "WARNING: /srv/a: 1 entry ..." in out


def test_a_mount_below_the_remapped_root_is_not_deleted_through(paths, remapped,
                                                                 monkeypatch) -> None:
    events, new_root = remapped
    (new_root / "overlay2" / "l" / "merged").mkdir(parents=True)
    leaked = str(new_root / "overlay2" / "l" / "merged")
    monkeypatch.setattr(sw, "mount_points_under", lambda root: [leaked])
    with pytest.raises(rb.MigrationError, match=f"{leaked}.*umount"):
        rb.rollback(paths, daemon=_Daemon(events), timers=FakeTimers())
    assert (new_root / "overlay2" / "l" / "merged").is_dir()
    assert "umount" in load_journal(paths).failed


def _doc(name, project, *volumes):
    return {"Id": f"id-{name}", "Name": f"/{name}",
            "Config": {"Labels": {"com.docker.compose.project": project} if project else {}},
            "Mounts": [{"Type": "volume", "Name": v, "Destination": "/d"} for v in volumes]}


def test_leftovers_asks_docker_for_the_containers_only(paths, monkeypatch) -> None:
    """A deleted project's containers and its soak-only volumes go, each
    journalled as it goes; what the daemon is asked is its containers: two
    processes, not a whole inventory."""
    docs = [_doc("shop-app-1", "shop", "shop_v"), _doc("boxmunge-caddy", "caddy"),
            _doc("gone-web-1", "gone", "soak_v", "old_v"), _doc("stray", "")]
    calls: list[list[str]] = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd)

        class R:
            stdout = {"ps": "id-1 id-2 id-3 id-4\n",
                      "container": json.dumps(docs)}.get(cmd[1], "")
        return R()

    monkeypatch.setattr(rb, "_run", run)
    monkeypatch.setattr(inv_mod, "_run", run)
    monkeypatch.setattr(inv_mod, "docker_info", lambda: calls.append(["docker", "info"]) or {})
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: {"shop"})
    j = Journal(ROLLBACK, "rb-switched", S, items={
        "rb-volume:soak_v": "soak-restored", "rb-volume:old_v": "restored",
        "rb-volume:shop_v": "soak-restored"})
    before, saved = dict(j.items), []
    _LEFTOVERS(paths, j, lambda: saved.append(len(calls)))
    assert calls == [
        ["docker", "ps", "-aq", "--no-trunc"],
        ["docker", "container", "inspect", "id-1", "id-2", "id-3", "id-4"],
        ["docker", "rm", "-f", "id-gone-web-1"],
        ["docker", "volume", "rm", "soak_v"],
        ["docker", "rm", "-f", "id-stray"]]
    assert saved == [3, 4, 5]  # each removal is journalled before the next
    assert {k: v for k, v in j.items.items() if k not in before} == {
        "rb-removed:gone-web-1": "removed (compose project gone)",
        "rb-removed:volume:soak_v": "removed",
        "rb-removed:stray": "removed (compose project -)"}


def test_leftovers_with_no_container_asks_once(paths, monkeypatch) -> None:
    calls: list[list[str]] = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd)

        class R:
            stdout = ""
        return R()

    monkeypatch.setattr(rb, "_run", run)
    monkeypatch.setattr(inv_mod, "_run", run)
    monkeypatch.setattr(rb, "load_registered_projects", lambda p: {"shop"})
    _LEFTOVERS(paths, Journal(ROLLBACK, "rb-switched", S), lambda: pytest.fail("nothing to save"))
    assert calls == [["docker", "ps", "-aq", "--no-trunc"]]
