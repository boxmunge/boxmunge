# SPDX-License-Identifier: Apache-2.0
"""A box for the rehearsal tests: a deployed project with an off-site backup,
a remote held in memory, and Docker replaced by a record of what was asked."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from boxmunge.backup_evidence import record_snapshot, record_synced
from boxmunge.commands.smoke_result import SmokeResult
from boxmunge.docker_containers import LocalImage, ProjectContainer
from boxmunge.paths import BoxPaths
from boxmunge.recovery import budget, cleanup, evidence, isolate, run, select
from boxmunge.state import write_state
from tests.backup_alert_helpers import CONFIG, REMOTE, snapshot_name
from tests.fake_system_container import FakeSystemContainer, fake_age
from tests.snapshot_signing_helpers import sign_snapshot, signing_box

NOW = datetime.now(timezone.utc).replace(microsecond=0)
OK = SmokeResult("ok", "")
IMAGES = {"web": "sha256:" + "a" * 64, "db": "sha256:" + "b" * 64}


def manifest(project: str, *, smoke: bool = True, restore: bool = True) -> dict[str, Any]:
    web: dict[str, Any] = {"port": 3000, "routes": [{"path": "/"}]}
    if smoke:
        web["smoke"] = "boxmunge-scripts/smoke.sh"
    backup = {"type": "db-dump", "service": "db", "dump_command": "dump"}
    if restore:
        backup["restore_command"] = "load"
    return {"project": project, "schema_version": 3, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "source": "bundle", "hosts": [f"{project}.example.com"],
            "services": {"web": web, "db": {"internal": True}}, "backup": backup}


def model(project: str) -> dict[str, Any]:
    """What `docker compose config` says production runs."""
    return {
        "name": project,
        "services": {
            "web": {"image": f"boxmunge.invalid/{project}/web:latest", "build": {"context": "."},
                    "container_name": f"{project}-front", "restart": "unless-stopped",
                    "ports": [{"target": 3000, "published": "3000"}],
                    "networks": {"boxmunge-proxy": {"aliases": [f"{project}-web"]},
                                 "default": None},
                    "depends_on": {"db": {"condition": "service_started", "required": True}}},
            "db": {"image": "postgres:16-alpine", "restart": "unless-stopped",
                   "networks": {"default": None},
                   "volumes": [{"type": "volume", "source": "dbdata", "target": "/data",
                                "volume": {}}]},
        },
        "networks": {"boxmunge-proxy": {"name": "boxmunge-proxy", "external": True},
                     "default": {"name": f"{project}_default", "ipam": {}}},
        "volumes": {"dbdata": {"name": f"{project}_dbdata"}},
    }


def resolved(directory: Path, project: str) -> dict[str, Any]:
    """The copy's own file as Compose resolves it: every resource named."""
    found = json.loads((directory / isolate.COMPOSE_FILE).read_text())
    for section in ("networks", "volumes", "configs", "secrets"):
        for key, item in found.get(section, {}).items():
            item.setdefault("name", f"{project}_{key}")
    return found


class World:
    def __init__(self, paths: BoxPaths, monkeypatch: pytest.MonkeyPatch) -> None:
        self.paths = paths
        self.remote: dict[str, dict[str, bytes]] = {}
        self.events: list[str] = []          # what was asked, in order
        self.docker: list[list[str]] = []    # what clean-up ran
        self.made: dict[str, list[str]] = {}  # kind -> names clean-up finds by a run's label
        self.strays: dict[str, list[tuple[str, str, str]]] = {}  # kind -> name, label, Compose project
        self.on: dict[str, Any] = {}         # step -> callable run (and may raise) there
        self.smoke = OK
        self.health: dict[str, dict[str, Any]] = {}   # service -> container fields
        self.alerts: list[tuple[str, str, int]] = []
        self.delivers = True
        self.sealed = fake_age(paths)
        signing_box(paths)
        paths.config_file.write_text(CONFIG + REMOTE)
        paths.system.mkdir(parents=True, exist_ok=True)
        repo = Path(__file__).resolve().parents[1]
        for name in ("Dockerfile", "compose.yml"):
            (paths.system / name).write_bytes((repo / "system" / name).read_bytes())
        paths.rclone_config_dir.mkdir(parents=True, exist_ok=True)
        paths.backup_key.write_text("AGE-SECRET-KEY-1TEST\n")
        os.chmod(paths.backup_key, 0o600)
        self.system = FakeSystemContainer(paths, self._system).install(monkeypatch)
        self.meminfo = paths.root / "meminfo"
        self.memory(8 * 1024 ** 2)
        self.waiting = self.syncing = False
        monkeypatch.setattr(select, "_sync_running", lambda: self.syncing)
        monkeypatch.setattr(budget, "MEMINFO", self.meminfo)
        monkeypatch.setattr(budget, "_gate_locks", self._gate_locks)
        monkeypatch.setattr(budget, "docker_root", lambda: str(paths.root))
        monkeypatch.setattr(run, "production_model", lambda _paths, project: model(project))
        monkeypatch.setattr(isolate, "local_image", self._image)
        self.images = dict(IMAGES)           # service -> the image its tag names
        monkeypatch.setattr(run, "engine_version_problem", lambda **_kw: None)
        monkeypatch.setattr(run, "migration_in_progress", lambda _paths: None)
        monkeypatch.setattr(isolate, "resolve_deployed_config",
                            lambda directory, _files, project, **_kw: resolved(directory, project))
        monkeypatch.setattr(run.compose_guard, "compose_up_rehearsal", self._up)
        monkeypatch.setattr(run, "wait_ready", lambda *_a, **_k: self._do("ready"))
        monkeypatch.setattr(run, "run_restore_command", self._restore)
        monkeypatch.setattr(run, "project_containers", self._containers)
        monkeypatch.setattr(run, "smoke_when_ready", lambda _project, smoke, echo: smoke())
        monkeypatch.setattr(run, "run_smoke_in_container", self._smoke)
        monkeypatch.setattr(cleanup, "run", self._docker)
        monkeypatch.setattr("boxmunge.recovery.alerts.notify", self._notify)

    # -- the box ------------------------------------------------------------------

    def add(self, project: str = "shop", *, at: datetime = NOW - timedelta(hours=5),
            **settings: Any) -> str:
        """A deployed project whose newest backup is on the remote; its name."""
        directory = self.paths.project_dir(project)
        directory.mkdir(parents=True)
        (directory / "manifest.yml").write_text(yaml.safe_dump(manifest(project, **settings)))
        write_state(self.paths.project_deploy_state(project), {
            "current_ref": "v1", "deployed_at": (NOW - timedelta(days=9)).isoformat()})
        return self.back_up(project, at)

    def back_up(self, project: str, at: datetime, *, sync: bool = True) -> str:
        """The snapshot exists on the remote alone, so nothing local can
        stand in for it."""
        name = snapshot_name(project, at.strftime("%Y-%m-%dT%H%M%S"))
        backups = self.paths.project_backups(project)
        backups.mkdir(exist_ok=True)
        (backups / name).write_bytes(b"sealed " + name.encode())
        sidecar = sign_snapshot(self.paths, project, name)
        there = self.remote.setdefault(project, {})
        there |= {name: (backups / name).read_bytes(), sidecar.name: sidecar.read_bytes()}
        (backups / name).unlink()
        sidecar.unlink()
        record_snapshot(self.paths, project, name, now=at)
        if sync:
            record_synced(self.paths, [project], at + timedelta(minutes=1),
                          now=at + timedelta(minutes=2))
        return name

    def memory(self, available_kb: int) -> None:
        self.meminfo.write_text(f"MemTotal: 16777216 kB\nMemFree: {available_kb} kB\n"
                                f"MemAvailable: {available_kb} kB\n")

    def run(self, project: str = "shop", trigger: str = evidence.MANUAL,
            **kw: Any) -> dict[str, Any]:
        return run.rehearse(self.paths, project, trigger, echo=lambda _line: None, **kw)

    def last(self, project: str = "shop") -> dict[str, Any]:
        return evidence.load(self.paths, project)["last"]

    # -- the doubles --------------------------------------------------------------

    def _do(self, step: str) -> None:
        self.events.append(step)
        if step in self.on:
            self.on[step]()

    def _gate_locks(self, _gate: Path) -> set[str]:
        return {"READ", "WRITE"} if self.waiting else {"READ"}

    def _system(self, cmd: list[str], stdin: int | None = None,
                stdout: int | None = None) -> subprocess.CompletedProcess:
        if cmd[0] != "rclone":
            return self.sealed(cmd, stdin=stdin, stdout=stdout)
        where = cmd[3] if cmd[1] == "lsjson" else cmd[2]
        project = where.removeprefix("offsite:bucket/").split("/")[0]
        self._do(cmd[1])
        if cmd[1] == "lsjson":
            listed = [{"Name": n, "Size": len(d)} for n, d in self.remote.get(project, {}).items()]
            return subprocess.CompletedProcess(cmd, 0, json.dumps(listed), "")
        os.write(stdout, self.remote[project][where.rsplit("/", 1)[1]])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def _up(self, _dir: Path, project: str, *, compose_file: str, start: bool = True,
            force_recreate: bool = False, services: list[str] | None = None) -> None:
        self._do("create" if not start else "recreate" if force_recreate else
                 f"start {','.join(services or [])}")

    def _image(self, ref: str) -> LocalImage | None:
        self._do("image")
        found = self.images.get("web" if ref.endswith("/web:latest") else "db")
        return LocalImage(found, ()) if found else None

    def _restore(self, _dir: Path, project: str, service: str, command: str, plaintext: int,
                 *, compose_file: Path) -> None:
        assert project.endswith("-rehearsal") and compose_file.name == isolate.COMPOSE_FILE
        self._do(f"restore {project} {service} {command}")

    def _containers(self, project: str) -> list[ProjectContainer]:
        assert project.endswith("-rehearsal")
        self._do("look")
        return [ProjectContainer(**{
            "name": f"{project}-{s}-1", "service": s, "image_id": "sha256:1", "repo_digests": (),
            "running": True, "health": None, "oneoff": False, "exit_code": None,
            "restart_policy": "no", **self.health.get(s, {})}) for s in ("db", "web")]

    def _smoke(self, _dir: Path, _manifest: dict[str, Any], _files: list[str], project: str,
               *, finish: bool) -> SmokeResult:
        assert project.endswith("-rehearsal")
        self._do("smoke")
        return self.smoke

    def _docker(self, cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess:
        self.docker.append(cmd)
        self._do("docker")
        kind = "container" if cmd[1] == "ps" else cmd[1]
        found = self.made.get(kind, []) if "--quiet" in cmd else []
        if "--format" in cmd:
            found = ["\t".join((name, *map(json.dumps, labels)))
                     for name, *labels in self.strays.get(kind, [])]
        return subprocess.CompletedProcess(cmd, 0, "\n".join(found), "")

    def _notify(self, _paths: BoxPaths, title: str, body: str, *, component: str,
                project: str | None = None, priority: int = 0) -> bool:
        assert component == "rehearse"
        self.alerts.append((title, body, priority))
        return self.delivers


def fails(error: BaseException) -> Any:
    def fail(*_a: Any, **_kw: Any) -> None:
        raise error
    return fail


@pytest.fixture
def world(paths: BoxPaths, monkeypatch: pytest.MonkeyPatch) -> World:
    for d in (paths.projects, paths.state, paths.config):
        d.mkdir(parents=True, exist_ok=True)
    return World(paths, monkeypatch)
