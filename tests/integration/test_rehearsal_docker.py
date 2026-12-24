# SPDX-License-Identifier: Apache-2.0
"""A rehearsal with real Docker: the project's off-site backup restored into
a separate copy, checked by the app's own smoke test, and cleared away, with
the running project left exactly as it was.

It needs a daemon without user-namespace remapping: with it, a container's
user is another id on the host, and only root could give that id the file
`reader` must own. That case is run on a remapped box, with the real command."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from boxmunge.commands.backup_cmd import run_backup
from boxmunge.commands.backup_sync_cmd import run_backup_sync
from boxmunge.recovery import COULD_NOT_RUN, FAILED, MISSING, PASSED, budget, cleanup, evidence
from boxmunge.recovery.run import rehearse
from boxmunge.userns.offset import docker_info
from tests.deploy_helpers import mark_deployed
from tests.integration.conftest import REQUIRE_INTEGRATION
from tests.snapshot_signing_helpers import trust_backup_signer

pytestmark = [pytest.mark.integration,
              pytest.mark.usefixtures("system_container", "helper_image")]

MANIFEST = """\
schema_version: 3
id: 01JREHEARSED00000000000000
project: {project}
source: bundle
hosts: [{project}.localhost]
services:
  app:
    internal: true
    smoke: boxmunge-scripts/smoke.sh
    writable:
      external: true
  reader:
    internal: true
backup:
  type: custom
  service: app
  dump_command: "cat /data/value"
  restore_command: "cat > /data/value.new && mv /data/value.new /data/value"
"""
# `app` loads its data once at startup; joined to a network it shares with
# others, under a fixed name, with a directory of the host's that it writes.
# `reader` is not root, and stops unless it can read a file only it may read.
COMPOSE = """\
services:
  app:
    image: alpine:3.20
    init: true
    container_name: {project}-front
    restart: unless-stopped
    command: ["sh", "-c", "test -f /data/value || echo original > /data/value;
               cat /data/value > /tmp/loaded; exec sleep 3600"]
    networks: [shared]
    ports: ["127.0.0.1::3000"]
    volumes: [data:/data, ./uploads:/uploads]
    depends_on: [reader]
  reader:
    image: alpine:3.20
    init: true
    restart: unless-stopped
    user: "{reader}"
    command: ["sh", "-c", "cat /reader.key && exec sleep 3600"]
    volumes: ["./reader.key:/reader.key:ro"]
volumes:
  data:
networks:
  shared:
    name: {project}-shared
    external: true
"""
OVERLAY = """\
services:
  app:
    volumes:
      - ./boxmunge-scripts:/boxmunge-scripts:ro
"""
SMOKE = """\
#!/bin/sh
[ "$(cat /tmp/loaded)" = original ] || { echo "loaded $(cat /tmp/loaded)" >&2; exit 2; }
ip route | grep -q default && { echo "there is a way out" >&2; exit 2; }
[ -z "$(ls /uploads)" ] || { echo "the live uploads are here" >&2; exit 2; }
touch /uploads/written || exit 2
"""


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120,
                          check=True).stdout.strip()


class Shop:
    def __init__(self, paths, name: str) -> None:
        self.paths, self.name, self.dir = paths, name, paths.project_dir(name)
        self.seen: list[dict] = []       # the copy's containers, just before they are removed

    def compose(self, *args: str) -> str:
        return docker("compose", "-p", self.name, "--project-directory", str(self.dir),
                      "-f", str(self.dir / "compose.yml"),
                      "-f", str(self.dir / "compose.boxmunge.yml"), *args)

    def live(self) -> tuple[str, str, str]:
        """The running container, since when, and the data it holds."""
        front = f"{self.name}-front"
        return (docker("inspect", "-f", "{{.Id}} {{.State.StartedAt}} {{.RestartCount}}", front),
                docker("exec", front, "cat", "/data/value"),
                docker("exec", front, "ls", "/uploads"))

    def rehearse(self) -> dict:
        self.seen.clear()
        return rehearse(self.paths, self.name, evidence.MANUAL)["last"]

    def left(self) -> list[str]:
        """Anything on the Docker host that belongs to a copy of the project."""
        copy = f"{self.name}-rehearsal"
        return [n for kind in (["ps", "-a"], ["network", "ls"], ["volume", "ls"])
                for n in docker(*kind, "--format", "{{.Names}}" if kind[0] == "ps" else
                                "{{.Name}}").splitlines() if n.startswith(copy)]


@pytest.fixture
def plain_daemon() -> None:
    if any("name=userns" in option for option in docker_info()["SecurityOptions"]):
        said = "this test needs a Docker daemon without user-namespace remapping"
        pytest.fail(said) if REQUIRE_INTEGRATION else pytest.skip(said)


@pytest.fixture
def shop(plain_daemon, int_paths, monkeypatch):
    name = f"rhtest{uuid.uuid4().hex[:8]}"
    shop = Shop(int_paths, name)
    (shop.dir / "boxmunge-scripts").mkdir(parents=True)
    (shop.dir / "uploads").mkdir()
    (shop.dir / "uploads" / "photo").write_text("live")
    (shop.dir / "manifest.yml").write_text(MANIFEST.format(project=name))
    key = shop.dir / "reader.key"
    key.write_text("only for its owner")
    key.chmod(0o600)
    reader = os.getuid() or 1000   # as root, any user will do: the file is given to it
    if os.getuid() == 0:
        os.chown(key, reader, -1)
    (shop.dir / "compose.yml").write_text(COMPOSE.format(project=name, reader=reader))
    (shop.dir / "compose.boxmunge.yml").write_text(OVERLAY)
    (shop.dir / "boxmunge-scripts" / "smoke.sh").write_text(SMOKE)
    mark_deployed(int_paths, name)
    if not budget.MEMINFO.exists():   # Docker Desktop: the daemon is not on this machine
        meminfo = int_paths.root / "meminfo"
        meminfo.write_text("MemTotal: 9000000 kB\nMemFree: 9000000 kB\n"
                           "MemAvailable: 9000000 kB\n")
        monkeypatch.setattr(budget, "MEMINFO", meminfo)
        monkeypatch.setattr(budget, "docker_root", lambda: str(int_paths.root))
        monkeypatch.setattr(budget, "_gate_locks", lambda _gate: {"READ"})

    clear = cleanup.clear

    def look_then_clear(directory: Path) -> None:
        ids = docker("ps", "-aq", "--filter",
                     f"label={cleanup.LABEL}={cleanup.label(directory)}").split()
        shop.seen += json.loads(docker("inspect", *ids)) if ids else []
        clear(directory)
    monkeypatch.setattr(cleanup, "clear", look_then_clear)

    config, rclone = int_paths.config_file.read_text(), int_paths.rclone_config.read_text()
    docker("network", "create", f"{name}-shared")
    try:
        shop.compose("up", "-d")
        assert run_backup(name, int_paths) == 0
        trust_backup_signer(int_paths, name)
        int_paths.rclone_config.write_text("[offsite]\ntype = local\n")
        with int_paths.config_file.open("a") as f:
            f.write(f"backup_remote: offsite:/tmp/offsite-{name}\n")
        assert run_backup_sync(int_paths, name) == 0
        shutil.rmtree(int_paths.project_backups(name))   # only the remote has it now
        docker("exec", f"{name}-front", "sh", "-c", "echo newer > /data/value")
        yield shop
    finally:
        int_paths.config_file.write_text(config)
        int_paths.rclone_config.write_text(rclone)
        subprocess.run(["docker", "compose", "-p", name, "down", "-v", "--remove-orphans"],
                       capture_output=True, timeout=120, check=False)
        subprocess.run(["docker", "network", "rm", f"{name}-shared"], capture_output=True,
                       timeout=60, check=False)


def test_the_off_site_backup_is_restored_beside_the_running_project(shop: Shop) -> None:
    before = shop.live()
    assert before[1:] == ("newer", "photo")

    last = shop.rehearse()
    assert (last["outcome"], last["cause"]) == (PASSED, None), last
    assert last["coverage"] == evidence.WITH_CHECKS
    assert {c["name"]: c["result"] for c in last["checks"]} == {
        "snapshot": "pass", "restore": "pass", "app smoke test": "pass", "app container": "pass",
        "reader container": "pass"}

    copy, reader = sorted(shop.seen, key=lambda c: c["Name"])
    [key] = reader["Mounts"]
    assert "/rehearsal/" in key["Source"] and not key["RW"]
    assert reader["Config"]["User"] != "0" and reader["State"]["Running"]
    assert set(copy["NetworkSettings"]["Networks"]) == {f"{shop.name}-rehearsal_rehearsal"}
    assert not copy["HostConfig"]["PortBindings"] and not copy["HostConfig"]["Privileged"]
    assert copy["HostConfig"]["RestartPolicy"]["Name"] in ("", "no")
    for mount in copy["Mounts"]:
        assert mount["Type"] == "bind" and not mount["RW"] and \
            "/rehearsal/" in mount["Source"] or mount["Name"].startswith(f"{shop.name}-rehearsal_")

    assert shop.live() == before, "the running project is as it was"
    assert shop.left() == [] and cleanup.left_over(shop.paths) == []

    # A check that fails is named, and the pass before it stands.
    (shop.dir / "boxmunge-scripts" / "smoke.sh").write_text(
        "#!/bin/sh\necho 'no orders table' >&2\nexit 2\n")
    last = shop.rehearse()
    assert last["outcome"] == FAILED and "app smoke test failed: no orders table" in last["reason"]
    record = evidence.load(shop.paths, shop.name)
    assert record["last_pass"] and record["failure"]

    # A copy that cannot be separate is not started.
    text = (shop.dir / "compose.yml").read_text()
    (shop.dir / "compose.yml").write_text(text.replace("    init: true", "    pid: host"))
    last = shop.rehearse()
    assert (last["outcome"], last["cause"]) == (COULD_NOT_RUN, "isolation"), last
    assert "pid" in last["reason"] and shop.seen == []
    (shop.dir / "compose.yml").write_text(text)

    # The remote lost it.
    docker("exec", _system(), "rm", "-r", f"/tmp/offsite-{shop.name}/{shop.name}")
    assert shop.rehearse()["outcome"] == MISSING
    assert shop.live() == before
    assert shop.left() == [] and cleanup.left_over(shop.paths) == []


def _system() -> str:
    from boxmunge import system_container
    return system_container.CONTAINER_NAME
