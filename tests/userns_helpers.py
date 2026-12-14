"""Turn a unit test's box into a remapped one (see tests/conftest.py)."""
from __future__ import annotations

import json
from typing import Any

S = 1048576  # the first 65536-aligned block >= 1,000,000

UNREMAPPED_INFO: dict[str, Any] = {
    "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
    "Driver": "overlayfs",
    "DriverStatus": [["driver-type", "io.containerd.snapshotter.v1"]],
    "DockerRootDir": "/var/lib/docker",
}


def remapped_info(s: int = S) -> dict[str, Any]:
    return {
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=userns", "name=cgroupns"],
        "Driver": "overlay2",
        "DriverStatus": [["Backing Filesystem", "extfs"]],
        "DockerRootDir": f"/var/lib/docker/{s}.{s}",
    }


def remap_box(paths, monkeypatch, s: int = S) -> int:
    """Write every remap source for offset `s` and make the daemon report it."""
    from boxmunge.userns import offset

    for name in ("subuid", "subgid"):
        (offset.ETC / name).write_text(f"deploy:100000:65536\n{offset.REMAP_NAME}:{s}:65536\n")
    (offset.ETC / "docker").mkdir(exist_ok=True)
    (offset.ETC / "docker" / "daemon.json").write_text(json.dumps({
        "userns-remap": offset.DAEMON_REMAP_VALUE, "storage-driver": "overlay2",
        "features": {"containerd-snapshotter": False}}))
    paths.config.mkdir(parents=True, exist_ok=True)
    base = (paths.config_file.read_text() if paths.config_file.exists()
            else "hostname: box.example.com\n")
    paths.config_file.write_text(base + f"userns:\n  name: {offset.REMAP_NAME}\n  offset: {s}\n")
    monkeypatch.setattr(offset, "docker_info", lambda: remapped_info(s))
    return s


def ready_box(paths, monkeypatch, s: int = S) -> int:
    """A verified remapped box whose forward migration is committed."""
    from boxmunge.userns.journal import FORWARD, Journal, save_journal

    remap_box(paths, monkeypatch, s)
    save_journal(paths, Journal(FORWARD, "committed", s))
    return s


def ready_dev_box(paths, monkeypatch) -> int:
    """Remapped key provisioning for a development fixture's local listeners.

    The development builder supplies host IDs and an offset of zero because
    its listeners run locally. Provision its keys using the remapped box's
    offset, while leaving its local transport's peer identity checks intact.
    Runtime ownership is simulated as in the app-key unit fixtures.
    """
    from boxmunge.app_keys import AppKeys

    ready_box(paths, monkeypatch)
    provision = AppKeys.provision
    monkeypatch.setattr(AppKeys, "provision", lambda self, project, uid, gid, offset:
                        provision(self, project, uid, gid, S))
    monkeypatch.setattr(AppKeys, "_runtime", lambda self, project, uid, gid:
                        self.socket_dir(project).mkdir(parents=True, exist_ok=True))
    return S
