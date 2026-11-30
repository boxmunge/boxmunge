"""Test double for the boxmunge-system container.

Path translation and the connect() checks run for real; only the docker
calls (`docker inspect`, `docker exec` and the piped `docker exec -i`) are
replaced. A piped command's handler gets the descriptors age would read and
write; host_path maps container paths back onto the host tree.
"""

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import boxmunge.system_container as sc
from boxmunge.paths import BoxPaths


REPO = Path(__file__).resolve().parents[1]


def _definition(paths: BoxPaths) -> str | None:
    """The installed definition, as the image would be labelled after a
    successful build; None where the root has no system/ (connect-only tests)."""
    try:
        return sc.system_definition(paths)
    except FileNotFoundError:
        return None


def healthy_inspect(paths: BoxPaths, *, user: str | None = None) -> dict[str, Any]:
    """A `docker inspect` document for a correctly configured container."""
    owner = paths.projects.stat()
    return {
        "State": {"Status": "running"},
        "HostConfig": {"UsernsMode": "host"},
        "Config": {"User": user or f"{owner.st_uid}:{owner.st_gid}",
                   "Labels": {sc.DEFINITION_LABEL: _definition(paths)}},
        "Mounts": [
            {"Source": str(m.host), "Destination": m.container}
            for m in sc.system_mounts(paths)
        ],
    }


def host_path(paths: BoxPaths, container: str) -> Path:
    """Invert container_path: map a container path back to the host."""
    for m in sc.system_mounts(paths):
        if container == m.container:
            return m.host
        if m.directory and container.startswith(m.container + "/"):
            return m.host / container.removeprefix(m.container + "/")
    raise AssertionError(f"{container} is not under a system container mount")


def read_fd(fd: int) -> bytes:
    """Everything left on a descriptor, as a piped tool would read it."""
    chunks = []
    while chunk := os.read(fd, 1 << 16):
        chunks.append(chunk)
    return b"".join(chunks)


def fake_age(paths: BoxPaths, payload: bytes = b"plaintext snapshot") -> Callable:
    """Handler for age piped through descriptors: reads its input, writes
    `payload` as its output."""
    def handle(cmd: list[str], stdin: int | None = None,
               stdout: int | None = None) -> subprocess.CompletedProcess:
        if stdout is not None:
            read_fd(stdin)
            os.write(stdout, payload)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return handle


class FakeSystemContainer:
    """Install with `install(monkeypatch)`; records every exec'd command."""

    def __init__(self, paths: BoxPaths, handler: Callable | None = None) -> None:
        self.paths = paths
        self.inspect: dict[str, Any] | None = healthy_inspect(paths)
        self.handler = handler or fake_age(paths)
        self.calls: list[list[str]] = []

    def _inspect(self, name: str) -> dict[str, Any] | None:
        return self.inspect

    def _exec(self, cmd: list[str], timeout: int = 0, name: str = "") -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        return self.handler(cmd)

    def _pipe(self, cmd: list[str], *, stdin: int, stdout: int, timeout: int = 0,
              name: str = "") -> None:
        self.calls.append(list(cmd))
        self.handler(cmd, stdin=stdin, stdout=stdout)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "FakeSystemContainer":
        monkeypatch.setattr(sc, "_inspect", self._inspect)
        monkeypatch.setattr(sc, "system_exec", self._exec)
        monkeypatch.setattr(sc, "system_pipe", self._pipe)
        return self


@pytest.fixture
def system_container(paths: BoxPaths, monkeypatch: pytest.MonkeyPatch) -> FakeSystemContainer:
    """A running, correctly mounted fake system container for `paths`."""
    paths.system.mkdir(parents=True, exist_ok=True)
    for name in ("Dockerfile", "compose.yml"):  # as install.sh installs them
        (paths.system / name).write_bytes((REPO / "system" / name).read_bytes())
    paths.rclone_config_dir.mkdir(parents=True, exist_ok=True)
    if not paths.backup_key.exists():
        paths.backup_key.write_text("AGE-SECRET-KEY-1TEST\n")
    os.chmod(paths.backup_key, 0o600)
    return FakeSystemContainer(paths).install(monkeypatch)
