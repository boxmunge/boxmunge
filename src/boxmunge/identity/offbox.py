# SPDX-License-Identifier: Apache-2.0
"""The identity backups' off-box stream: `<backup_remote>/_identity/...`.

rclone runs in the system container on descriptors (`rcat` to upload,
`cat` to fetch), so the root-only store never has to be mounted into it.
It is bounded like the local store: one `latest.jsonl` object per journal,
overwritten only by a copy that extends it (backup.Backups._ship_latest);
copies that must be kept (a re-anchor's old journal, a copy that failed the
extension check) under their own names; and snapshots deleted off-box when
the local retention prunes them. The project snapshot sync and its expiry never list `_identity/`
(offsite_expiry.filters matches only `/<project>/backups/`).
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Protocol

from boxmunge.offsite_expiry import remote_join

PREFIX = "_identity"
TIMEOUT = 600


class OffboxError(Exception):
    """The off-box copy failed: the reason, from rclone."""


class Offbox(Protocol):
    configured: bool

    def upload(self, rel: str, fd: int) -> None: ...
    def names(self, rel_dir: str) -> list[str]: ...
    def download(self, rel: str, fd: int) -> None: ...
    def delete(self, rel: str) -> None: ...


class NoOffbox:
    """No backup_remote is configured: everything stays on the box."""
    configured = False

    def _refuse(self, *_args) -> None:
        raise OffboxError("No off-box destination is configured (backup_remote in boxmunge.yml).")

    upload = names = download = delete = _refuse


@dataclass
class RcloneOffbox:
    paths: object
    remote: str
    configured = True

    def _dest(self, rel: str) -> str:
        return remote_join(self.remote, PREFIX, *rel.split("/"))

    def _tools(self):
        from boxmunge.system_container import SystemContainerError, connect
        try:
            return connect(self.paths)
        except SystemContainerError as exc:
            raise OffboxError(str(exc)) from exc

    def _pipe(self, cmd: list[str], *, stdin: int, stdout: int) -> None:
        from boxmunge.system_container import SystemContainerError
        try:
            self._tools().pipe(cmd, stdin=stdin, stdout=stdout, timeout=TIMEOUT)
        except SystemContainerError as exc:
            raise OffboxError(str(exc)) from exc

    def upload(self, rel: str, fd: int) -> None:
        from boxmunge.system_container import RCLONE_CONFIG
        os.lseek(fd, 0, os.SEEK_SET)
        self._pipe(["rclone", "rcat", "--config", RCLONE_CONFIG, self._dest(rel)], stdin=fd,
                   stdout=subprocess.DEVNULL)

    def names(self, rel_dir: str) -> list[str]:
        from boxmunge.system_container import RCLONE_CONFIG, SystemContainerError
        try:
            out = self._tools().run(["rclone", "lsf", "--files-only", "--config", RCLONE_CONFIG,
                                     self._dest(rel_dir)], timeout=TIMEOUT)
        except SystemContainerError as exc:
            if "directory not found" in str(exc):
                return []
            raise OffboxError(str(exc)) from exc
        return sorted(n for n in out.stdout.splitlines() if n and "/" not in n)

    def download(self, rel: str, fd: int) -> None:
        from boxmunge.system_container import RCLONE_CONFIG
        self._pipe(["rclone", "cat", "--config", RCLONE_CONFIG, self._dest(rel)], stdin=subprocess.DEVNULL,
                   stdout=fd)

    def delete(self, rel: str) -> None:
        """Remove one object this box pruned locally; one already gone is fine."""
        from boxmunge.system_container import RCLONE_CONFIG, SystemContainerError
        try:
            self._tools().run(["rclone", "deletefile", "--config", RCLONE_CONFIG, self._dest(rel)],
                              timeout=TIMEOUT)
        except SystemContainerError as exc:
            if "not found" not in str(exc):
                raise OffboxError(str(exc)) from exc


def from_config(paths) -> Offbox:
    """The configured destination; a config that can't be read raises (ConfigError)."""
    from boxmunge.host_config_alert import load_for_job
    remote = load_for_job(paths, "identity-backup", reads=("backup_remote",)).get("backup_remote", "")
    return RcloneOffbox(paths, remote) if remote else NoOffbox()
