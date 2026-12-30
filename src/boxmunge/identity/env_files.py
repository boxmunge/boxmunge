# SPDX-License-Identifier: Apache-2.0
"""A project's OIDC client settings: `identity.env` and `identity-staging.env`.

Root writes them, atomically and durably, as root:deploy 0640, before the op
that minted the secret is acknowledged. A lost response means minting again
(the previous secret stays valid for an hour), never reusing an old file.
Production gets `identity.env` only and staging `identity-staging.env` only;
neither is stashed, backed up, restored or copied into staging.
"""
from __future__ import annotations

import grp
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.fs_walk import open_dir_path

PRODUCTION_FILE = "identity.env"
STAGING_FILE = "identity-staging.env"
FILE_MODE = 0o640
KEYS = ("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_APP_ORIGIN")
_SAFE = re.compile(r"[A-Za-z0-9:/._~-]+")
_READ_LIMIT = 4096


@dataclass(frozen=True)
class OidcEnv:
    issuer: str
    client_id: str
    client_secret: str = field(repr=False)   # never in a repr, a log line or a traceback
    app_origin: str   # scheme plus the primary host (staging: its staging. form)

    def render(self) -> bytes:
        values = (self.issuer, self.client_id, self.client_secret, self.app_origin)
        for key, value in zip(KEYS, values):
            if not _SAFE.fullmatch(value):
                raise ValueError(f"{key} has characters an env file can't carry safely")
        return "".join(f"{k}={v}\n" for k, v in zip(KEYS, values)).encode()


def file_name(staging: bool) -> str:
    return STAGING_FILE if staging else PRODUCTION_FILE


def env_path(paths, project: str, staging: bool) -> Path:
    return paths.project_dir(project) / file_name(staging)


def app_origin(hosts: list[str] | tuple[str, ...], staging: bool) -> str:
    if not hosts:
        raise ValueError("a project with an OIDC client needs at least one host")
    return f"https://staging.{hosts[0]}" if staging else f"https://{hosts[0]}"


def _deploy_gid() -> int:
    try:
        return grp.getgrnam("deploy").gr_gid
    except KeyError:
        raise RuntimeError("The deploy group doesn't exist, so identity.env can't be shared with it. "
                           "Re-run the boxmunge installer.") from None


def write(paths, project: str, staging: bool, env: OidcEnv) -> None:
    body = env.render()
    name = file_name(staging)
    dir_fd = open_dir_path(paths.project_dir(project))
    tmp = f".{name}.{os.urandom(6).hex()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(body)
                f.flush()
                if os.geteuid() == 0:
                    os.fchown(f.fileno(), 0, _deploy_gid())
                os.fchmod(f.fileno(), FILE_MODE)
                os.fsync(f.fileno())
            os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class EnvFileMalformed(ValueError):
    """The file isn't what `write` writes (a regular file of KEYS lines). It is root's
    derived state: provisioning mints again and rewrites it, saying so."""


def read(paths, project: str, staging: bool) -> dict[str, str] | None:
    """The file's settings, or None when it doesn't exist. Read by root in a directory
    deploy can write, so with the no-follow reader: a link, FIFO, device or extra
    hard link is refused at open (never blocks), and the size is capped."""
    path = env_path(paths, project, staging)
    try:
        raw = read_bytes_nofollow(path, limit=_READ_LIMIT)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise EnvFileMalformed(f"{path} can't be read as a regular file ({exc})") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise EnvFileMalformed(f"{path} is not UTF-8") from None
    out = {}
    for number, line in enumerate(text.splitlines(), 1):
        key, sep, value = line.partition("=")
        if not sep or key not in KEYS or key in out:
            raise EnvFileMalformed(f"{path} line {number} is not one of {', '.join(KEYS)}")
        out[key] = value
    return out


def remove(paths, project: str, staging: bool) -> bool:
    """Delete the file; True when one was there."""
    dir_fd = open_dir_path(paths.project_dir(project))
    try:
        os.unlink(file_name(staging), dir_fd=dir_fd)
        os.fsync(dir_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(dir_fd)
