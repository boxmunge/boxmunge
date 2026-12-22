# SPDX-License-Identifier: Apache-2.0
"""Prove an off-site remote works before `backup-remote set` keeps it.

rclone runs where backup-sync runs it: inside the boxmunge-system
container (system_container.connect), never on the host. The container is
the deploy user and sees config/rclone read-only, so the candidate section
cannot go there before it is proven. It is piped instead into a 0600 file
in the container's own /tmp (a private tmpfs, gone with the container),
used with --config, and removed afterwards whatever happened. The secret
travels on stdin only: it is in no argv, here or in the container.

Each probe first sweeps configs an earlier one left behind, and a SIGTERM
during it raises ProbeError, so the cleanup runs. The probe lists the
bucket, lists the target path (entries there may be another box's: two
boxes on one path expire each other's snapshots, so the caller is asked
whether to go on), writes a small file under the target path,
reads it back and deletes it. A remote whose archive the bucket expires
itself (backup_remote_lifecycle: external) need not allow deletes, so a
refused delete there is reported, not a failure; with max_age it fails,
since the nightly expiry has to delete.
"""
from __future__ import annotations

import math
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable

from boxmunge.offsite_remote import RemoteSpec
from boxmunge.paths import BoxPaths
from boxmunge.system_container import SystemContainerError, SystemTools, connect

STEP_TIMEOUT = 90
_CONFIG_PREFIX = "/tmp/boxmunge-remote-probe-"
_SHOWN_LINES, _SHOWN_LENGTH = 3, 300
_STAMP = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\s+")
_ECHO = "Command failed in system container:"
_HINTS = (
    (("401", "403", "bad_auth", "unauthorized", "invalidaccesskeyid", "signaturedoesnotmatch",
      "accessdenied", "access denied", "forbidden"),
     "the key ID or key was rejected, or the key lacks permission for this bucket"),
    (("no such host", "dial tcp", "i/o timeout", "connection refused", "timed out",
      "tls handshake"),
     "the remote could not be reached from this box (DNS, firewall or endpoint)"),
    (("directory not found", "nosuchbucket", "bucket not found", "not found"),
     "the bucket does not exist, or this key cannot see it"),
)


class ProbeError(Exception):
    """The remote failed the probe. The message never holds a secret."""


class ProbeTimedOut(ProbeError):
    """The probe's deadline passed before its next step."""


class ProbeDeclined(ProbeError):
    """Going on into an occupied target path was not confirmed."""


@dataclass(frozen=True)
class ProbeResult:
    left_behind: str | None = None   # the test file a refused delete left


def summarise(error: str, spec: RemoteSpec) -> str:
    """rclone's error lines, shortened and with the secrets struck out,
    after a plain reading of what they most likely mean."""
    text = error
    for secret in spec.secrets:
        text = text.replace(secret, "****")
    # The command line echoed before rclone's output is not rclone's: it is
    # neither shown nor read (its random config name can hold "403", and it
    # always says "failed").
    lines = [ln for ln in (_STAMP.sub("", raw).strip() for raw in text.splitlines()) if not ln.startswith(_ECHO)]
    picked = [ln for ln in lines if re.search(r"ERROR|CRITICAL|Failed|failed", ln)]
    picked = list(dict.fromkeys(picked or [ln for ln in lines if ln]))[-_SHOWN_LINES:]
    shown = "\n  ".join(ln[:_SHOWN_LENGTH] for ln in picked) or "(rclone said nothing)"
    lower = "\n".join(lines).lower()
    hint = next((h for needles, h in _HINTS if any(n in lower for n in needles)), None)
    return (f"{hint}. rclone said:\n  {shown}" if hint else f"rclone said:\n  {shown}")


def _feed(tools: SystemTools, cmd: list[str], data: bytes, limit: Limit) -> None:
    """Run cmd in the container with `data` on its stdin. Small data only:
    it is written to the pipe before the command starts."""
    if len(data) > 16384:
        raise ValueError("probe input larger than a pipe buffer")
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, data)
    finally:
        os.close(write_end)
    try:
        tools.pipe(cmd, stdin=read_end, stdout=subprocess.DEVNULL, timeout=limit())
    finally:
        os.close(read_end)


def _step(what: str, spec: RemoteSpec, action: Callable[[], object]) -> object:
    try:
        return action()
    except SystemContainerError as e:
        raise ProbeError(f"could not {what}: {summarise(str(e), spec)}") from e


Occupied = Callable[[list[str]], bool]   # the target's entries -> go on?
Limit = Callable[[], int]                 # seconds the next step may take


def _limit(deadline: float | None) -> Limit:
    """Each step's timeout: STEP_TIMEOUT, or what is left before `deadline`
    (time.monotonic), which, once passed, is a ProbeError."""
    def limit() -> int:
        if deadline is None:
            return STEP_TIMEOUT
        left = deadline - time.monotonic()
        if left <= 0:
            raise ProbeTimedOut("the remote did not finish its check in the time allowed. For a "
                             "slow remote, run backup-remote set at the terminal instead")
        return min(STEP_TIMEOUT, math.ceil(left))
    return limit


def probe(paths: BoxPaths, spec: RemoteSpec, occupied: Occupied, *,
          deadline: float | None = None) -> ProbeResult:
    """Exercise the remote `spec` describes. When the target path already
    holds entries, `occupied` decides whether to go on. Raises ProbeError
    saying why it failed; a SIGTERM meanwhile is one too, after the cleanup.
    With `deadline` (time.monotonic) every step fits before it."""
    limit = _limit(deadline)
    try:
        tools = connect(paths)
    except SystemContainerError as e:
        raise ProbeError(f"the probe could not start, as backup-sync could not: {e}") from e
    previous = signal.signal(signal.SIGTERM, _terminated)
    try:
        _sweep(tools, limit)
        token = secrets.token_hex(8)
        config = f"{_CONFIG_PREFIX}{token}.conf"
        try:
            _step("hand the candidate config to the system container", spec,
                  lambda: _feed(tools, ["sh", "-c", 'umask 077 && cat > "$1"', "sh", config],
                                spec.section().encode(), limit))
            return _exercise(tools, spec, config, token, occupied, limit)
        finally:
            _remove(tools, config)
    finally:
        signal.signal(signal.SIGTERM, previous)


def _terminated(_signum: int, _frame: object) -> None:
    raise ProbeError("interrupted by SIGTERM; the probe's temporary config was removed")


def _sweep(tools: SystemTools, limit: Limit) -> None:
    """Remove configs an earlier probe left (one killed by SIGKILL). Best effort."""
    try:
        tools.run(["sh", "-c", f"rm -f {_CONFIG_PREFIX}*.conf"], timeout=limit())
    except SystemContainerError as e:
        print(f"WARN: earlier probe configs in the boxmunge-system container's /tmp could "
              f"not be swept ({e}); restarting the container clears them.", file=sys.stderr)


def _remove(tools: SystemTools, config: str) -> None:
    try:
        tools.run(["rm", "-f", config], timeout=STEP_TIMEOUT)
    except SystemContainerError as e:
        print(f"WARN: the probe's temporary config {config} in the boxmunge-system "
              f"container's private /tmp could not be removed ({e}); restarting the "
              f"container clears it.", file=sys.stderr)


def _entries(tools: SystemTools, spec: RemoteSpec, rclone: Callable[..., list[str]],
             where: str, limit: Limit) -> list[str]:
    """The target path's top-level entries; none when it does not exist yet."""
    try:
        out = tools.run(rclone("lsf", "--max-depth", "1", where), timeout=limit()).stdout
    except SystemContainerError as e:
        if "directory not found" in str(e).lower():
            return []
        raise ProbeError(f"could not list {spec.bucket}/{spec.path}: "
                         f"{summarise(str(e), spec)}") from e
    return [ln for ln in out.splitlines() if ln.strip()]


def _exercise(tools: SystemTools, spec: RemoteSpec, config: str, token: str,
              occupied: Occupied, limit: Limit) -> ProbeResult:
    def rclone(*args: str) -> list[str]:
        return ["rclone", *args, "--config", config]
    bucket = f"{spec.name}:{spec.bucket}"
    target = f"{bucket}/{spec.path}/.boxmunge-probe-{token}"
    payload = f"boxmunge backup-remote probe {token}\n"
    _step(f"list bucket {spec.bucket}", spec,
          lambda: tools.run(rclone("lsd", bucket), timeout=limit()))
    entries = _entries(tools, spec, rclone, f"{bucket}/{spec.path}", limit)
    if entries and not occupied(entries):
        raise ProbeDeclined(f"{spec.bucket}/{spec.path} already holds entries, and going on "
                         f"was not confirmed")
    _step(f"write a test file under {spec.bucket}/{spec.path}", spec,
          lambda: _feed(tools, rclone("rcat", target), payload.encode(), limit))
    try:
        got = _step("read the test file back", spec,
                    lambda: tools.run(rclone("cat", target), timeout=limit()).stdout)
        if got != payload:
            raise ProbeError("the test file read back differs from what was written: the "
                             "remote is not storing files faithfully")
    except ProbeError as e:
        raise ProbeError(f"{e}{_cleanup(tools, rclone, target)}") from e
    try:
        _step("delete the test file", spec,
              lambda: tools.run(rclone("deletefile", target), timeout=limit()))
    except ProbeTimedOut as e:
        raise ProbeError(f"{e}{_cleanup(tools, rclone, target)}") from e
    except ProbeError as e:
        if spec.max_age is not None:
            raise ProbeError(f"{e}. With a max age boxmunge deletes expired snapshots, so "
                             f"the key needs delete permission (or let the bucket expire "
                             f"them: --lifecycle-external). The test file {target} "
                             f"is still there") from e
        return ProbeResult(left_behind=target)
    return ProbeResult()


def _cleanup(tools: SystemTools, rclone: Callable[..., list[str]], target: str) -> str:
    try:
        tools.run(rclone("deletefile", target), timeout=STEP_TIMEOUT)
        return ""
    except SystemContainerError:
        return f". The test file {target} could not be deleted either"
