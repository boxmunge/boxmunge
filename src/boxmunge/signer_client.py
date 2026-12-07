# SPDX-License-Identifier: Apache-2.0
"""How callers reach the root backup signer (backup_sign_entry).

Every caller goes through bin/boxmunge-backup-sign, root's wrapper. deploy
runs `sudo -n <wrapper> ...`, which its sudo rule permits; a refusal by sudo
itself names the fix (upgrade_shim.sudo_refusal). Root runs the wrapper
directly, with every SUDO_* variable dropped from the environment it passes
(root_env): root reached through `sudo boxmunge prod-deploy` still carries
the supervisor's SUDO_UID, which the signer would otherwise log as the
caller (and refuse, were it not all digits). This module is the one place
that environment is built.

The signer only prints; the caller publishes the sidecar it returns.
"""
from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass

from boxmunge.backup_sign_entry import PROG, SignerExit
from boxmunge.backup_signing import SignatureRefused, parse_sidecar, time_limit
from boxmunge.fs_walk import running_as_root
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line
from boxmunge.upgrade_shim import stderr_tail, sudo_refusal

ENTRY = "the backup signer"
CHECK_TIMEOUT = 60
MARGIN = 30   # seconds the client waits past the signer's own limit
REINSTALL = ("the installer writes it: upgrade, or run the release's install.sh as root "
             "(INSTALL.md)")
_FIX = {
    SignerExit.USAGE: "this is a boxmunge defect: report it with the message",
    SignerExit.REFUSED_INPUT: "nothing was signed; the message names what was wrong",
    SignerExit.CALLER_REFUSED: "only root and the deploy user may ask for backup signatures",
    SignerExit.KEY: "fix the signing key as the message says",
    SignerExit.CONFIG: "fix boxmunge.yml as the message says",
    SignerExit.IO: "check the disk and retry",
    SignerExit.TIMEOUT: "check the disk and the box's load, then retry",
}


class SignerError(Exception):
    """The signer did not sign: `cause` says why, `fix` what to do."""

    def __init__(self, cause: str, fix: str) -> None:
        super().__init__(f"{cause}. {fix}")
        self.cause = cause
        self.fix = fix


@dataclass(frozen=True)
class SignerInfo:
    box: str
    fingerprint: str
    public_key: str


def root_env(environ: Mapping[str, str]) -> dict[str, str]:
    """`environ` without any SUDO_* variable: for a root caller."""
    return {k: v for k, v in environ.items() if not k.startswith("SUDO_")}


def _run(paths: BoxPaths, args: list[str], timeout: float) -> bytes:
    wrapper = str(paths.backup_sign_wrapper)
    if running_as_root():
        argv, env = [wrapper, *args], root_env(os.environ)
    else:
        argv, env = ["sudo", "-n", wrapper, *args], None
    try:
        proc = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise SignerError(f"{ENTRY} did not answer within {timeout:.0f} seconds",
                          _FIX[SignerExit.TIMEOUT]) from None
    except OSError as e:
        raise SignerError(f"cannot run {wrapper}: {e.strerror}", REINSTALL) from None
    if proc.returncode == 0:
        return proc.stdout
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if (hint := sudo_refusal(stderr, entry=ENTRY)) is not None:
        raise SignerError(f"sudo refused {ENTRY}", hint)
    said = [s for s in stderr.splitlines() if s.startswith(f"{PROG}: ")]
    try:
        fix = _FIX[SignerExit(proc.returncode)]
    except ValueError:
        fix = f"if {wrapper} is missing, {REINSTALL}"
    raise SignerError(f"{ENTRY} refused (exit {proc.returncode}): "
                      f"{line(said[-1]) if said else stderr_tail(stderr)}", fix)


def check(paths: BoxPaths) -> SignerInfo:
    """The signer's key and record work: its fingerprint and box ID. Raises SignerError."""
    out = _run(paths, ["check"], CHECK_TIMEOUT)
    try:
        doc = json.loads(out)
        if not isinstance(doc, dict) or set(doc) != {"box", "fingerprint", "public_key"} \
                or not all(isinstance(v, str) for v in doc.values()):
            raise ValueError
    except ValueError:
        raise SignerError(f"{ENTRY}'s check printed something other than its JSON answer",
                          _FIX[SignerExit.USAGE]) from None
    return SignerInfo(**doc)


def sign(paths: BoxPaths, project: str, temp: str, final: str) -> bytes:
    """The sidecar for projects/<project>/backups/<temp>, to be published as
    <final>.sig with <final>. Raises SignerError."""
    try:
        size = os.lstat(paths.project_backups(project) / temp).st_size
    except OSError as e:
        raise SignerError(f"cannot sign {temp}: {e.strerror}", _FIX[SignerExit.REFUSED_INPUT]
                          ) from None
    out = _run(paths, ["sign", project, temp, final], time_limit(size) + MARGIN)
    try:
        parse_sidecar(out)
    except SignatureRefused as e:
        raise SignerError(f"{ENTRY} printed something that is not a signature file ({e})",
                          _FIX[SignerExit.USAGE]) from None
    return out
