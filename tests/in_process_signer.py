# SPDX-License-Identifier: Apache-2.0
"""Root's backup signer, run in process in place of its sudo hop.

For tests marked `real_signer`: signer_client runs as it does on a box, but
its `sudo -n <wrapper> ...` (or a root caller's `<wrapper> ...`) runs
backup_sign_entry.run here, with euid 0 and the test user as deploy
(SUDO_UID), as tests/test_backup_sign_entry.py runs it. Only the hop is
replaced: the client's argv, exit-code mapping and parsing, and the
signer's own checks, key and ssh-keygen are the real ones.
"""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import types

import pytest

from boxmunge import backup_sign_entry, signer_client
from boxmunge.paths import BoxPaths


def use_in_process_signer(monkeypatch: pytest.MonkeyPatch, paths: BoxPaths) -> list[list[str]]:
    """Route signer_client's calls to the signer to backup_sign_entry.run.
    Returns the list each call's signer argv is appended to."""
    wrapper = str(paths.backup_sign_wrapper)
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        assert wrapper in argv, f"signer_client ran something other than the signer: {argv}"
        args = argv[argv.index(wrapper) + 1:]
        calls.append(args)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = backup_sign_entry.run(args, {"SUDO_UID": str(os.getuid())}, paths, 0)
            out.flush()
        return subprocess.CompletedProcess(argv, int(rc), out.buffer.getvalue(),
                                           err.getvalue().encode())

    fake = types.SimpleNamespace(**{n: getattr(subprocess, n) for n in dir(subprocess)
                                    if not n.startswith("__")})
    fake.run = run
    monkeypatch.setattr(signer_client, "subprocess", fake)
    return calls
