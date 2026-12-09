# SPDX-License-Identifier: Apache-2.0
"""Put the installer on the server and run it, showing progress."""

from __future__ import annotations

import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import TextIO

from boxmunge_cli.server_setup.args import NO_EMAIL_SINCE
from boxmunge_cli.server_setup.progress import format_elapsed, parse_marker, render_progress_bar
from boxmunge_cli.server_setup.release import INSTALLER, VerifiedInstaller
from boxmunge_cli.server_setup.remote import Target

_REMOTE_TMP = re.compile(r"/tmp/boxmunge-setup\.[A-Za-z0-9]+")

# Constant scripts run with `sh -c SCRIPT sh ARGS...`: the workdir, digest and
# installer arguments arrive as positional parameters, never as shell text.
_RUN_VERIFIED = f"""\
dir=$1; sum=$2; shift 2
cd "$dir" || exit 1
if ! printf '%s  %s\\n' "$sum" {INSTALLER} | sha256sum -c --quiet -; then
    echo "ERROR: uploaded installer does not match the verified checksum" >&2
    rm -rf "$dir"; exit 1
fi
bash {INSTALLER} "$@"; rc=$?
rm -rf "$dir"; exit $rc
"""
_RUN_LOCAL_BUNDLE = """\
dir=$1; shift
cd "$dir" && mkdir release && tar xzf release.tar.gz -C release --strip-components=1 \
    || { rm -rf "$dir"; exit 1; }
bash release/install.sh "$@"; rc=$?
rm -rf "$dir"; exit $rc
"""


class InstallError(Exception):
    """Raised when the installer cannot be put on the server."""


def make_remote_workdir(target: Target) -> str:
    """Create a private temp dir on the server, owned by the login user."""
    argv = ["sh", "-c", "umask 077 && mktemp -d /tmp/boxmunge-setup.XXXXXXXX"]
    result = subprocess.run(target.ssh(argv), stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, check=False)
    workdir = result.stdout.strip()
    if result.returncode != 0 or not _REMOTE_TMP.fullmatch(workdir):
        raise InstallError(f"Could not create a temp dir on the server: "
                           f"{(result.stderr or result.stdout).strip()}")
    return workdir


def upload_verified_installer(target: Target, installer: VerifiedInstaller) -> list[str]:
    """Upload the installer; return the argv prefix that re-checks and runs it.

    The digest is checked again on the server, so a corrupted or swapped
    upload never runs. Append the installer's own arguments to the prefix.
    """
    workdir = make_remote_workdir(target)
    scp = target.scp(str(installer.path), f"{workdir}/{INSTALLER}")
    if subprocess.run(scp, stdin=subprocess.DEVNULL, check=False).returncode != 0:
        raise InstallError("Failed to upload the installer.")
    return ["sh", "-c", _RUN_VERIFIED, "sh", workdir, installer.sha256]


def upload_local_bundle(target: Target, bundle: str) -> list[str]:
    """Development path: upload an unverified local bundle; return the run argv prefix."""
    print("WARNING: --local-bundle installs an unsigned, unverified local build. "
          "Use it only for development.", file=sys.stderr)
    workdir = make_remote_workdir(target)
    if subprocess.run(target.scp(bundle, f"{workdir}/release.tar.gz"),
                      stdin=subprocess.DEVNULL, check=False).returncode != 0:
        raise InstallError("Failed to upload the local bundle.")
    return ["sh", "-c", _RUN_LOCAL_BUNDLE, "sh", workdir]


_STARTING = "Starting the installer on the server"


def run_with_progress(argv: list[str], *, out: TextIO | None = None, tick: float = 1.0,
                      heartbeat: float = 30.0) -> int:
    """Run the install over ssh, rendering progress markers; dump the log on failure.

    A silent step must never look hung. On a terminal the bar line is redrawn
    every `tick` seconds with the time spent in the current step. Elsewhere
    (logs, agents) there are no redraws: a line when a step starts and a
    "still working" line every `heartbeat` seconds. The installer's output is
    read on a thread so the display moves even while the server is quiet.
    """
    out = out if out is not None else sys.stdout
    tty = out.isatty()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace")
    lines: queue.Queue[str | Exception | None] = queue.Queue()

    def read() -> None:
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                lines.put(line)
        except Exception as e:  # handed to the main loop, never left to hang it
            lines.put(e)
        else:
            lines.put(None)
    threading.Thread(target=read, daemon=True).start()

    log_buffer: list[str] = []
    step = None  # (current, total, description) of the latest marker
    step_started = last_shown = time.monotonic()
    drew = False

    def show() -> None:
        nonlocal drew, last_shown
        now = time.monotonic()
        last_shown = now
        spent = now - step_started
        if step is None:
            text = f"{_STARTING}... {format_elapsed(spent)}"
        else:
            text = render_progress_bar(*step, elapsed=spent)
        if tty:
            # Erase the old line first, and keep to one terminal row: a wrapped
            # line cannot be redrawn with \r.
            out.write("\r\x1b[K" + text[:shutil.get_terminal_size().columns - 1])
        else:
            out.write(f"  still working: {step[2] if step else _STARTING} "
                      f"({format_elapsed(spent)})\n")
        out.flush()
        drew = True

    if tty:
        show()
    else:
        out.write(f"{_STARTING}...\n")
    try:
        while True:
            try:
                line = lines.get(timeout=tick)
            except queue.Empty:
                line = ""
            else:
                if line is None:
                    break
                if isinstance(line, Exception):
                    raise line
                line = line.rstrip("\n")
                log_buffer.append(line)
                marker = parse_marker(line)
                if marker:
                    step, step_started = marker, time.monotonic()
                    if tty:
                        show()
                    else:
                        out.write(render_progress_bar(*marker) + "\n")
                        out.flush()
                        last_shown = step_started
            if time.monotonic() - last_shown >= (tick if tty else heartbeat):
                show()
    except BaseException:  # Ctrl-C, a failed write, a reader error: leave nothing running
        proc.terminate()
        proc.wait()
        if tty and drew:
            out.write("\n")
        raise
    proc.wait()
    if tty and drew:
        out.write("\n")
    if proc.returncode != 0:
        print("\nERROR: Server setup failed. Full log:\n", file=sys.stderr)
        print("\n".join(log_buffer), file=sys.stderr)
        if any("Unknown argument: --no-version-check" in line for line in log_buffer):
            print("\nERROR: this boxmunge release predates --no-version-check. Install a "
                  "release that has it (--release vX.Y.Z), or install without the flag "
                  "and set version_check.enabled: false in boxmunge.yml as root.",
                  file=sys.stderr)
        if any("--email is required" in line for line in log_buffer):
            print(f"\nERROR: this boxmunge release predates {NO_EMAIL_SINCE} and needs an "
                  f"email address. Pass --email you@example.com, or install "
                  f"--release v{NO_EMAIL_SINCE} or later, which needs none.",
                  file=sys.stderr)
        return 1
    return 0
