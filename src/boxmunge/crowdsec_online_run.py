# SPDX-License-Identifier: Apache-2.0
"""The CrowdSec steps that need CrowdSec's servers, run at most once per
install or upgrade (crowdsec_online has the backoff).

bootstrap/crowdsec-acquis.sh runs this as root from the release's venv:

    <venv>/bin/python -I -m boxmunge.crowdsec_online_run <boxmunge root>

What is to do is read from the box, never asked of CrowdSec: a collection
boxmunge relies on whose file is missing from /etc/crowdsec/collections/
(with the hub index refreshed first, which installing one needs), and, while
online_api_credentials.yaml is still bootstrap/crowdsec.sh's placeholder,
the first setup the installer used to do (hub index, all three collections
reinstalled from it, then the central API registration). Steps an earlier
run left pending are added; the registration only while the placeholder is
still there, checked again right before `cscli capi register`, so credentials
or an opt-out written since are never overwritten. One run at a time
(upgrade-root/crowdsec-online.lock). Exit 0 when nothing is left to do,
DEGRADED when something is (this run's failure, an earlier one's wait or
another run holding the lock; the notice says which), 1 when the record
cannot be trusted or written, in which case the next run may not know to wait.
"""
from __future__ import annotations

import fcntl
import os
import re
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from boxmunge import crowdsec_online as online
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.lock_file import open_root_lock
from boxmunge.paths import DEFAULT_ROOT, BoxPaths
from boxmunge.root_record import RecordError

DEGRADED = 3
CROWDSEC_ETC = Path("/etc/crowdsec")
CAPI_FILE = "online_api_credentials.yaml"
# What bootstrap/crowdsec.sh writes before installing the package, so its
# postinst skips `cscli capi register` (Debian's README.Debian: a file holding
# only a comment). Any other content is the box's registration, or the
# operator's own opt-out, and is left alone.
CAPI_DEFERRED = ("# boxmunge: CrowdSec's central API registration is deferred to "
                 "install.sh's hub step (crowdsec_online_run)\n")
CSCLI_TIMEOUT = 300
# A collection install fetches ~45 hub items one by one (each its own request),
# which 300 s does not cover on a loaded or slow box; its bound scales to that.
COLLECTION_TIMEOUT = 900
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

Cscli = Callable[[list[str]], tuple[int, str]]


def capi_deferred(etc: Path = CROWDSEC_ETC) -> bool:
    """Whether the central API credentials are still crowdsec.sh's placeholder."""
    try:
        text = read_text_nofollow_or_none(etc / CAPI_FILE, limit=4096)
    except (OSError, UnicodeDecodeError):
        return False
    # Line endings aside (an editor's CRLF), byte for byte.
    return text is not None and text.replace("\r\n", "\n") == CAPI_DEFERRED


def _collection_present(etc: Path, name: str) -> bool:
    # cscli installs <vendor>/<name> as collections/<name>.yaml (a link into the hub).
    return os.path.lexists(etc / "collections" / f"{name.split('/', 1)[1]}.yaml")


def wanted(etc: Path = CROWDSEC_ETC, *, first_run: bool = True) -> list[str]:
    """The steps this box needs, from what is on it. The first setup's
    reinstall of every collection is wanted only on its `first_run`: once a
    run has recorded what is left of it, the record says what is pending."""
    deferred = capi_deferred(etc)
    missing = [c for c in online.COLLECTIONS
               if (deferred and first_run) or not _collection_present(etc, c)]
    steps = [online.HUB_INDEX, *(f"collection:{c}" for c in missing)] if missing else []
    return steps + ([online.CAPI_REGISTER] if deferred else [])


def _argv(step: str) -> list[str]:
    if step == online.HUB_INDEX:
        return ["hub", "update"]
    if step == online.CAPI_REGISTER:
        return ["capi", "register"]
    # --force: Debian's package enables linux and sshd from its offline hub
    # (cscli then refuses to replace a "tainted" item), and boxmunge's policy
    # taints base-http-scenarios, crowdsecurity/caddy's parent.
    return ["collections", "install", step.split(":", 1)[1], "--force"]


def cscli(args: list[str]) -> tuple[int, str]:
    """Run cscli once; (exit status, what it printed). A timeout or a missing
    cscli is a failure like any other, never retried here."""
    limit = COLLECTION_TIMEOUT if args[:2] == ["collections", "install"] else CSCLI_TIMEOUT
    try:
        done = subprocess.run(["cscli", *args], capture_output=True, text=True, check=False,
                              timeout=limit, stdin=subprocess.DEVNULL,
                              env={"PATH": _PATH, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return 124, f"`cscli {' '.join(args)}` timed out after {limit}s"
    except OSError as e:
        return 127, f"`cscli {' '.join(args)}` could not run: {e}"
    return done.returncode, (done.stdout + done.stderr).strip()


_ERROR_LINE = re.compile(r"level=(fatal|error)|\b(FATA|ERRO)\b")


def _last_line(output: str) -> str:
    """The last error line cscli printed, else its last line: a warning after
    the error must not hide it."""
    lines = [line for line in output.splitlines() if line.strip()]
    errors = [line for line in lines if _ERROR_LINE.search(line)]
    return (errors or lines or [""])[-1]


def run(paths: BoxPaths, *, etc: Path = CROWDSEC_ETC, call: Cscli = cscli,
        now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    try:
        lock = _lock(paths)
    except OSError as e:   # RootLockDirError and PermissionError among them
        return _refuse(e)
    if lock is None:
        print("CrowdSec: another install.sh run is in its hub step; this one skipped it and "
              "did not contact CrowdSec's servers.")
        return DEGRADED
    try:
        # Read under the lock: a run that recorded a refusal just before is seen.
        try:
            state = online.read(paths)
        except (RecordError, OSError) as e:
            return _refuse(e)
        return _run_locked(paths, etc, call, now, state)
    finally:
        os.close(lock)


def _refuse(e: Exception) -> int:
    print(f"ERROR: CrowdSec: {e}. CrowdSec's servers were not contacted; fix that, then "
          f"run install.sh again.", file=sys.stderr)
    return 1


def _lock(paths: BoxPaths) -> int | None:
    fd = open_root_lock(paths, paths.upgrade_root / "crowdsec-online.lock")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _steps(etc: Path, state: online.Degraded | None) -> list[str]:
    first_run = state is None or state.error_class == online.UNREADABLE
    steps = set(wanted(etc, first_run=first_run)) | set(state.pending if state else ())
    if not capi_deferred(etc):
        steps.discard(online.CAPI_REGISTER)   # registered, or opted out, since
    return sorted(steps, key=online.STEPS.index)


def _run_locked(paths: BoxPaths, etc: Path, call: Cscli, now: datetime,
                state: online.Degraded | None) -> int:
    fixed = online.reanchored(state, now) if state is not None else None
    if fixed is not None:
        if fixed.error_class == online.UNREADABLE:
            online.touch_unreadable(paths, now)
        elif not _record(paths, fixed):
            return 1
        print("CrowdSec: the record of the last failure is dated in the future (the clock "
              "was or is wrong); it now counts from this run.")
        state = fixed
    steps = _steps(etc, state)
    if not steps:
        if state is not None:
            online.clear(paths)
        return 0
    if state is not None and state.waiting(now):
        print(online.message(state, now, attempted=False))
        return DEGRADED
    for i, step in enumerate(steps):
        if step == online.CAPI_REGISTER and not capi_deferred(etc):
            continue   # written since this run started: never register over it
        status, output = call(_argv(step))
        if status != 0:
            state = online.failed(state, now, online.classify(output),
                                  f"{online.describe(step)}: {_last_line(output)}",
                                  tuple(steps[i:]))
            print(online.message(state, now, attempted=True))
            return DEGRADED if _record(paths, state) else 1
        print(f"  CrowdSec: {online.describe(step)}: done")
    online.clear(paths)
    return 0


def _record(paths: BoxPaths, state: online.Degraded) -> bool:
    try:
        online.write(paths, state)
    except (OSError, RecordError) as e:
        print(f"ERROR: CrowdSec: the failure could not be recorded ({e}), so the next run "
              f"does not know to wait; do not run install.sh again before "
              f"{state.next_attempt_at.isoformat()}.", file=sys.stderr)
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print("Usage: python -I -m boxmunge.crowdsec_online_run [<boxmunge root>]",
              file=sys.stderr)
        return 2
    return run(BoxPaths(Path(args[0]) if args else DEFAULT_ROOT))


if __name__ == "__main__":
    sys.exit(main())
