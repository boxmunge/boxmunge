# SPDX-License-Identifier: Apache-2.0
"""Health check: do the SSH keys sshd takes for deploy match the access store?

Three things can come apart: sshd's settings, the key files rendered from the store,
and the ~deploy/.ssh/authorized_keys that owners edited before 0.14.1. Every finding
is a warning. The owner can put each right, and going back to the previous release
would not: an error here could make a new release roll back for nothing.
"""
from __future__ import annotations

import subprocess

from boxmunge.access import keys_file, store, version1
from boxmunge.access.migration import KEY_ORIGIN
from boxmunge.access.view import AccessView
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_walk import running_as_root
from boxmunge.health_checks.sshd import KEY_FILES, SSHD
from boxmunge.paths import BoxPaths

NAME = "deploy-keys"
# What `sshd -T` must report for deploy, as bootstrap/sshd-hardening.sh checks.
SETTINGS = {
    "exposeauthinfo": "yes",
    "authorizedkeysfile": KEY_FILES,
    "authorizedkeyscommand": "none",
}


def _sshd(run) -> list[str]:
    ask = "user=deploy,host=localhost,addr=127.0.0.1"
    try:
        result = run([SSHD, "-T", "-C", ask], capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"sshd could not be asked where deploy's keys are: {exc}"]
    if result.returncode != 0:
        return [f"sshd could not be asked where deploy's keys are: {result.stderr.strip() or result.returncode}. "
                "`sudo sshd -t` names a config error"]
    found = dict(line.split(" ", 1) for line in result.stdout.splitlines() if " " in line)
    wrong = [f"{name} is {found.get(name, 'unset')}, not {value}" for name, value in SETTINGS.items()
             if found.get(name) != value]
    return [f"sshd does not take deploy's keys from the access store: {'; '.join(wrong)}. Remove the setting that "
            f"changes it (`sudo sshd -T -C {ask}` shows the result), or re-run the installer as root"] if wrong else []


def _old_file(view: AccessView) -> list[str]:
    """What changed in authorized_keys that sshd no longer sees."""
    file = version1.authorized_keys()
    if not file.exists():
        return []
    unread = f"{file} is not read since 0.14.1"
    try:
        lines, _notices = version1.read_keys(file)
    except (OSError, ValueError) as exc:
        return [f"{unread}, and has a line that cannot be imported: {exc}"]
    notes, listed = [], {line.key.fingerprint for line in lines}
    if new := [line.number for line in lines if view.credential_for_key(line.key.fingerprint) is None
               and view.newest_for_key(line.key.fingerprint, line.key.line) is None]:
        notes.append(f"{unread}, and has keys that are not enrolled (line {', '.join(map(str, new))}); import with "
                     f"`{keys_file.IMPORT_COMMAND}`")
    now = store.now()
    if gone := [f"{key} ({row.label})" for key, row in view.access.credentials.items()
                if row.origin == KEY_ORIGIN and row.fingerprint not in listed
                and view.credential_refusal(key, now) is None]:
        notes.append(f"{unread}: a key removed from it still works until it is revoked: {', '.join(gone)}. End one "
                     "with `sudo boxmunge-server access revoke ID`")
    return notes


def check_deploy_keys(paths: BoxPaths, run=subprocess.run) -> HealthCheck:
    if not running_as_root():
        return HealthCheck(NAME, "skip", "needs root to ask sshd; root's health timer checks it")
    if version1.authorized_keys() is None:
        return HealthCheck(NAME, "skip", "no deploy user")
    if not store.migrated(paths):
        return HealthCheck(NAME, "skip", "this box has no access file yet")
    notes = _sshd(run)
    try:
        view = store.load_view(paths)
        if stale := keys_file.out_of_date(paths, view):
            notes.append(f"{stale}. Render them again with `{keys_file.RENDER_COMMAND}`")
        notes += _old_file(view)
    except (OSError, ValueError) as exc:
        notes.append(f"deploy's keys could not be compared with the access file: {exc}")
    if notes:
        return HealthCheck(NAME, "warn", " | ".join(notes))
    return HealthCheck(NAME, "ok", "sshd takes deploy's keys from the access store, and they are up to date")
