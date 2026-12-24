# SPDX-License-Identifier: Apache-2.0
"""The key files sshd reads for deploy, rendered from the access store.

`deploy.keys`, in root's /etc/boxmunge/ssh, holds the owner's keys. It is outside
the release slots, so the owner's keys work whichever release is live.

`project.keys` holds every other key, inside the slot of the release that renders
it, and sshd reads it through env-active. A release from before project keys has no
such file in its slot, so the switch to that slot is what takes the project keys
away from sshd. Nothing has to run for it. bin/boxmunge-shell asks the same of a
connection that was already open (bootstrap/install-ssh.sh).

Each line has `restrict`, so later OpenSSH features stay off too, and `pty`, which
the interactive shell needs and `restrict` alone would turn off. A `command=` would
do nothing here: the drop-in's ForceCommand is used instead of it.
"""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

from boxmunge import plugin_policy
from boxmunge.access import store, version1
from boxmunge.access.ids import AccessFileError, IdKind, parse_public_key, parse_time
from boxmunge.access.view import AccessView
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, read_bytes_nofollow
from boxmunge.paths import DEFAULT_ROOT

PROJECT_KEYS = "project.keys"
SLOTS = ("env-a", "env-b")
RENDER_COMMAND = "sudo boxmunge-server access render"
IMPORT_COMMAND = "sudo boxmunge-server access import-keys"
MODE = 0o644
_HEADER = "# Written by boxmunge from {access}. Do not edit: the next render replaces it.\n"
_EXPIRY = "%Y%m%d%H%M%SZ"
_LINE = re.compile(r'restrict,pty(?:,expiry-time="(\d{14}Z)")? (\S+) (\S+) (\S+)')


def running_slot(paths) -> Path:
    """The slot this code runs from. During an upgrade that is not the live one."""
    slot = Path(sys.prefix).resolve()
    if slot.parent == paths.root.resolve() and slot.name in SLOTS:
        return slot
    if paths.root == DEFAULT_ROOT:
        raise AccessFileError(f"The SSH keys were not written: this runs from {slot}, not from a release under "
                              f"{paths.root}. Run it as: {RENDER_COMMAND}")
    return paths.root / SLOTS[0]


def _line(key: str, row) -> str:
    expires = f',expiry-time="{parse_time(row.expires_at).strftime(_EXPIRY)}"' if row.expires_at else ""
    return f"restrict,pty{expires} {row.public_key} {key}"


def _in_force(view: AccessView) -> tuple[list[str], list[str]]:
    """The lines for the owner's keys and for the others."""
    owner, others, now = [], [], store.now()
    for key, row in view.access.credentials.items():
        if view.credential_refusal(key, now) is None:
            (owner if row.principal == view.access.owner else others).append(_line(key, row))
    return owner, others


def _text(paths, lines: list[str]) -> bytes:
    body = (_HEADER.format(access=paths.access_file) + "".join(f"{line}\n" for line in lines)).encode()
    if parse(body, "the rendered keys") != lines:
        raise AccessFileError("The SSH keys were not written: what was rendered does not read back the same.")
    return body


def parse(data: bytes, where) -> list[str]:
    """The key lines of one rendered file. AccessFileError for a line that render cannot have made."""
    found = []
    for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        match = _LINE.fullmatch(line)
        try:
            if not match:
                raise ValueError("it is not in the form render writes")
            parse_public_key(match[2], match[3])
            if not match[4].startswith(f"{IdKind.CREDENTIAL.value}_"):
                raise ValueError("it does not end with a credential id")
        except ValueError as exc:
            raise AccessFileError(f"{where} line {number} cannot be used: {exc}") from exc
        found.append(line)
    return found


def _is_right(file: Path, body: bytes, owner: tuple[int, int]) -> bool:
    """Whether *file* is a plain file with this content, owner and mode. What cannot be
    read that way is not, and the write that follows then says why."""
    try:
        fd = open_regular_nofollow(file, os.O_RDONLY)
    except OSError:
        return False
    with os.fdopen(fd, "rb") as held:
        st = os.fstat(fd)
        return ((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_size) == (*owner, MODE, len(body))
                and held.read() == body)


def _write(paths, owner: bytes, others: bytes) -> None:
    root = plugin_policy.OWNER, plugin_policy.GROUP
    store.ensure_root_directory(paths.deploy_keys.parent, 0o755, root)
    for file, body in ((paths.deploy_keys, owner), (running_slot(paths) / PROJECT_KEYS, others)):
        if not _is_right(file, body, root):    # a file that changes stands in the next integrity report
            atomic_write_bytes(file, body, mode=MODE, owner=root, refuse_link=True)


def render(paths, view: AccessView) -> None:
    """Write both files. The caller holds the consent lock. A box without a deploy
    user has no deploy sessions, and gets none."""
    if version1.authorized_keys() is None:
        return
    owner, others = _in_force(view)
    if not owner:
        then = f"run: {IMPORT_COMMAND}" if store.migrated(paths) else "try again."
        raise AccessFileError(
            f"The SSH keys were not written: {paths.access_file} has no owner key in force, so its owner could not "
            f"sign in as deploy. {paths.deploy_keys} is unchanged. Put your public key in "
            f"{version1.authorized_keys()}, then {then}")
    _write(paths, _text(paths, owner), _text(paths, others))


def render_for_older(paths, view: AccessView) -> None:
    """The owner's keys and no others, before a release without project keys takes over. As
    in the authorized_keys it is given, that can be none: a key that was revoked stays so."""
    if version1.authorized_keys() is not None:
        _write(paths, _text(paths, _in_force(view)[0]), _text(paths, []))


def refresh(paths, *, timeout: float | None = None) -> None:
    """Render from the access file as it is now. TimeoutError when its lock is not free in *timeout* seconds."""
    with store.consent_lock(paths, timeout=timeout):
        render(paths, store.load_view(paths))


# --- health -------------------------------------------------------------------

def _held(file: Path) -> set[str]:
    """The lines of *file* that sshd still accepts."""
    now = store.now().strftime(_EXPIRY)
    lines = parse(read_bytes_nofollow(file), file)
    return {line for line in lines if (expiry := _LINE.fullmatch(line)[1]) is None or expiry > now}


def out_of_date(paths, view: AccessView) -> str | None:
    """How the files differ from what is in force, or None."""
    files = (paths.deploy_keys, running_slot(paths) / PROJECT_KEYS)
    for file, wanted in zip(files, _in_force(view), strict=True):
        try:
            held = _held(file)
        except (OSError, AccessFileError) as exc:
            return f"{file} cannot be used: {exc}"
        if missing := set(wanted) - held:
            return f"{file} lacks {len(missing)} of the keys in force"
        if extra := held - set(wanted):
            return f"{file} still has {len(extra)} that {'are' if len(extra) != 1 else 'is'} not in force"
    return None
