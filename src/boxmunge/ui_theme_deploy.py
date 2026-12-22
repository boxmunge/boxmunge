# SPDX-License-Identifier: Apache-2.0
"""ui theme install/remove from the deploy shell, through root's fixed
boxmunge-ui helper, and the caller-owned check root applies to the package."""
import io
import os
import re
import shutil
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

from boxmunge.theme_package import ID
from boxmunge.ui_enable import run_helper

STDIN = "-"
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_MEMBERS = 256
# The helper's accepted package path (bootstrap/ui-enable.sh).
HELPER_PATH = re.compile(r"/[A-Za-z0-9._/-]{0,1023}")
LABEL = "ui theme"


def caller_uid():
    """Root reached through sudo reads only the caller's own files: the
    package must be owned by SUDO_UID. None when not root or root ran it
    directly (no SUDO_UID, or SUDO_UID 0)."""
    if os.geteuid() != 0:
        return None
    value = os.environ.get("SUDO_UID")
    if value is None or value == "0":
        return None
    if not (value.isascii() and value.isdigit()):
        raise ValueError(f"SUDO_UID is not a uid: {value!r}. Nothing was changed.")
    return int(value)


def helper_path(path):
    """The absolute path the helper accepts, or a refusal naming the rule."""
    absolute = os.path.abspath(path)
    parts = absolute.split("/")
    if (not HELPER_PATH.fullmatch(absolute) or ".." in parts
            or any(part.startswith("-") for part in parts)):
        raise ValueError(f"Theme package path {absolute!r} cannot be passed to root's helper: use an "
                         "absolute path of letters, digits, dots, underscores, hyphens and slashes "
                         "(at most 1024 characters, no .. component, no component starting with a "
                         "hyphen), or pipe a tar of the package: ui theme install - --yes < theme.tar. "
                         "Nothing was changed.")
    return absolute


def install(paths, package_dir):
    """Root's install of a package deploy has already validated and confirmed;
    root validates it again, reading only files this account owns."""
    run_helper(paths, LABEL, "theme", "install", helper_path(package_dir))


def remove(paths, identity):
    if not isinstance(identity, str) or not ID.fullmatch(identity):
        raise ValueError(f"Theme id {identity!r} must match [a-z][a-z0-9-]{{1,31}}. Nothing was changed.")
    run_helper(paths, LABEL, "theme", "remove", identity)


def _refuse(text):
    raise ValueError(f"Theme archive refused: {text}. Nothing was changed.")


@contextmanager
def stdin_package(stream=None):
    """Extract a tar of a theme package from stdin into a private temporary
    directory, as this (non-root) account; yields the package directory and
    removes it afterwards. The package is the archive's single top-level
    directory when it has exactly one and nothing else, else its top level."""
    stream = sys.stdin.buffer if stream is None else stream
    data = stream.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        _refuse(f"stdin is larger than {MAX_ARCHIVE} bytes")
    if not data:
        _refuse("stdin is empty; pipe a tar of the package, for example "
                "ui theme install - --yes < theme.tar")
    staging = tempfile.mkdtemp(prefix="boxmunge-theme-")
    try:
        target = Path(staging) / "in"
        target.mkdir(mode=0o700)
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except tarfile.TarError as exc:
            _refuse(f"stdin is not a tar archive ({exc})")
        with archive:
            members, total = [], 0
            for member in archive:
                if len(members) >= MAX_MEMBERS:
                    _refuse(f"more than {MAX_MEMBERS} entries")
                if not (member.isreg() or member.isdir()):
                    _refuse(f"{member.name}: only regular files and directories are accepted")
                total += member.size
                if total > MAX_ARCHIVE:
                    _refuse(f"contents larger than {MAX_ARCHIVE} bytes")
                members.append(member)
            try:
                archive.extractall(target, members=members, filter="data")
            except tarfile.TarError as exc:
                _refuse(str(exc))
        entries = os.listdir(target)
        root = target
        if len(entries) == 1 and (target / entries[0]).is_dir() and not (target / entries[0]).is_symlink():
            root = target / entries[0]
        package = Path(staging) / "package"
        os.rename(root, package)
        yield str(package)
    finally:
        shutil.rmtree(staging)


# --- root's records of a change asked for through sudo (the deploy route) ---

def caller_name():
    """sudo's caller for root's records: SUDO_USER, else uid:SUDO_UID."""
    return os.environ.get("SUDO_USER") or f"uid:{caller_uid()}"


def log_change(paths, verb, identity):
    """The operational log line for a theme change made through sudo."""
    from boxmunge.log import log_operation
    log_operation("ui", f"Theme {identity} {verb} from the deploy shell by {caller_name()}", paths,
                  detail={"theme": identity, "sudo_user": os.environ.get("SUDO_USER"),
                          "sudo_uid": caller_uid()})


def selected(paths):
    """The stored appearance selection, read under its lock."""
    from boxmunge.api import appearance, root_state
    with root_state.lock(root_state.path(paths, "appearance.lock")):
        return appearance.stored(paths).get("theme")


REPLACED_TITLE = "boxmunge: theme in use replaced"


@contextmanager
def replacing_selected(paths, identity):
    """Around root's install of `identity` while it is the selected theme: an
    accepted audit line first (no line, no install), a succeeded or failed
    line after, and a priority-0 notice once it is replaced. Not refused."""
    from boxmunge.api.audit import AuditLog, audit_record
    from boxmunge.notify import notify
    audit = AuditLog(paths.audit_log, create=False)
    principal = f"uid:{caller_uid()}"
    params = {"theme": identity, "selected": True, "sudo_user": os.environ.get("SUDO_USER"),
              "sudo_uid": caller_uid()}
    audit.append(audit_record(principal, "ui.theme.install", "accepted", params=params))
    try:
        yield
    except BaseException as exc:
        audit.append(audit_record(principal, "ui.theme.install", "failed", params=params,
                                  message=str(exc)[:500]))
        raise
    audit.append(audit_record(principal, "ui.theme.install", "succeeded", params=params))
    notify(paths, REPLACED_TITLE,
           f"Theme {identity}, currently in use, was replaced from the deploy shell "
           f"(by {caller_name()}).", component="ui", priority=0)
