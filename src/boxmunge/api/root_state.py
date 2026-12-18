# SPDX-License-Identifier: Apache-2.0
"""Private UI state owned by the host service, with checked descriptor reads."""
import fcntl
import os
import stat
import time
from contextlib import contextmanager

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.lock_file import LockFile, LockBusy
from boxmunge.state import StateError

OWNER = 0
GROUP = 0
_LEGACY = ("passkeys.json", "ui-ceremonies.json", "ui-sessions.json", "ui-digest.json")


def _check(fd, owner, *, directory=False):
    st = os.fstat(fd)
    mode = 0o700 if directory else 0o600
    if st.st_uid != owner or stat.S_IMODE(st.st_mode) != mode:
        raise StateError("UI state has an unexpected owner or mode. Inspect config/ui-state as supervisor before restarting the UI services.")


def directory(paths):
    owner = OWNER
    parent = open_dir_path(paths.config)
    try:
        st = os.fstat(parent)
        if st.st_uid != owner or st.st_mode & 0o022:
            raise StateError("UI state needs a supervisor-owned config directory without group or other write permission.")
        try:
            os.mkdir("ui-state", mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        fd = open_dir_path(paths.config / "ui-state")
        try:
            _check(fd, owner, directory=True)
        finally:
            os.close(fd)
    finally:
        os.close(parent)
    for name in _LEGACY:
        # Do not turn an older, shared copy into trusted state implicitly.
        try:
            fd = open_regular_nofollow(paths.state / name, os.O_RDONLY)
        except FileNotFoundError:
            continue
        else:
            os.close(fd)
        raise StateError("Older UI state is present in state/. Move the passkeys.json, ui-ceremonies.json, ui-sessions.json and ui-digest.json files aside as supervisor, then run ui enroll and sign in again.")
    return paths.config / "ui-state"


def path(paths, name):
    return directory(paths) / name


def read(file, *, limit, owner=None):
    owner = OWNER if owner is None else owner
    parent = open_dir_path(file.parent)
    try:
        _check(parent, owner, directory=True)
        try:
            fd = open_regular_nofollow(file.name, os.O_RDONLY, dir_fd=parent)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            _check(stream.fileno(), owner)
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise StateError("UI state exceeds its size limit. Inspect it as supervisor.")
            return data.decode("utf-8")
    finally:
        os.close(parent)


def version(file):
    """Checked file identity for a cache of private state; no content is trusted by path."""
    parent = open_dir_path(file.parent)
    try:
        _check(parent, OWNER, directory=True)
        try:
            fd = open_regular_nofollow(file.name, os.O_RDONLY, dir_fd=parent)
        except FileNotFoundError:
            return None
        try:
            _check(fd, OWNER)
            st = os.fstat(fd)
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def write(file, text, *, owner=None):
    owner = OWNER if owner is None else owner
    parent = open_dir_path(file.parent)
    try:
        _check(parent, owner, directory=True)
    finally:
        os.close(parent)
    atomic_write_bytes(file, text.encode(), mode=0o600, owner=(owner, GROUP), refuse_link=True)


@contextmanager
def lock(file, *, owner=None, blocking=True, timeout=None):
    owner = OWNER if owner is None else owner
    parent = open_dir_path(file.parent)
    try:
        _check(parent, owner, directory=True)
    finally:
        os.close(parent)
    def setup(fd, _):
        if os.fstat(fd).st_uid != owner:
            raise StateError("UI state lock has an unexpected owner. Inspect config/ui-state as supervisor.")
        os.fchmod(fd, 0o600)
    with LockFile(file, create_dir=False, setup=setup) as held:
        deadline = time.monotonic() + timeout if timeout is not None else None
        while not held.acquire(fcntl.LOCK_EX | (0 if blocking and deadline is None else fcntl.LOCK_NB)):
            if deadline is None or time.monotonic() >= deadline:
                raise LockBusy(str(file))
            time.sleep(min(.02, max(0, deadline - time.monotonic())))
        yield


def prune_claims(directory):
    """A day exceeds every admission lifetime, including clock tolerance."""
    import re
    import time
    from boxmunge.api.jobs import JOB_ID_PATTERN
    changed = False
    for name in os.listdir(directory):
        if not re.fullmatch(JOB_ID_PATTERN + r"\.(?:app-request|admission-claim)\.json", name):
            continue
        try:
            st = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (stat.S_ISREG(st.st_mode) and st.st_uid == OWNER and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_mtime < time.time() - 86400):
            try:
                os.unlink(name, dir_fd=directory)
                changed = True
            except FileNotFoundError:
                pass
    if changed:
        os.fsync(directory)
