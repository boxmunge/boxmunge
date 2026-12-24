# SPDX-License-Identifier: Apache-2.0
"""What a project key's release command was checked against.

commands/release_check checks a release before a project key's command runs
it. The pin carries what was checked to the release core, which runs later
and often in another process: the commit, the bundle's sha256, the staged
release or the previous release, and the project's state at the check. The
core holds the project lock, compares, and refuses when anything differs, so
only what was checked is ever installed or run. A refused command changes
nothing; running it again checks what is there now.

The pin also names who asked, and the release is recorded under that id
(deploy_meta), whatever route the core was called by.

An owner's command has no pin, and then every function here leaves the core
exactly as it is.

The pin travels in ENV_VAR to a `boxmunge-server` subprocess (cmd_* reads it
with from_environment) or, for a caller in the same process, through
applied(). The login shell clears its client's environment before it adds
anything, so a client cannot set it. The shell also sets SESSION_VAR for a
project key's subprocess; a release command that finds it without a pin was
never checked, and refuses.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Iterator

from boxmunge import bundle
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_tree import rmtree_nofollow
from boxmunge.git_slot import GitRefError
from boxmunge.intake import IntakeError
from boxmunge.log import log_error
from boxmunge.release import load_previous_release
from boxmunge.staged_release import load_slot, release_dir, slot_dir

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

ENV_VAR = "BOXMUNGE_RELEASE_PIN"
SESSION_VAR = "BOXMUNGE_PROJECT_SESSION"   # set for a project key's subprocess, never the owner's

# The commands that install or run a release, and what each may be pinned to.
KINDS = {
    "stage": frozenset({"bundle", "git"}),
    "prod-deploy": frozenset({"bundle", "git", "installed"}),
    "promote": frozenset({"staged"}),
    "rollback": frozenset({"previous"}),
}


class PinError(ValueError):
    """The pin is malformed, or belongs to another command."""


@dataclass(frozen=True)
class ReleasePin:
    form: str
    project: str
    kind: str
    ref: str              # bundle name, commit sha, or the release's own ref
    state: str            # api.plans.state_token at the check
    requester: str        # the API principal id of the key that asked
    bundle_sha256: str = ""
    slot: str = ""        # the staged release's id
    code: str = ""        # tree_fingerprint of the staged or previous release
    snapshot: str = ""    # the data snapshot a rollback restores

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if not isinstance(value, str):
                raise PinError(f"{name} is not text")
        if self.kind not in KINDS.get(self.form, frozenset()):
            raise PinError(f"{self.form!r} cannot be pinned to {self.kind!r}")
        if not (self.project and self.ref and self.state and self.requester):
            raise PinError("the project, release, state or requester is missing")
        if self.kind == "bundle" and not self.bundle_sha256:
            raise PinError("the bundle's sha256 is missing")

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def from_json(text: str) -> ReleasePin:
    try:
        return ReleasePin(**json.loads(text))
    except PinError:
        raise
    except (TypeError, ValueError) as e:
        raise PinError(str(e)) from e


_ACTIVE: ContextVar[ReleasePin | None] = ContextVar("release_pin", default=None)


@contextmanager
def applied(pin: ReleasePin) -> Iterator[None]:
    """Hold the release cores called in this block to `pin`."""
    token = _ACTIVE.set(pin)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def requester() -> str | None:
    """The principal id the pin in force was made for; None without a pin."""
    pin = _ACTIVE.get()
    return None if pin is None else pin.requester


@contextmanager
def from_environment(form: str, project: str) -> Iterator[None]:
    """applied() with the pin in ENV_VAR, or nothing when there is none. Both
    variables are removed, so nothing the command starts inherits them. Exits
    1 for a pin that cannot be read or was made for another command, and for
    a project key's session without one."""
    text, session = os.environ.pop(ENV_VAR, None), os.environ.pop(SESSION_VAR, None)
    if text is None and session is None:
        yield
        return
    try:
        if text is None:
            raise PinError("there is none, and a project key's release needs one")
        pin = from_json(text)
        if (pin.form, pin.project) != (form, project):
            raise PinError(f"it was made for '{pin.form} {pin.project}'")
    except PinError as e:
        print(f"ERROR: {form} {project} refused: its release check cannot be used: {e}. "
              f"Nothing was changed.", file=sys.stderr)
        sys.exit(1)
    with applied(pin):
        yield


def _changed(what: str) -> str:
    return (f"{what} after this command was checked. Nothing was changed. Run the command "
            f"again to check it as it is now.")


def holds(paths: BoxPaths, project: str, form: str, *, redeploy: bool = False) -> bool:
    """Whether the project is still as the pin found it; prints why not.
    Called first by each release core, under the project lock. True without
    a pin."""
    pin = _ACTIVE.get()
    if pin is None:
        return True
    try:
        problem = _difference(paths, project, form, redeploy, pin)
    except Exception as e:  # noqa: BLE001 - what cannot be compared is refused
        problem = (f"What was checked cannot be compared with what is there now "
                   f"({type(e).__name__}: {e}). Nothing was changed.")
    if problem is None:
        return True
    print(f"ERROR: {form} {project} refused: {problem}", file=sys.stderr)
    log_error(form, f"Refused: {problem}", paths, project=project)
    return False


def _difference(paths: BoxPaths, project: str, form: str, redeploy: bool,
                pin: ReleasePin) -> str | None:
    from boxmunge.api.plans import state_token
    if (pin.form, pin.project) != (form, project) or redeploy != (pin.kind == "installed"):
        return f"The release check was made for '{pin.form} {pin.project}' ({pin.kind})."
    if pin.kind == "staged":
        meta = load_slot(paths, project)
        if meta is None or (meta.id, meta.ref) != (pin.slot, pin.ref):
            return _changed("The staged release was replaced")
        # A git release is installed from its commit, never from the slot's files.
        if meta.kind != "git" and tree_fingerprint(release_dir(slot_dir(paths, project))) != pin.code:
            return _changed("The staged release's files changed")
    elif pin.kind == "previous":
        previous = load_previous_release(paths, project)
        if previous is None or (previous.ref, previous.data_snapshot) != (pin.ref, pin.snapshot):
            return _changed("The release to roll back to was replaced")
        if tree_fingerprint(previous.tree) != pin.code:
            return _changed("The files of the release to roll back to changed")
    # The installed policy the release was compared with, the recorded image
    # digests, an open install, a pause or a quarantine.
    if state_token({"project": project}, paths) != pin.state:
        return _changed(f"'{project}' changed")
    return None


def bundle_name(ref: str | None) -> str | None:
    """The inbox bundle to take: the checked one's full name, else `ref`."""
    pin = _ACTIVE.get()
    return pin.ref if pin is not None and pin.kind == "bundle" else ref


@contextmanager
def checked_bundle(bundle_path: Path) -> Iterator[Path]:
    """The bundle to read. With a pin, a private copy whose bytes are the
    checked ones, or IntakeError; the inbox name is not read again. Without
    one, `bundle_path` itself."""
    pin = _ACTIVE.get()
    if pin is None:
        yield bundle_path
        return
    with private_copy(bundle_path) as (copy, sha256):
        if (pin.kind, pin.ref, pin.bundle_sha256) != (
                "bundle", bundle_path.name.removesuffix(".tar.gz"), sha256):
            raise IntakeError(_changed(f"The bundle {bundle_path.name} was replaced"))
        yield copy


@contextmanager
def private_copy(bundle_path: Path) -> Iterator[tuple[Path, str]]:
    """(a copy of the bundle nobody else can reach, the sha256 of its bytes).
    The inbox file is opened once, and hashed as it is copied."""
    scratch = Path(tempfile.mkdtemp(prefix="boxmunge-checked-", dir=bundle.BUNDLE_SCRATCH))
    try:
        copy, digest = scratch / bundle_path.name, hashlib.sha256()
        try:
            with (os.fdopen(open_regular_nofollow(bundle_path, os.O_RDONLY), "rb") as source,
                  copy.open("xb") as out):
                while chunk := source.read(1 << 20):
                    digest.update(chunk)
                    out.write(chunk)
        except OSError as e:
            raise IntakeError(f"cannot copy the bundle {bundle_path.name}: {e}") from e
        yield copy, digest.hexdigest()
    finally:
        rmtree_nofollow(scratch)


def check_commit(sha: str, wanted: str) -> None:
    """Refuse (GitRefError) a commit other than the pinned one."""
    pin = _ACTIVE.get()
    if pin is not None and (pin.kind, pin.ref) != ("git", sha):
        raise GitRefError(f"{wanted} now names {sha}, not the commit that was checked "
                          f"({pin.ref}). Run the command again to check it as it is now.")


def tree_fingerprint(tree: Path) -> str:
    """One hash over every entry of a release tree: name, mode, and a file's
    bytes or a link's target. Links are never followed. Raises OSError for
    an entry that cannot be read or is no plain file, directory or link."""
    def unreadable(e: OSError) -> None:
        raise e

    digest = hashlib.sha256()
    for directory, dirs, files in os.walk(tree, onerror=unreadable):
        dirs.sort()
        for name in sorted(dirs + files):
            path = Path(directory) / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                body = os.readlink(path)
            elif stat.S_ISDIR(mode):
                body = ""
            else:
                with os.fdopen(open_regular_nofollow(path, os.O_RDONLY), "rb") as f:
                    body = hashlib.file_digest(f, "sha256").hexdigest()
            entry = [str(path.relative_to(tree)), mode, body]
            digest.update(json.dumps(entry).encode() + b"\n")
    return digest.hexdigest()
