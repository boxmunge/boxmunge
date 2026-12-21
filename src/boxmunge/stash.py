# SPDX-License-Identifier: Apache-2.0
"""Platform stash — capture state for safe upgrades.

Creates a dated tarball of all project files, config, secrets,
deploy state, and platform version. Used automatically during
boxmunge upgrade; not a user-facing command.
"""

import errno
import hashlib
import io
import json
import os
import pwd
import stat
import tarfile
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_tree import mkdir_nofollow
from boxmunge.fs_nofollow import (
    READ_LIMIT_BYTES, NotPlainFileError, mkdir_p_deploy, open_regular_nofollow,
    unlink_nofollow,
)
from boxmunge.git_layout import LINKED_FILES, links_into_repo
from boxmunge.log import log_operation, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.secrets import SecretsFile
from boxmunge.version import read_installed_version

STASH_FORMAT_VERSION = 1
META_FILENAME = "boxmunge-stash-meta.json"


class StashError(Exception):
    """Raised when stash creation or restoration fails safety checks."""


@dataclass(frozen=True)
class CreatedStash:
    """The archive create_stash wrote, with the size and sha256 of the bytes
    written: read back through the descriptor that wrote them, never by
    reopening the name, which stashes/ (deploy-writable) can have replaced."""
    path: Path
    size: int
    sha256: str


def _meta_payload(paths: BoxPaths) -> dict:
    return {
        "format_version": STASH_FORMAT_VERSION,
        "platform_version": read_installed_version(paths),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


_PROJECT_FILES = ("manifest.yml", "compose.yml", "project.env", "secrets.env")


def _git_link(path: Path) -> bool:
    """A git project's manifest.yml or compose.yml, linked into its checkout.

    The link is the checkout's, not state to roll back: it is left out of
    the stash, stays on disk, and restore never touches it.
    """
    return path.name in LINKED_FILES and links_into_repo(path.parent, path.name)


def _stash_set(paths: BoxPaths) -> list[tuple[Path, str]]:
    """(path, arcname) of every file to stash, all regular files: root's
    config/ files first, then the deploy-writable ones (state/deploy,
    projects/), each kept under its own arcname prefix (config/ is restored
    root-owned, the rest deploy's). Only names: _add opens each.

    Raises StashError, before anything is written, naming every other
    symlink: a stash holds only file contents, so a rollback could not put
    a link back, and refusing now (before the upgrade changes anything)
    costs nothing.
    """
    found: list[tuple[Path, str]] = []
    links: list[Path] = []

    def take(path: Path, arcname: str) -> None:
        if path.is_symlink():
            links.append(path)
        elif path.is_file():
            found.append((path, arcname))

    for config_file in [paths.config_file, paths.host_secrets, paths.backup_key, paths.version_file]:
        take(config_file, f"config/{config_file.name}")
    if paths.deploy_state.exists():
        for state_file in sorted(paths.deploy_state.iterdir()):
            take(state_file, f"state/deploy/{state_file.name}")
    # Safety sweep over project_entries(): every project entry, dangling
    # directory links included (project_dirs() omits those), so rollback
    # cannot silently lose an unrestorable link. The self-test's directory and
    # the plugin stage are left out: neither is a project, and a plugin
    # install's stage is transient.
    if paths.projects.exists():
        for project_dir in sorted(paths.project_entries()):
            if project_dir.is_symlink():
                links.append(project_dir)
                continue
            if not project_dir.is_dir():
                continue
            arcdir = f"projects/{project_dir.name}"
            for filename in _PROJECT_FILES:
                if not _git_link(project_dir / filename):
                    take(project_dir / filename, f"{arcdir}/{filename}")
            scripts_dir = project_dir / "boxmunge-scripts"
            if scripts_dir.is_symlink():
                links.append(scripts_dir)
            elif scripts_dir.is_dir():
                for script in sorted(scripts_dir.iterdir()):
                    take(script, f"{arcdir}/boxmunge-scripts/{script.name}")
    if links:
        listed = "\n".join(f"  {link} -> {os.readlink(link)}" for link in links)
        raise StashError(
            f"Cannot stash: these are symlinks, and a stash holds only regular "
            f"files (except a git project's manifest.yml and compose.yml linking "
            f"into its repo/), so a rollback could not restore them:\n{listed}\n"
            f"Replace each with what it points to (cp --remove-destination "
            f"\"$(readlink -f <path>)\" <path>, or move the directory into place) "
            f"or remove it, then retry. Nothing has been changed.")
    return found


def create_stash(paths: BoxPaths) -> CreatedStash:
    """Create a stash archive of the current platform state.

    Raises StashError, writing nothing, if the state includes a symlink it
    cannot hold (_stash_set).
    """
    members = _stash_set(paths)
    paths.stashes.mkdir(parents=True, exist_ok=True)
    # Directory ownership/perms are set by install.sh as root:deploy 770.
    # Do not chmod here — that fails when called from deploy context, and
    # would also lock out the deploy group.
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%S")
    archive_path = paths.stashes / f"boxmunge-stash-{ts}.tar.gz"

    # stashes/ is deploy-writable (root:deploy 770) and the name predictable:
    # create it, never open what is already there. A file deploy planted
    # would stay deploy's, so it could read the secrets root wrote into it.
    try:
        fd = open_regular_nofollow(archive_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise StashError(
            f"Cannot stash: {archive_path} already exists. stashes/ is deploy-"
            f"writable, so root writes a stash only into a file it has just "
            f"created: one planted at the name would stay its owner's, who "
            f"could read the secrets written into it. Check what made it, "
            f"remove it as root (sudo rm -- '{archive_path}'), then retry. "
            f"Nothing has been changed.") from None
    raw = os.fdopen(fd, "w+b")
    try:
        with raw:
            os.fchmod(raw.fileno(), 0o600)
            with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                for path, arcname in members:
                    _add(tar, path, arcname)

                # Schema-version marker — must be last so partial archives lack it
                # and are refused by restore_stash.
                meta_bytes = json.dumps(_meta_payload(paths), indent=2).encode()
                meta_info = tarfile.TarInfo(name=META_FILENAME)
                meta_info.size = len(meta_bytes)
                tar.addfile(meta_info, io.BytesIO(meta_bytes))
            raw.seek(0)
            digest = hashlib.file_digest(raw, "sha256")
            size = raw.tell()
    except BaseException:
        unlink_nofollow(archive_path, missing_ok=True)   # a partial archive is no stash
        raise

    log_operation(
        "stash",
        f"Stash created: {archive_path.name}",
        paths,
        detail={"format_version": STASH_FORMAT_VERSION},
    )
    return CreatedStash(archive_path, size, digest.hexdigest())


def _add(tar: tarfile.TarFile, path: Path, arcname: str) -> None:
    """Add one input from a single no-follow, non-blocking open of a plain
    regular file (its directory reached by open_dir_path): a link, FIFO or
    hard link swapped in since _stash_set, or a link for a directory on the
    way, is refused. Metadata comes from that descriptor and the bytes from
    it, bounded by READ_LIMIT_BYTES; a file past that, or one whose size
    changes while it is read, fails the stash loudly. Raises StashError."""
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except (NotPlainFileError, OSError) as e:
        raise StashError(f"Cannot stash {path}: {e}. Nothing has been changed.") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if st.st_size > READ_LIMIT_BYTES:
            raise StashError(f"Cannot stash {path}: it is {st.st_size} bytes, over the "
                             f"{READ_LIMIT_BYTES}-byte limit for a stashed file. Nothing "
                             f"has been changed.")
        data = f.read(READ_LIMIT_BYTES + 1)
    if len(data) != st.st_size:
        raise StashError(f"Cannot stash {path}: its size changed while it was read "
                         f"({st.st_size} bytes, then {len(data)}). Retry once nothing is "
                         f"writing it. Nothing has been changed.")
    info = tarfile.TarInfo(arcname)
    info.size, info.mtime, info.mode = st.st_size, int(st.st_mtime), stat.S_IMODE(st.st_mode)
    info.uid, info.gid = st.st_uid, st.st_gid
    tar.addfile(info, io.BytesIO(data))


def list_stashes(paths: BoxPaths) -> list[Path]:
    """List stash archives, newest first."""
    if not paths.stashes.exists():
        return []
    return sorted(
        paths.stashes.glob("boxmunge-stash-*.tar.gz"),
        key=lambda f: f.name,
        reverse=True,
    )


def prune_stashes(paths: BoxPaths, keep: int = 3) -> list[Path]:
    """Remove old stashes, keeping the N most recent. Returns pruned paths."""
    stashes = list_stashes(paths)
    to_prune = stashes[keep:]
    for stash in to_prune:
        unlink_nofollow(stash)
    return to_prune


def _check_member_safe(member: tarfile.TarInfo) -> None:
    """Reject members with traversal/absolute-path/symlink semantics.

    Mirrors the bundle.py guard but uses path-segment matching so that
    'foo..bar' is allowed while 'foo/../bar' is rejected.
    """
    parts = member.name.split("/")
    if member.name.startswith("/") or ".." in parts:
        raise StashError(f"refusing to extract suspicious member name: {member.name!r}")


# Pause and quarantine markers record what an operator or the CVE scanner did
# after the stash was taken. Restoring an old marker would mark a running
# project paused (so backups and health checks skip it); dropping a new one
# would put a quarantined project back in rotation. They are left as they are.
#
# The users records say who each service runs as over its data. Only the
# commands that decide users (deploy, promote, rollback, stage)
# and `data chown` write them, never an upgrade; the record the stash holds
# is only older. Restored after a `data chown`, it would make the rollback's
# regenerated overlay start the service as its old user over data its new
# user owns. They are left as they are too.
_KEPT_SUFFIXES = (".paused.json", ".quarantined.json", ".users.json")


def _is_kept_on_disk(member_name: str) -> bool:
    return member_name.startswith("state/deploy/") and member_name.endswith(_KEPT_SUFFIXES)


def _allowed_owner(member: tarfile.TarInfo) -> tuple[int, int] | None:
    """The (uid, gid) to restore, or None when not running as root.

    The stash directory is writable by deploy, so the recorded owner is only
    trusted if it is root or deploy; anything else stops the restore.
    """
    if os.geteuid() != 0:
        return None
    deploy = pwd.getpwnam("deploy")
    if member.uid not in (0, deploy.pw_uid) or member.gid not in (0, deploy.pw_gid):
        raise StashError(
            f"refusing to restore {member.name!r}: recorded owner "
            f"{member.uid}:{member.gid} is neither root nor deploy"
        )
    return member.uid, member.gid


def _validate(tar: tarfile.TarFile, archive: Path) -> None:
    """Refuse, before anything is written, a stash this release did not or
    could not have made: no meta file (written last, so the archive was cut
    short), a newer format, or a link member (create_stash leaves links out)."""
    try:
        meta_member = tar.getmember(META_FILENAME)
    except KeyError:
        raise StashError(
            f"stash {archive.name} has no {META_FILENAME}: it is incomplete, or "
            f"older than this release can restore") from None

    extracted = tar.extractfile(meta_member)
    if extracted is None:
        raise StashError(f"stash {archive.name}: meta file unreadable")
    try:
        meta = json.loads(extracted.read())
    except json.JSONDecodeError as e:
        raise StashError(f"stash {archive.name}: malformed meta file: {e}") from e

    got = meta.get("format_version")
    if not isinstance(got, int):
        raise StashError(f"stash {archive.name}: format_version must be int, got {got!r}")
    if got > STASH_FORMAT_VERSION:
        raise StashError(
            f"stash format version {got} is newer than this installation "
            f"supports (max {STASH_FORMAT_VERSION}). Upgrade boxmunge-server "
            f"before restoring."
        )
    for member in tar.getmembers():
        _check_member_safe(member)
        if member.issym():
            raise StashError(
                f"stash {archive.name} holds the link member {member.name!r}: no "
                f"release from 0.11.0 on stashes a link, so it is not restored")


def _secrets_lock(paths: BoxPaths, member_name: str) -> AbstractContextManager:
    """The writer lock for a secrets file, so a restore cannot interleave
    with a concurrent `secrets set` that would write back older contents."""
    if member_name == f"config/{paths.host_secrets.name}":
        return SecretsFile.host(paths).locked()
    parts = member_name.split("/")
    if len(parts) == 3 and parts[0] == "projects" and parts[2] == "secrets.env":
        return SecretsFile.project(paths, parts[1]).locked()
    return nullcontext()


def _open_archive(archive: Path) -> BinaryIO:
    """Open a stash the way the upgrade shim's stash_facts does: never
    through a link, and only a plain single-link file of the user restoring
    it (root, on a box). stashes/ is deploy-writable, so a name there may
    be a planted link to, or hard link of, an archive deploy wrote."""
    fix = (f" stashes/ is deploy-writable, so it may have been planted. Remove "
           f"{archive}, then run `sudo boxmunge-server stash restore --latest` "
           f"again to restore the newest remaining stash.")
    try:
        fd = open_regular_nofollow(archive, os.O_RDONLY)
    except FileNotFoundError:
        raise FileNotFoundError(f"Stash not found: {archive}") from None
    except OSError as e:
        what = ("a symlink" if e.errno == errno.ELOOP else
                "not a plain file (a hard link, FIFO, socket or directory)")
        raise StashError(f"refusing to restore {archive}: it is {what}.{fix}") from e
    st, me = os.fstat(fd), os.geteuid()
    if st.st_uid != me:
        os.close(fd)
        raise StashError(f"refusing to restore {archive}: it is owned by uid {st.st_uid}, "
                         f"not by uid {me} that restores it, so this user did not "
                         f"make it.{fix}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise StashError(f"refusing to restore {archive}: its mode is "
                         f"{stat.S_IMODE(st.st_mode):04o}, and a stash is made 0600, so "
                         f"something has changed it since.{fix}")
    return os.fdopen(fd, "rb")


def _mkdirs_root_owned(top: Path):
    """mkdir -p below ``top`` (root's config/), each directory made beneath
    its parent's descriptor and left root's, as config/ is."""
    def make(path: Path) -> None:
        here = top
        for part in path.relative_to(top).parts:
            here = here / part
            try:
                mkdir_nofollow(here)
            except FileExistsError:
                pass
    return make


def restore_stash(paths: BoxPaths, archive: Path | None = None) -> Path:
    """Restore platform state from a stash archive.

    If no archive is specified, restores from the most recent stash.
    Extracts config, deploy state, and project files back to their
    original locations. Returns the path to the restored archive.

    Raises FileNotFoundError if the archive or stash directory is empty.
    Raises StashError on schema mismatch or unsafe tar contents.
    """
    if archive is None:
        stashes = list_stashes(paths)
        if not stashes:
            raise FileNotFoundError("No stashes available to restore")
        archive = stashes[0]

    with _open_archive(archive) as raw, tarfile.open(fileobj=raw, mode="r:gz") as tar:
        _validate(tar, archive)

        for member in tar.getmembers():
            if member.name == META_FILENAME or _is_kept_on_disk(member.name):
                continue

            if member.name.startswith("config/"):
                target = paths.config / member.name.removeprefix("config/")
                make_dirs = _mkdirs_root_owned(paths.config)
            elif member.name.startswith("state/deploy/"):
                target = paths.deploy_state / member.name.removeprefix("state/deploy/")
                make_dirs = mkdir_p_deploy
            elif member.name.startswith("projects/"):
                target = paths.projects / member.name.removeprefix("projects/")
                make_dirs = mkdir_p_deploy
            else:
                continue

            # Apply tarfile's data filter: rejects symlinks, devices, absolute
            # paths (defence in depth on top of _check_member_safe).
            try:
                tarfile.data_filter(member, str(target.parent))
            except tarfile.FilterError as e:
                raise StashError(
                    f"refusing to extract member {member.name!r}: {e}"
                ) from e

            # Every directory is reached and made one component at a time
            # without following a link deploy planted (open_dir_path), and the
            # file is written beneath its directory's descriptor
            # (atomic_write_bytes): nothing lands outside its tree.
            if member.isdir():
                make_dirs(target)
                continue
            make_dirs(target.parent)
            # A stash made while an older upgrade had replaced the link with
            # a file must not undo the operator's re-link.
            if member.name.startswith("projects/") and _git_link(target):
                log_warning("stash", f"Skipped {member.name!r}: on disk it links "
                            f"into the project's repo/ (left as it is)", paths)
                continue

            extracted = tar.extractfile(member)
            if extracted is not None:
                owner = _allowed_owner(member)
                # Permission bits only: never setuid/setgid/sticky from an archive.
                # Owner set on the temp's descriptor: chown by name after the
                # rename would follow a symlink swapped in meanwhile.
                with _secrets_lock(paths, member.name):
                    atomic_write_bytes(target, extracted.read(), mode=member.mode & 0o777,
                                       owner=owner)

    log_operation("stash", f"Stash restored from: {archive.name}", paths)
    return archive
