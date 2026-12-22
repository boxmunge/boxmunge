"""Bundle inspection, extraction and the bundle content policy.

Reception (an upload arriving) and extraction (a deploy unpacking it) read
a bundle's archive through one bounded inspection, inspect_bundle.
Installing a checked tree into a project lives in boxmunge.release.
"""
from __future__ import annotations

import errno
import gzip
import os
import posixpath
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from boxmunge.fs_nofollow import NotPlainFileError, mkdir_p_deploy, open_regular_nofollow
from boxmunge.fs_tree import copytree_nofollow, rmtree_nofollow


# Where a bundle is expanded before it is installed: disk-backed (/tmp may be
# a small tmpfs, Debian 13's default) and root's own sticky directory, in
# which mkdtemp makes an unpredictable 0700 directory nobody else can touch.
BUNDLE_SCRATCH = Path("/var/tmp")


class BundleError(ValueError):
    """A bundle is malformed or carries content a deploy must not install."""


# How far a bundle may expand, enforced while its archive is read. A small
# .tar.gz can expand without bound: into files that would fill the disk
# under the project's incoming workspace, into millions of entries whose
# headers tarfile holds in memory, or into extended (PAX, GNU long-name)
# headers that tarfile reads into memory whole. So each entry is checked as
# its header arrives (_limited_members), each extended header before its body
# is read and a sparse member (whose map tarfile holds in memory) outright
# (_CheckedTarInfo), and the decompressed stream refuses any position past
# what those limits allow (_LimitedStream), whatever else a header makes
# tarfile read. Nothing is written, and no more than that is held, before
# the limits pass.
MAX_TOTAL_BYTES = 4 * 1024 ** 3
MAX_MEMBER_BYTES = 2 * 1024 ** 3
MAX_MEMBERS = 100_000
# How deep an entry may sit below the bundle's top directory. Well inside
# what the tree remover (fs_tree.MAX_DEPTH) and the path length allow, so a
# tree that was extracted can always be removed again.
MAX_MEMBER_DEPTH = 64
# An extended header holds a long path or link, some xattrs, or (git
# archive's global header) a commit id.
MAX_EXTENDED_HEADER_BYTES = 1024 ** 2
MAX_EXTENDED_TOTAL_BYTES = 128 * 1024 ** 2
# Archive bytes per entry beyond its contents and extended headers: its
# header block and its padding to a 512-byte block.
HEADER_ALLOWANCE = 1024
# A manifest is a few KB of YAML, and YAML parses it whole, in memory: it
# gets its own small cap, checked on its header before any of it is read.
MANIFEST_NAME = "manifest.yml"
MAX_MANIFEST_BYTES = 256 * 1024
_SHRINK = ("Leave build output, dependencies and data out of the bundle (list them in "
           ".boxmungeignore), then bundle and upload it again.")
_GNU_SPARSE = tarfile.GNUTYPE_SPARSE
_EXTENDED = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
             tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


def _size(n: int) -> str:
    for unit, scale in (("GiB", 1024 ** 3), ("MiB", 1024 ** 2)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}"
    return f"{n} bytes"


class _LimitedStream:
    """A bundle's decompressed archive, for tarfile: refuses any position
    past the contents, headers and extended headers the limits allow, and
    counts the extended header bytes read."""

    def __init__(self, raw: IO[bytes]) -> None:
        self._raw = raw
        self._limit = (MAX_TOTAL_BYTES + MAX_MEMBERS * HEADER_ALLOWANCE
                       + MAX_EXTENDED_TOTAL_BYTES)
        self._extended = 0

    def note_extended(self, info: tarfile.TarInfo) -> None:
        """An extended header is about to be read: refuse one too large,
        or one past the total extended headers may take."""
        if info.size > MAX_EXTENDED_HEADER_BYTES:
            raise BundleError(f"Bundle has an extended (PAX or long-name) header of "
                              f"{_size(info.size)}; one may be at most "
                              f"{_size(MAX_EXTENDED_HEADER_BYTES)}. {_SHRINK}")
        self._extended += info.size
        if self._extended > MAX_EXTENDED_TOTAL_BYTES:
            raise BundleError(f"Bundle's extended (PAX or long-name) headers come to more "
                              f"than {_size(MAX_EXTENDED_TOTAL_BYTES)}, the most a bundle "
                              f"may carry. {_SHRINK}")

    def read(self, size: int = -1) -> bytes:
        left = self._limit - self._raw.tell()
        data = self._raw.read(left + 1 if size < 0 else min(size, left + 1))
        if len(data) > left:
            raise BundleError(f"Bundle's archive runs past {_size(self._limit)}, more "
                              f"than its limits allow. {_SHRINK}")
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._raw.seek(offset, whence)

    def tell(self) -> int:
        return self._raw.tell()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


def _sparse(name: str) -> BundleError:
    return BundleError(
        f"Bundle entry '{name}' is a sparse file; bundles may contain only files, "
        f"directories and links. Re-create the bundle with `boxmunge bundle` and upload "
        f"it again.")


class _CheckedTarInfo(tarfile.TarInfo):
    """Every header tarfile parses (an entry's, and each extended header
    chained before it) passes _proc_member, before any body is read. A
    sparse member is refused before its map is read: tarfile holds the map
    in memory (old-GNU extension blocks, or a PAX 1.0 map in the member's
    body) before any limit sees the member, and `boxmunge bundle` never
    writes one. The _proc_* hooks have these signatures on 3.11 to 3.13, except
    _proc_gnusparse_00, which takes (next, raw_headers) on some patch releases and
    (next, pax_headers, buf) on others (3.12.4): it takes *rest and refuses either way."""

    def _proc_member(self, tarfile):  # noqa: ANN001 — tarfile's own signature
        if self.type == _GNU_SPARSE:
            raise _sparse(self.name)
        if self.type in _EXTENDED:
            tarfile.fileobj.note_extended(self)
        return super()._proc_member(tarfile)

    def _proc_sparse(self, tarfile):  # noqa: ANN001
        raise _sparse(self.name)

    def _proc_gnusparse_00(self, next, *rest):  # noqa: ANN001, ANN002, A002
        raise _sparse(next.name)

    def _proc_gnusparse_01(self, next, pax_headers):  # noqa: ANN001, A002
        raise _sparse(next.name)

    def _proc_gnusparse_10(self, next, pax_headers, tarfile):  # noqa: ANN001, A002
        raise _sparse(next.name)


def _limited_members(tar: tarfile.TarFile) -> Iterator[tarfile.TarInfo]:
    """Every member in archive order, each header checked against the
    limits as it arrives: at most MAX_MEMBERS entries, no file over
    MAX_MEMBER_BYTES, and at most MAX_TOTAL_BYTES in all. A hard link is
    copied out as a file of its own, so it is charged the size of the regular
    file it links to, which must be an earlier entry."""
    count = 0
    total = 0
    sizes: dict[str, int] = {}
    for m in tar:
        count += 1
        if count > MAX_MEMBERS:
            raise BundleError(f"Bundle has more than {MAX_MEMBERS} entries; a bundle may "
                              f"have at most {MAX_MEMBERS}. {_SHRINK}")
        if m.size < 0:
            raise BundleError(f"Bundle entry '{m.name}' has a negative size")
        if m.size > MAX_MEMBER_BYTES:
            raise BundleError(f"Bundle entry '{m.name}' is {_size(m.size)}; a file in a "
                              f"bundle may be at most {_size(MAX_MEMBER_BYTES)}. {_SHRINK}")
        name = "/".join(_member_parts(m.name))
        if m.islnk():
            target = "/".join(_member_parts(m.linkname))
            if target not in sizes:
                raise BundleError(f"Bundle entry '{m.name}' is a hard link to '{m.linkname}', "
                                  f"which is not a regular file earlier in the bundle")
            charge = sizes[target]
        else:
            charge = m.size
            if m.isfile():
                sizes[name] = m.size
            else:
                sizes.pop(name, None)
        total += charge
        if total > MAX_TOTAL_BYTES:
            raise BundleError(f"Bundle expands to more than {_size(MAX_TOTAL_BYTES)}; a "
                              f"bundle may expand to at most {_size(MAX_TOTAL_BYTES)}. "
                              f"{_SHRINK}")
        yield m


def _member_parts(name: str) -> list[str]:
    return [p for p in name.split("/") if p not in ("", ".")]


def _within(path: str, top: str) -> bool:
    return path == top or path.startswith(top + "/")


def _climbs_after_name(target: str) -> bool:
    """True if a link target has a `..` after a real name (``s/..``).

    Such a target is only safe if every name before the `..` is a real
    directory; when one is itself a link, a chain of individually harmless
    links climbs out of the project. Leading `..` segments are fine.
    """
    seen_name = False
    for part in target.split("/"):
        if part == "..":
            if seen_name:
                return True
        elif part not in ("", "."):
            seen_name = True
    return False


def _escaping_link(m: tarfile.TarInfo, target: str) -> BundleError:
    return BundleError(
        f"Bundle entry '{m.name}' is a link to '{target}', outside the "
        f"project directory; bundles may only contain links that stay "
        f"inside the project"
    )


def _check_members(members: list[tarfile.TarInfo]) -> str:
    """Validate archive members before anything is written; return the top dir.

    Every member must live under one top-level directory, be a regular file,
    directory or link, and every link must resolve inside that directory.
    """
    tops: set[str] = set()
    for m in members:
        if "\0" in m.name or "\0" in m.linkname:
            raise BundleError(f"Bundle entry {m.name!r} has a NUL character in its name "
                              f"or link target")
        if m.name.startswith("/") or ".." in m.name.split("/"):
            raise BundleError(f"Unsafe path in bundle: {m.name}")
        parts = _member_parts(m.name)
        if not parts:
            continue
        tops.add(parts[0])
        if len(parts) > MAX_MEMBER_DEPTH:
            raise BundleError(
                f"Bundle entry '{m.name}' has {len(parts)} path components (the top "
                f"directory and the entry's own name included); a bundle may have at most "
                f"{MAX_MEMBER_DEPTH}. Flatten the tree and bundle it again.")
        if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
            raise BundleError(
                f"Bundle entry '{m.name}' is a device, FIFO or other special "
                f"file; bundles may only contain files, directories and links"
            )
    if len(tops) != 1:
        raise BundleError(
            f"Bundle must contain exactly one top-level directory, "
            f"found: {sorted(tops)}"
        )
    top = tops.pop()
    links = {"/".join(_member_parts(m.name)) for m in members if m.issym() or m.islnk()}
    for m in members:
        parts = _member_parts(m.name)
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in links:
                raise BundleError(
                    f"Bundle entry '{m.name}' sits beneath a link; bundles may not "
                    f"place entries beneath links")
    for m in members:
        if not (m.issym() or m.islnk()):
            continue
        name = "/".join(_member_parts(m.name))
        target = m.linkname
        if m.issym():
            if _climbs_after_name(target):
                raise _escaping_link(m, target)
            resolved = posixpath.normpath(
                posixpath.join(posixpath.dirname(name), target))
        else:
            if ".." in target.split("/"):
                raise _escaping_link(m, target)
            resolved = posixpath.normpath("/".join(_member_parts(target)))
        if target.startswith("/") or not _within(resolved, top):
            raise _escaping_link(m, target)
    return top


def check_extracted_links(project: Path) -> None:
    """Resolve every link in an extracted project on disk; all must stay inside.

    The member checks reason about each link lexically. This walks the real
    tree, where links can chain, and requires ``realpath`` of every link to
    land inside the project.
    """
    root = os.path.realpath(project)
    def unreadable(e: OSError) -> None:
        raise BundleError(f"Cannot examine the extracted bundle at {e.filename}: {e}") from e

    for dirpath, dirnames, filenames in os.walk(project, onerror=unreadable):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                continue
            real = os.path.realpath(path)
            if real != root and not real.startswith(root + os.sep):
                rel = os.path.relpath(path, project)
                raise BundleError(
                    f"Bundle entry '{rel}' is a link that resolves outside the "
                    f"project directory; bundles may only contain links that "
                    f"stay inside the project"
                )


@dataclass(frozen=True)
class Inspection:
    """What the one bounded pass over a bundle's archive found."""

    top: str                         # its single top-level directory
    members: list[tarfile.TarInfo]   # every entry, within the limits and checked
    manifest: bytes | None           # <top>/manifest.yml, when it is a regular file


@contextmanager
def _open_archive(bundle_path: Path) -> Iterator[tarfile.TarFile]:
    """A bundle's archive, opened the one bounded way (_LimitedStream,
    _CheckedTarInfo), from one no-follow, non-blocking open of a plain
    regular file (open_regular_nofollow): the bundle sits in a directory
    deploy can write, so a link or FIFO swapped in for it, or for a
    directory on the way, is refused, and the caller's whole block reads
    that one descriptor. Whatever gzip or tarfile cannot read, here or in
    the caller's block, is a BundleError."""
    try:
        fd = open_regular_nofollow(bundle_path, os.O_RDONLY)
    except FileNotFoundError:
        raise BundleError(f"Bundle not found: {bundle_path}") from None
    except NotPlainFileError as e:
        raise BundleError(f"Bundle {bundle_path} is not a plain regular file: {e}") from e
    except OSError as e:
        raise BundleError(f"Cannot open bundle {bundle_path}: {e}") from e
    try:
        with os.fdopen(fd, "rb") as held, gzip.GzipFile(fileobj=held, mode="rb") as raw:
            limited = _LimitedStream(raw)
            with tarfile.open(fileobj=limited, mode="r:", tarinfo=_CheckedTarInfo) as tar:
                yield tar
            # tarfile stops at the archive's end marker, short of the gzip
            # trailer (CRC and length). Read on, under the same limits, so a
            # truncated or corrupt stream is refused rather than trusted.
            while limited.read(1 << 20):
                pass
    except BundleError:
        raise
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        raise BundleError(f"Not a valid tar.gz bundle: {bundle_path.name}: {e}") from e


def _read_manifest(tar: tarfile.TarFile, m: tarfile.TarInfo) -> bytes:
    if m.size > MAX_MANIFEST_BYTES:
        raise BundleError(f"Bundle's {m.name} is {_size(m.size)}; a manifest may be at "
                          f"most {_size(MAX_MANIFEST_BYTES)}.")
    stream = tar.extractfile(m)
    if stream is None:  # tarfile's answer for a non-file; _inspect passes only files
        raise BundleError(f"Cannot read {m.name} from the bundle")
    return stream.read()


def _inspect(tar: tarfile.TarFile) -> Inspection:
    """The one inspection of a bundle's archive, for reception and
    extraction alike. A single forward pass: each header is checked against
    the limits as it arrives (_limited_members) and the manifest is read,
    capped, as it is passed, so nothing seeks back (which, in a gzip stream,
    decompresses from the start again). Then the entries are checked as a
    whole (_check_members). A name can appear twice in an archive, and the
    last entry is the one extraction leaves on disk: the manifest kept is
    the last, and none if a later entry of that name is not a regular file
    (a link, a directory), since no earlier file is then what a deploy reads."""
    members: list[tarfile.TarInfo] = []
    manifest: bytes | None = None
    for m in _limited_members(tar):
        members.append(m)
        parts = _member_parts(m.name)
        if len(parts) == 2 and parts[1] == MANIFEST_NAME:
            manifest = _read_manifest(tar, m) if m.isfile() else None
    return Inspection(_check_members(members), members, manifest)


def inspect_bundle(bundle_path: Path) -> Inspection:
    """Inspect a tar.gz bundle without writing anything: what reception runs
    on an upload, and exactly what extract_bundle checks before it extracts.
    Raises BundleError (a ValueError), as extract_bundle does."""
    with _open_archive(bundle_path) as tar:
        return _inspect(tar)


def extract_bundle(bundle_path: Path, dest: Path) -> Path:
    """Extract a tar.gz bundle into dest and return the project directory.

    tarfile writes by path, and dest is deploy's (a project's .releases),
    where deploy could swap an entry tarfile is about to make. So the
    bundle is extracted into root-private scratch (mkdtemp in BUNDLE_SCRATCH:
    0700, nothing of deploy's on the way), checked there, and then copied
    into dest through descriptors (fs_tree.copytree_nofollow: every entry
    made O_EXCL|O_NOFOLLOW beneath its directory's descriptor).

    Raises BundleError (a ValueError) for anything unsafe or malformed: a
    corrupt archive, one over the size limits, members outside a single
    top-level directory, special files, or links that resolve outside the
    project.
    """
    if not BUNDLE_SCRATCH.is_dir():
        raise BundleError(f"{BUNDLE_SCRATCH} is missing, so there is nowhere to expand "
                          f"{bundle_path.name}. Recreate it as root (install -d -m 1777 "
                          f"{BUNDLE_SCRATCH}) and retry.")
    scratch = Path(tempfile.mkdtemp(prefix="boxmunge-bundle-", dir=BUNDLE_SCRATCH))
    try:
        with _open_archive(bundle_path) as tar:
            found = _inspect(tar)
            # The "data" filter re-checks links against the real filesystem
            # as it extracts: defence in depth behind _check_members.
            with _disk_full(bundle_path):
                tar.extractall(path=scratch, members=found.members, filter="data")
        extracted = scratch / found.top
        if extracted.is_symlink() or not extracted.is_dir():
            raise BundleError(
                f"Bundle must contain exactly one top-level directory; "
                f"'{found.top}' is not a directory"
            )
        check_extracted_links(extracted)
        mkdir_p_deploy(dest)
        with _disk_full(bundle_path):
            copytree_nofollow(extracted, dest / found.top)
    finally:
        _discard_scratch(scratch)
    return dest / found.top


def _discard_scratch(scratch: Path) -> None:
    """Remove the scratch tree. A tree that cannot be removed is reported,
    never raised: it must not replace the bundle's own result or error."""
    try:
        rmtree_nofollow(scratch)
    except OSError as e:
        print(f"WARNING: could not remove the scratch directory {scratch}: {e}. "
              f"Remove it by hand as root (rm -rf -- '{scratch}').", file=sys.stderr)


@contextmanager
def _disk_full(bundle_path: Path) -> Iterator[None]:
    """A full disk (or quota) in the block is a BundleError naming it."""
    try:
        yield
    except OSError as e:
        if e.errno in (errno.ENOSPC, errno.EDQUOT):
            raise BundleError(
                f"Out of disk space while extracting {bundle_path.name} "
                f"({e.strerror}). Free some space on the server and retry."
            ) from e
        raise


# Top-level project entries owned by the box, never by a bundle. Each maps to
# the reason shown when a bundle carries it. A deploy that installed them
# would silently replace live secrets, CVE suppressions and their audit
# history (B-15), production data, or encrypted snapshots.
BOX_OWNED_ENTRIES: dict[str, str] = {
    "secrets.env": "secrets are managed on the server with "
                   "'secrets set <project> KEY=VALUE'",
    "security": "CVE suppressions and their audit history are managed on the "
                "server with 'security suppress' and 'security unsuppress'",
    "data": "the project's live data lives here on the server",
    "backups": "the server's encrypted snapshots live here",
    "caddy.override.conf": "it replaces the generated Caddy config verbatim, so "
                           "only an operator may place it, directly on the "
                           "server",
    "caddy.staging.override.conf": "it replaces the generated staging Caddy config "
                                   "verbatim, so only an operator may place it, "
                                   "directly on the server",
    "identity.env": "root writes the OIDC client settings on the server at deploy; "
                    "rotate the secret with 'identity rotate-secret <project>'",
    "identity-staging.env": "root writes staging's OIDC client settings on the server "
                            "at stage; rotate it with 'identity rotate-secret <project> "
                            "--staging'",
}

# Entries boxmunge itself creates in a project directory.
BOXMUNGE_ENTRIES: dict[str, str] = {
    "repo": "repo/ is the clone of a git-sourced project; a bundle must not "
            "ship one",
    ".releases": "boxmunge's release workspace",
    "compose.boxmunge.yml": "generated by boxmunge at deploy time",
}

# Directories that may ship as empty placeholders (data/.gitkeep is a common
# repo convention). They carry nothing, so they are dropped with a note.
_PLACEHOLDER_DIRS = frozenset({"data", "backups", "security"})

# Staging keeps its copy of a project entry as ``<entry>-staging`` beside it
# (staging_copies): a release's own top-level ``foo-staging`` would be what
# staging mounts for ``./foo``, and what unstage removes.
STAGING_SUFFIX = "-staging"
STAGING_SUFFIX_REASON = ("the -staging suffix is reserved for staging's copies of the "
                          "project's entries; rename it")
_PLACEHOLDER_FILES = frozenset({".gitkeep", ".keep"})


def is_placeholder(path: Path) -> bool:
    """True for a real dir holding only dirs and empty .gitkeep/.keep files."""
    if path.is_symlink() or not path.is_dir():
        return False
    for p in path.rglob("*"):
        if p.is_symlink():
            return False
        if p.is_dir():
            continue
        if p.name not in _PLACEHOLDER_FILES or p.stat().st_size != 0:
            return False
    return True


def check_bundle_contents(tree: Path) -> list[str]:
    """Enforce the bundle content policy on an extracted tree.

    Drops empty placeholder dirs (returning a note for each) and raises
    BundleError naming every entry the bundle may not carry: box-owned and
    boxmunge's own entries, and any top-level ``*-staging`` name.
    """
    notes: list[str] = []
    refused: list[str] = []
    for entry in sorted(tree.iterdir(), key=lambda p: p.name):
        name = entry.name
        reason = BOX_OWNED_ENTRIES.get(name) or BOXMUNGE_ENTRIES.get(name)
        if reason is None and name.endswith(STAGING_SUFFIX):
            reason = STAGING_SUFFIX_REASON
        if reason is None:
            continue
        if name in _PLACEHOLDER_DIRS and is_placeholder(entry):
            rmtree_nofollow(entry)
            notes.append(f"NOTE: ignoring the bundle's empty placeholder {name}/ "
                         f"(the server's {name}/ is kept)")
            continue
        label = f"{name}/" if entry.is_dir() and not entry.is_symlink() else name
        refused.append(f"  {label}: {reason}")
    if refused:
        raise BundleError(
            "Bundle contains entries a bundle may not carry:\n"
            + "\n".join(refused)
            + "\nRemove (or rename) them in the bundle and upload it again."
        )
    return notes
