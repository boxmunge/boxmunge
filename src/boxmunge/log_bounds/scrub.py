# SPDX-License-Identifier: Apache-2.0
"""Blank the planned lines of a json-file log segment in place.

Why in place, and why it is safe (docs/on-server/OPERATIONS.md, "Caddy's and
the containers' logs"): dockerd keeps the active segment open and writes at
its own offset; readers (`docker logs`, CrowdSec's follower) read by
dockerd's own positions, never by the file's size. So the file must keep its
inode, its size and every byte's offset. Copying the kept lines to a new file
and renaming it into place would leave dockerd writing to the old, unlinked
inode (lines lost); truncating leaves a hole of NULs that makes `docker logs
--since` silently return nothing. Overwriting an expired line with spaces of
the same length changes neither: JSON decoders skip whitespace between
values, and a follower only reads beyond what it has already read.

The bytes are overwritten only where they are exactly what the plan read:
each run's SHA-256 is checked with pread on the same descriptor just before
its pwrite. dockerd only ever appends past them, or rotates by rename (the
inode, with our descriptor, moves to `.1`). A segment whose bytes changed, or
that shrank, was truncated in place by its writer (Docker does that with
max-file 1, which the planner refuses for this reason): it is left as it is
from that point and reported. The bytes check, not the inode check, is what
makes a write safe: Linux reuses an inode number at once, so a segment
removed and another created meanwhile can carry the planned identity. The
descriptor is never O_APPEND (pwrite would then append on Linux).

A run is written front to back and synced at the end of the segment. A
process stopped part-way leaves one line blanked at its front; a power cut
before the sync can leave any of the run's pages unwritten, so lines blanked
at the back or in part. A line blanked at its front or back begins or ends
with a space, which dockerd's never do: the next scan finishes it (jsonfile
TORN). One blanked only in its middle either still parses (its time is past
the limit, so it is blanked again) or stops the scan there, reported. Until
then a `docker logs` reading such a line hits a JSON error: moby's decoder
starts again and can drop what it had buffered, or the read fails. Docker 29
may silently stop reading the segment at such a line, with nothing on stderr:
lines after it can be missing from `docker logs` until the segment rotates or
the container is recreated. Only a power loss or crash mid-write can leave one
(a plain kill did not, in rehearsal); the files themselves are intact. The same can happen to a `docker logs` that reads a line while
it is being blanked. Followers read only new lines, so never meet either.

Nothing is ever copied, so no space is needed, except on a copy-on-write
file system: the run refuses to start with less than the bytes to blank plus
RESERVE free. Blanking is not erasure: the old bytes can survive in a
copy-on-write file system's old blocks, an SSD's remapped ones, disk or VPS
snapshots, and backups of Docker's data root.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_bounds.jsonfile import blanked

RESERVE = 64 << 20


def blank(action, layout: Layout) -> int | None:
    """Blank `action`'s (plan.Scrub) runs; the lines blanked, or None when the
    segment is gone (dockerd's rotation removed it). Raises BoundsError,
    naming the segment and what was left as it was."""
    where = action.where
    fd = _open(action)
    if fd is None:
        return None
    path = where / action.name
    done = 0
    try:
        st = os.fstat(fd)
        if (st.st_uid, files.ident_of(st)) != (layout.owner[0], action.ident):
            raise BoundsError(f"{path} not blanked: its owner or identity changed since "
                              f"it was planned")
        _headroom(fd, action.nbytes, path)
        for offset, length, digest in action.runs:
            if os.fstat(fd).st_size < offset + length:
                raise BoundsError(f"{path}: shrank since it was planned (truncated by its "
                                  f"writer?); left as it is from byte {offset}")
            data = _read(fd, offset, length)
            if hashlib.sha256(data).hexdigest() != digest:
                raise BoundsError(f"{path}: changed since it was planned at byte {offset}; "
                                  f"left as it is from there (the next run plans again)")
            _write(fd, offset, blanked(data), path)
            done += 1
        os.fdatasync(fd)
    except BoundsError as e:
        if done:
            raise BoundsError(f"{e} ({done} of {len(action.runs)} runs of lines were "
                              f"blanked before it)") from e
        raise
    except OSError as e:
        raise BoundsError(f"{path}: blanking stopped after {done} of {len(action.runs)} runs "
                          f"of lines: {e}") from e
    finally:
        os.close(fd)
    if action.canary is not None:
        action.canary()
    return action.lines


def _open(action) -> int | None:
    dir_fd = files.open_dir(action.where)
    if dir_fd is None:
        return None
    try:
        name = files.find_ident(dir_fd, action.ident, prefer=action.name)
        if name is None:
            return None
        try:
            return open_regular_nofollow(Path(name), os.O_RDWR, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except NotPlainFileError as e:
            raise BoundsError(f"{action.where / name} not blanked: {e}") from e
        except OSError as e:
            raise BoundsError(f"{action.where / name} not blanked: cannot open it: {e}") from e
    finally:
        os.close(dir_fd)


def _headroom(fd: int, nbytes: int, path: Path) -> None:
    vfs = os.fstatvfs(fd)
    free = vfs.f_bavail * vfs.f_frsize
    if free < nbytes + RESERVE:
        raise BoundsError(f"{path} not blanked: {free >> 20} MiB free on its file system, and "
                          f"blanking {nbytes >> 20} MiB in place keeps {RESERVE >> 20} MiB "
                          f"spare (a copy-on-write file system needs new blocks for it); "
                          f"free some space, then run `sudo boxmunge-server retention-apply`")


def _read(fd: int, offset: int, length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        chunk = os.pread(fd, length - len(out), offset + len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def _write(fd: int, offset: int, data: bytes, path: Path) -> None:
    """pwrite all of `data`; a short write is continued, never left half done
    unless the system refuses (raised as OSError)."""
    view, at = memoryview(data), 0
    while at < len(data):
        n = os.pwrite(fd, view[at:], offset + at)
        if n <= 0:
            raise BoundsError(f"{path}: wrote nothing at byte {offset + at}")
        at += n
