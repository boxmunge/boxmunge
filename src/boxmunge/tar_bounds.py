# SPDX-License-Identifier: Apache-2.0
"""Bounds for tar streams root reads but did not make (audit FILES-05).

A decrypted snapshot is a backup service's own dump output, and a `docker
save` stream carries a project image's layers: either can be a few MB of xz
or gzip that expands into tens of millions of tiny entries, or extended
(PAX, GNU long-name) headers tarfile reads into memory whole. tarfile keeps
a TarInfo for every entry it has read, so root's `restore` or the userns
migration would be OOM-killed part way, after production was stopped.

So such a stream is read with BoundedTarInfo (each extended header checked
before it is read) and walked with bounded_members, which keeps no entry
once the caller has moved past it and refuses an archive past the limits.
Bundles have their own, tighter limits (bundle.py).
"""
from __future__ import annotations

import tarfile
from collections.abc import Iterator

# Entries in one archive. A real image layer holds at most a few hundred
# thousand files (a node_modules tree), and a data dump the same order;
# 5 million is well past both. Nothing is kept per entry, so this bounds
# the time a hostile archive can take, not memory.
MAX_ENTRIES = 5_000_000
# One extended header holds a long path or link target, or a few xattrs:
# a few KB. 1 MiB is generous; tarfile reads each one whole.
MAX_EXTENDED_HEADER_BYTES = 1024 ** 2
# All extended headers of one archive together.
MAX_EXTENDED_TOTAL_BYTES = 256 * 1024 ** 2
_EXTENDED = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
             tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
_SEEN = "_boxmunge_extended_bytes"


class TarBoundsError(tarfile.TarError):
    """The archive is past a limit; it is refused, not read further."""


class BoundedTarInfo(tarfile.TarInfo):
    """Checks each extended header's size before tarfile reads its body.
    Pass as ``tarfile.open(..., tarinfo=BoundedTarInfo)``. The _proc_member
    hook has this signature on 3.11 to 3.13 (bundle._CheckedTarInfo too)."""

    def _proc_member(self, tarfile):  # noqa: ANN001 — tarfile's own signature
        if self.type in _EXTENDED:
            if self.size > MAX_EXTENDED_HEADER_BYTES:
                raise TarBoundsError(
                    f"an extended (PAX or long-name) header of {self.size} bytes; one may "
                    f"be at most {MAX_EXTENDED_HEADER_BYTES} bytes")
            seen = getattr(tarfile, _SEEN, 0) + self.size
            if seen > MAX_EXTENDED_TOTAL_BYTES:
                raise TarBoundsError(
                    f"extended (PAX or long-name) headers of more than "
                    f"{MAX_EXTENDED_TOTAL_BYTES} bytes in all")
            setattr(tarfile, _SEEN, seen)
        return super()._proc_member(tarfile)


def bounded_members(tar: tarfile.TarFile) -> Iterator[tarfile.TarInfo]:
    """Each member in archive order, holding none once the next is read.
    Raises TarBoundsError past MAX_ENTRIES. For a stream-mode (``r|``)
    TarFile: the entries are not kept, so nothing can look one up later."""
    count = 0
    for member in tar:
        count += 1
        if count > MAX_ENTRIES:
            raise TarBoundsError(f"more than {MAX_ENTRIES} entries; boxmunge reads at "
                                 f"most {MAX_ENTRIES} from one archive")
        tar.members = []  # tarfile appends every member it reads
        yield member
