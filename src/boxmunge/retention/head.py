# SPDX-License-Identifier: Apache-2.0
"""The first live line of a log segment, read by root without trust.

Segments sit in directories other users may influence (or that dockerd
owns): they are opened by open_regular_nofollow, which refuses a symlink, a
FIFO and a hard-linked file, and only a bounded head is read. A line the
scrub blanked (spaces, same length) is skipped, so a segment whose first
lines are blank reports its first line that is not.
"""
from __future__ import annotations

import json
import os
import zlib
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.log_bounds.jsonfile import LINE_LIMIT as JSON_LINE_LIMIT
from boxmunge.retention.rows import parse_time

BLANK = b" \t\r\n"
CHUNK = 1 << 20
SCAN_LIMIT = 64 << 20          # blanked prefix we will walk past (a segment is at most 50 MB)
LINE_LIMIT = JSON_LINE_LIMIT    # as long a line as the scrub reads (log_bounds.jsonfile)
GZIP_PREFIX = 256 << 10


class HeadError(Exception):
    """The segment cannot be read, or its first live line is not what it
    should be. The message says which; the caller reports it, never skips it."""


def _first_live(read_at: Callable[[int, int], bytes], limit: int) -> bytes | None:
    offset = 0
    while True:
        if offset >= limit:
            raise HeadError(f"the first {limit >> 20} MiB are blank; not scanning further")
        chunk = read_at(offset, CHUNK)
        if not chunk:
            return None
        live = chunk.lstrip(BLANK)
        if live:
            start = offset + len(chunk) - len(live)
            break
        offset += len(chunk)
    data = read_at(start, LINE_LIMIT)
    line, newline, _ = data.partition(b"\n")
    if not newline and len(data) == LINE_LIMIT:
        raise HeadError(f"the first line is longer than {LINE_LIMIT >> 10} KiB")
    return line


def first_live_line(path: Path, *, dir_fd: int | None = None) -> bytes | None:
    """The first non-blank line, or None if the segment is empty or entirely
    blank. A `.gz` segment is read from its first 256 KiB. HeadError if it
    cannot be opened (a link, a FIFO, no permission) or read."""
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY, dir_fd=dir_fd)
    except NotPlainFileError as e:
        raise HeadError(f"refused: {path.name} is a link or not a plain file") from e
    except OSError as e:
        raise HeadError(f"cannot read {path.name}: {e.strerror or e}") from e
    try:
        if path.name.endswith(".gz"):
            try:
                prefix = zlib.decompressobj(31).decompress(os.pread(fd, GZIP_PREFIX, 0), CHUNK)
            except zlib.error as e:
                raise HeadError(f"{path.name} is not readable gzip: {e}") from e
            line = _first_live(lambda off, n: prefix[off:off + n], SCAN_LIMIT)
            if line is None and prefix:
                raise HeadError(f"{path.name}: nothing but blanks in its first {len(prefix)} bytes")
            return line
        return _first_live(lambda off, n: os.pread(fd, n, off), SCAN_LIMIT)
    except OSError as e:
        raise HeadError(f"cannot read {path.name}: {e.strerror or e}") from e
    finally:
        os.close(fd)


def line_time(line: bytes, key: str, name: str) -> datetime:
    """The time under `key` in a JSON log line. HeadError if the line is not
    a JSON object with one: an unexpected format is reported, not skipped."""
    try:
        doc = json.loads(line)
        return parse_time(doc[key])
    except (ValueError, KeyError, TypeError, RecursionError) as e:   # deep nesting
        raise HeadError(f"{name}: first line has no readable '{key}' time ({type(e).__name__})") from e
