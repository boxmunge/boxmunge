# SPDX-License-Identifier: Apache-2.0
"""A pipe a thread fills from a descriptor, hashing every byte it passes on.

A tool that reads a file the caller must vouch for (age decrypting a signed
snapshot) is given the pipe's read end, never the file: what the tool read
is then exactly what was hashed, whatever happens to the file meanwhile (a
write through another handle, a truncation). The caller compares the hash
and size with what it expected once the tool is done, and discards the
tool's output when they differ.
"""
from __future__ import annotations

import hashlib
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

CHUNK = 1 << 20


@dataclass
class Fed:
    """What went into the pipe, set once the feed ends: its sha256 and
    size, and whether the source was fed to its end (False when the reader
    stopped early)."""

    sha256: str = ""
    size: int = 0
    complete: bool = False


@contextmanager
def hashed_pipe(source_fd: int) -> Iterator[tuple[int, Fed]]:
    """The read end of a pipe filled from `source_fd` (from its current
    offset) and a Fed, final once the block ends. The read end is closed
    first on the way out, so a reader that stopped early never leaves the
    thread blocked. A read error on the source is raised after the block."""
    read_fd, write_fd = os.pipe()
    fed, errors = Fed(), []

    def pump() -> None:
        digest, size = hashlib.sha256(), 0
        try:
            while chunk := os.read(source_fd, CHUNK):
                digest.update(chunk)
                size += len(chunk)
                view = memoryview(chunk)
                while view:
                    view = view[os.write(write_fd, view):]
            fed.sha256, fed.size, fed.complete = digest.hexdigest(), size, True
        except BrokenPipeError:
            pass   # the reader stopped: not complete
        except OSError as e:
            errors.append(e)
        finally:
            os.close(write_fd)

    thread = threading.Thread(target=pump, name="hashed-pipe", daemon=True)
    thread.start()
    try:
        yield read_fd, fed
    finally:
        os.close(read_fd)
        thread.join()
    if errors:
        raise errors[0]
