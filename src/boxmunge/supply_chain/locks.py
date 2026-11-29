# SPDX-License-Identifier: Apache-2.0
"""The supply-chain write locks, which refuse to be taken twice.

`flock` on a second descriptor of a lock this thread already holds waits
for ever. Every supply-chain read-modify-write (ledger.update_ledger,
decisions.update_decisions) takes its lock through `write_lock`, which
keeps the lock files each thread holds and raises RuntimeError at once
for one asked for again, so a `change` that calls back into its own
update fails loudly instead of hanging. Another thread asking for the
same lock waits for it, as with any flock.

Lock order: the project lock (the caller's), then a decision-write lock
(`paths.supply_chain_govern`), then a ledger lock
(`paths.supply_chain_ledger_lock`), innermost.
"""
from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.fileutil import exclusive_lock

_held = threading.local()


@contextmanager
def write_lock(path: Path) -> Iterator[None]:
    """Hold `path` exclusively for the block. Raises RuntimeError when this
    thread already holds it."""
    held: set[Path] = _held.__dict__.setdefault("paths", set())
    if path in held:
        raise RuntimeError(f"re-entrant lock {path}")
    held.add(path)
    try:
        with exclusive_lock(path):
            yield
    finally:
        held.discard(path)
