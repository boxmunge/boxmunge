# SPDX-License-Identifier: Apache-2.0
"""Bounded runner serialization and nonblocking upgrade admission."""
import fcntl
import os
import time
from contextlib import contextmanager
from contextvars import ContextVar

from boxmunge.lock_file import open_root_lock


_held = ContextVar('plugin_runner_locks', default=frozenset())


class UpgradeBusy(Exception):
    """The short image change must wait for an upgrade."""


@contextmanager
def upgrade_section(paths):
    fd = open_root_lock(paths, paths.upgrade_lock)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise UpgradeBusy('waiting for an upgrade to finish') from exc
        yield
    finally:
        os.close(fd)


@contextmanager
def runner_lock(paths, *, timeout=10, plugin=None):
    key = str(paths.upgrade_root)
    if key in _held.get():
        yield
        return
    fd = open_root_lock(paths, paths.upgrade_root / 'plugin-runner.lock')
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError(f'the plugin runner is busy with {plugin or "another plugin"}; retry in a few minutes')
                time.sleep(0.1)
        token = _held.set(_held.get() | {key})
        try:
            yield
        finally:
            _held.reset(token)
    finally:
        os.close(fd)
