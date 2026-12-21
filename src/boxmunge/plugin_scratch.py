# SPDX-License-Identifier: Apache-2.0
"""Sweep abandoned source snapshots and fetch parents without following links."""
import os
import re
import stat
import time

from boxmunge.fs_tree import rmtree_beneath
from boxmunge.fs_walk import open_dir_path


def sweep_stale(paths, *, fetch_root=None, now=None, owner=0):
    from boxmunge.plugin_source import STAGING_ROOT
    cutoff = (time.time() if now is None else now) - 3600
    for parent, prefix in ((fetch_root if fetch_root is not None else STAGING_ROOT, 'boxmunge-plugin-fetch-'),
                           (paths.upgrade_root, 'plugin-source-')):
        try:
            directory = open_dir_path(parent)
        except FileNotFoundError:
            continue
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if not re.fullmatch(re.escape(prefix) + r'[a-z0-9_]{8}' + (r'(?:-image)?' if prefix == 'plugin-source-' else ''), entry.name):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode) and info.st_uid == owner and info.st_mtime < cutoff:
                        rmtree_beneath(directory, entry.name, parent / entry.name)
        finally:
            os.close(directory)


def sweep_startup(paths):
    from boxmunge.plugin_runner_lock import runner_lock
    from boxmunge.plugin_source import _build_lock
    with runner_lock(paths):
        try:
            with _build_lock(paths):
                sweep_stale(paths)
        except ValueError as exc:
            if 'another plugin build running' not in str(exc):
                raise
            print('Plugin scratch sweep deferred: another plugin build is running.')
