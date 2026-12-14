# SPDX-License-Identifier: Apache-2.0
"""Bound root-published result, index and progress files by count."""
import json
import os
import stat
from pathlib import Path

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.fs_tree import rmtree_beneath

MAX_PER_PLUGIN = 50
MAX_ENTRIES = 512
MAX_REJECTED = 64


def trim(directory, owner):
    entries = []
    with os.scandir(directory) as items:
        for item in items:
            info = item.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == owner:
                entries.append((info.st_mtime_ns, item.name))
    counts, kept = {}, 0
    for _, name in sorted(entries, reverse=True):
        plugin, kind = None, None
        if name.endswith(('.result.json', '.progress.json')):
            kind = 'result' if name.endswith('.result.json') else 'progress'
            data = json.loads(read_bytes_nofollow(Path(name), limit=16384, dir_fd=directory))
            plugin = data.get('plugin') if isinstance(data, dict) else None
        key = (plugin, kind)
        counts[key] = counts.get(key, 0) + 1
        if kept >= MAX_ENTRIES or kind and counts[key] > MAX_PER_PLUGIN:
            os.unlink(name, dir_fd=directory)
        else:
            kept += 1


def trim_rejected(directory, owner, path):
    """Keep only the newest MAX_REJECTED quarantined entries (files or directories)."""
    entries = []
    with os.scandir(directory) as items:
        for item in items:
            info = item.stat(follow_symlinks=False)
            if info.st_uid == owner and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                entries.append((info.st_mtime_ns, item.name, stat.S_ISDIR(info.st_mode)))
    for _, name, is_dir in sorted(entries, reverse=True)[MAX_REJECTED:]:
        if is_dir:
            rmtree_beneath(directory, name, path / name)
        else:
            os.unlink(name, dir_fd=directory)
