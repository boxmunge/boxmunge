# SPDX-License-Identifier: Apache-2.0
"""Which recorded build base reaches a source plugin's running image.

The ledger lists every base a build used, not which one is the final stage.
A build records the final stage's base (supply_chain.build_bases.final_base_ref)
by image ID in state/plugin-runtime-bases.json, written by root and trusted
only when root owns it (root_health.read_trusted), like root's health record.
A base that is not the image's runtime base is build-only: its findings
alert, and only the runtime base's findings refuse an install or redeploy.
An image with no record has no known runtime base, so every base counts as runtime.
"""
from __future__ import annotations

import json
import os

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.lock_file import root_lock
from boxmunge.paths import BoxPaths
from boxmunge.root_record import dir_ok

KEEP_PER_PLUGIN = 4   # the live image, its rollback target and a candidate or two
_LIMIT = 64 * 1024


def _path(paths: BoxPaths):
    return paths.state / "plugin-runtime-bases.json"


def _load(paths: BoxPaths) -> dict:
    from boxmunge.root_health import RecordUnusable, read_trusted
    try:
        data = read_trusted(_path(paths), _LIMIT)
    except RecordUnusable as exc:
        raise ValueError(str(exc)) from exc
    if data is None:
        return {}
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise ValueError(f"{_path(paths)} is not a JSON object")
    return doc


def record(paths: BoxPaths, plugin: str, image_id: str, runtime_ref: str | None) -> None:
    """Remember `image_id`'s runtime base (None: it runs on scratch or on nothing from a registry)."""
    dir_ok(paths, create=True, what="plugin runtime base record")
    with root_lock(paths, paths.upgrade_root / "plugin-runtime-bases.lock"):
        doc = _load(paths)
        images = {k: v for k, v in doc.get(plugin, {}).items() if k != image_id}
        images[image_id] = runtime_ref
        doc[plugin] = dict(list(images.items())[-KEEP_PER_PLUGIN:])
        group = os.lstat(paths.state).st_gid
        atomic_write_bytes(_path(paths), (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode(),
                           mode=0o644, owner=(os.geteuid(), group))


def runtime_base(paths: BoxPaths, plugin: str, image_id: str) -> tuple[bool, str | None]:
    """(known, ref): whether a build recorded this image's runtime base, and it."""
    images = _load(paths).get(plugin, {})
    return (image_id in images, images.get(image_id))
