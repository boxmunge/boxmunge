# SPDX-License-Identifier: Apache-2.0
"""Before a rollback to a release whose job schema has no IDENTITY_FIELDS:
take them out of the finished job records, so that release can list them.

Only state/jobs/<id>.json is rewritten. queue/ is left alone: the older
release sets a queued record with these fields aside and does not run it. A
finish that was cut short leaves one file under both names; it stays as it is.
"""
from __future__ import annotations

import re

from boxmunge.api.job_writer import _load, _replace, _sweep_temps
from boxmunge.api.jobs import IDENTITY_FIELDS, JOB_ID_PATTERN, TERMINAL_STATES, is_mid_move
from boxmunge.fileutil import exclusive_lock
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

_COMPONENT = "job-downgrade"
_RECORD_RE = re.compile(rf"(?:{JOB_ID_PATTERN})\.json")


def strip_identity_fields(paths: BoxPaths) -> int:
    """Remove IDENTITY_FIELDS from every finished job record; how many were
    changed. Each record is replaced whole under its job's lock, so a run that
    stops halfway is completed by the next. A record that cannot be read or
    written is logged and left as it is."""
    if not paths.jobs_dir.is_dir():
        return 0
    changed = 0
    for path in sorted(paths.jobs_dir.iterdir()):
        if not _RECORD_RE.fullmatch(path.name):
            continue
        try:
            changed += _strip(paths, path.stem)
        except (OSError, StateError) as e:
            log_error(_COMPONENT, f"Kept job record {path} as it is: {e}", paths)
    return changed


def _strip(paths: BoxPaths, job_id: str) -> bool:
    path = paths.jobs_dir / f"{job_id}.json"
    with exclusive_lock(paths.job_lock(job_id)):
        _sweep_temps(paths, job_id)
        if is_mid_move(paths, job_id):
            return False
        record = _load(paths, job_id, path)
        if record is None or not any(key in record for key in IDENTITY_FIELDS):
            return False
        if record["state"] not in TERMINAL_STATES:
            raise StateError(f"it is {record['state']}, not finished")
        _replace(paths, path, {k: v for k, v in record.items() if k not in IDENTITY_FIELDS})
    return True
