# SPDX-License-Identifier: Apache-2.0
"""Apid reads project consent only from root-held release snapshots."""
from threading import Lock

from boxmunge.log import log_warning
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, current_snapshot, current_release_id


_warned = set()
_warning_lock = Lock()


def consent_for(paths, project):
    """An unavailable snapshot provides empty custom consent and a warning."""
    try:
        return current_snapshot(paths, project)[1]
    except SnapshotUnavailable as exc:
        try:
            release = current_release_id(paths, project)
        except (OSError, ValueError, AttributeError, RecursionError):
            release = None
        key = (str(paths.root), project, release)
        with _warning_lock:
            if key in _warned:
                return parse_project_consent(None)
            _warned.add(key)
        log_warning("plugin-access", str(exc), paths, project=project)
        return parse_project_consent(None)
