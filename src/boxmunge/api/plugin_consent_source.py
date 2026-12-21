# SPDX-License-Identifier: Apache-2.0
"""Apid reads project consent only from root-held release snapshots."""
import re
from threading import Lock

from boxmunge.log import log_warning
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, current_snapshot, current_release_id


_warned = set()
_warning_lock = Lock()


_PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def consent_for(paths, project):
    """An unavailable snapshot provides empty custom consent and a warning.
    Reused while its snapshot and deploy state are unchanged (file_token)."""
    if not isinstance(project, str) or not _PROJECT.fullmatch(project):
        return _consent_for(paths, project)
    from boxmunge.api.file_token import ACCESS
    return ACCESS.get(("consent", str(paths.root), project), consent_inputs(paths, project),
                      lambda: _consent_for(paths, project))


def consent_inputs(paths, project):
    """Every path _consent_for opens for *project* (tested)."""
    config, state = paths.root / "config", paths.root / "state"
    return [paths.root, config, config / "plugin-consent", config / "plugin-consent" / f"{project}.json",
            state, state / "deploy", state / "deploy" / f"{project}.json"]


def _consent_for(paths, project):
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
