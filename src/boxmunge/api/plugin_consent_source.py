# SPDX-License-Identifier: Apache-2.0
"""Apid reads project consent only from root-held release snapshots."""
from boxmunge.log import log_warning
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, read_snapshot


def consent_for(paths, project):
    """An unavailable snapshot provides empty custom consent and a warning."""
    try:
        return read_snapshot(paths, project)[1]
    except SnapshotUnavailable as exc:
        log_warning("plugin-access", str(exc), paths, project=project)
        return parse_project_consent(None)
