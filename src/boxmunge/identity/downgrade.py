# SPDX-License-Identifier: Apache-2.0
"""Refuse a downgrade that would leave identity-gated routes unprotected.

A release below ROLLBACK_SAFETY_FLOOR does not know `identity:` or a route
`gate:`. It would regenerate such a project's Caddy site without the gate,
and the gated routes would become public with no warning. 0.13.4 and later
fail closed instead (the project is excluded from the upgrade and its gated
routes answer 503), so only a target below the floor is refused here.

The check reads manifests as plain YAML, never through the manifest loader:
it must work for any manifest shape, and a box without identity is never
refused. scripts/boxmunge-upgrade.d/release.sh calls it before an older
release is prepared; it changes nothing and makes no blocklist entry.

A downgrade that goes ahead to a release without the identity service still
stops sign-in on the whole box; sign_in_stops says so.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from boxmunge.fs_nofollow import read_bytes_following
from boxmunge.identity import realms
from boxmunge.identity.uses import uses_identity
from boxmunge.paths import BoxPaths
from boxmunge.release_version import semver_precedence
from boxmunge.upgrade_floor import ROLLBACK_SAFETY_FLOOR

IDENTITY_SCHEMA = 5
# The first release that ships the identity service.
FIRST_IDENTITY_RELEASE = "0.14.0-rc.1"


def _uses_identity(manifest: Any) -> bool:
    """identity:, a route gate:, or schema 5 (the schema that carries them)."""
    if not isinstance(manifest, dict):
        return False
    schema = manifest.get("schema_version")
    return (isinstance(schema, int) and schema >= IDENTITY_SCHEMA) or uses_identity(manifest)


def _manifest_files(paths: BoxPaths, project: str) -> list[Path]:
    from boxmunge.staged_release import release_dir, slot_dir
    return [paths.project_manifest(project), release_dir(slot_dir(paths, project)) / "manifest.yml"]


def projects_using_identity(paths: BoxPaths) -> list[str]:
    """Projects whose deployed or staged manifest has identity:, a route gate: or schema 5.
    An unreadable manifest raises: guessing could let a gated project be downgraded."""
    if not paths.projects.is_dir():
        return []
    found = []
    for entry in sorted(paths.project_entries(), key=lambda e: e.name):
        if not entry.is_dir():
            continue
        for path in _manifest_files(paths, entry.name):
            try:
                # Deploy can write these; a git project's manifest links into its checkout.
                manifest = yaml.safe_load(read_bytes_following(path))
            except FileNotFoundError:
                continue
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                raise RuntimeError(
                    f"cannot read {path} to check whether project {entry.name} uses identity ({exc}); "
                    f"fix or restore that file, then retry") from exc
            if _uses_identity(manifest):
                found.append(entry.name)
                break
    return found


def identity_downgrade_refusal(paths: BoxPaths, target: str) -> str:
    """The refusal text for a downgrade to `target`, or '' when it may go ahead."""
    release = target.split("+", 1)[0]
    if semver_precedence(release) >= semver_precedence(ROLLBACK_SAFETY_FLOOR):
        return ""
    projects = projects_using_identity(paths)
    if not projects:
        return ""
    names = ", ".join(projects)
    return (f"Refusing {target}: this release does not know managed identity, and it would "
            f"publish the gated routes of {names} the first time it regenerates their sites. "
            f"Either remove `identity:` and every route `gate:` from {names} and redeploy, "
            f"or downgrade only to {ROLLBACK_SAFETY_FLOOR} or later, which keeps gated routes "
            f"closed. No downgrade was started. No blocklist entry was made by this refusal.")


def ungated_acceptance(paths: BoxPaths, target: str) -> list[str]:
    """The projects whose gated routes the supervisor accepts publishing by
    forcing a downgrade to `target` (--accept-ungated-identity-routes).
    Refuses with ValueError when the flag has nothing to accept: no project
    uses identity, or `target` is at or above the floor and needs no flag."""
    projects = projects_using_identity(paths)
    if not projects:
        raise ValueError("--accept-ungated-identity-routes refused: no project on this box uses "
                         "identity, so there are no gated routes to accept publishing. "
                         "Run force-target without the flag.")
    if not identity_downgrade_refusal(paths, target):
        raise ValueError(f"--accept-ungated-identity-routes refused: {target} keeps gated routes "
                         f"closed (the floor is {ROLLBACK_SAFETY_FLOOR}), so there is nothing to "
                         f"accept. Run force-target without the flag.")
    return projects


def sign_in_stops(paths: BoxPaths, target: str) -> str:
    """What a downgrade to `target` does to sign-in on this box, or '' when
    `target` has the identity service or no realm is live. Never a refusal: a
    realms.json that can't be read gives the same warning without the names."""
    release = target.split("+", 1)[0]
    if semver_precedence(release) >= semver_precedence(FIRST_IDENTITY_RELEASE):
        return ""
    try:
        data = realms.load(paths)
    except realms.RealmsFileError as exc:
        where = f"every realm on this box (their names can't be read: {exc})"
    else:
        live = {name: entry for name, entry in sorted((data or realms.empty())["realms"].items())
                if entry["state"] != "retired"}
        if not live:
            return ""
        where = "; ".join(f"realm {name} at {entry['auth_host']}"
                          + (f" (used by {', '.join(sorted(entry['members']))})" if entry["members"] else "")
                          for name, entry in live.items())
    gated = (" Routes with gate: answer 503 to everyone until then."
             if semver_precedence(release) >= semver_precedence(ROLLBACK_SAFETY_FLOOR) else "")
    return (f"{target} does not run the identity service, so sign-in stops for {where} until this box "
            f"is upgraded to 0.14.0 or later again.{gated} Accounts and sign-in data are kept.")
