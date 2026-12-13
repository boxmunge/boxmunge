# SPDX-License-Identifier: Apache-2.0
"""Publish root-held project consent from the recorded active release.

Active release records and release trees currently belong to deploy. They
are inputs, not root authority: publication must be invoked by root at the
release switch. No caller may provide a release, manifest path or consent.
"""
import io
import json
import os
import stat
from pathlib import Path

import yaml

from boxmunge import plugin_policy
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import descend, open_dir_beneath
from boxmunge.git_target import GitTarget
from boxmunge.paths import validate_storage_project_name
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.project_yaml import PROJECT_YAML_LIMIT_BYTES

MAX_SNAPSHOT_BYTES = 64 * 1024


class SnapshotUnavailable(ValueError):
    """A project's snapshot cannot be read; custom consent must be empty."""


def _root():
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError("Plugin consent snapshots require root. Run sudo boxmunge-server plugin-consent.")


def _read(parent, name, limit, *, root_owned=False):
    """Read one bounded regular file through its already opened parent."""
    fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if root_owned and (st.st_uid != plugin_policy.OWNER or stat.S_IMODE(st.st_mode) != 0o644):
            raise ValueError("Snapshot must be root-owned with mode 0644.")
        if st.st_size > limit:
            raise ValueError(f"{name} exceeds {limit} bytes.")
        body = stream.read(limit + 1)
        if len(body) > limit:
            raise ValueError(f"{name} exceeds {limit} bytes.")
        return body


def _directory(paths, *, create=False):
    parent = plugin_policy._open_config(paths)
    try:
        if create:
            try:
                os.mkdir("plugin-consent", mode=0o755, dir_fd=parent)
            except FileExistsError:
                pass
            else:
                created = descend(parent, ["plugin-consent"], paths.config)
                try:
                    os.fchown(created, plugin_policy.OWNER, plugin_policy.GROUP)
                    os.fchmod(created, 0o755)
                finally:
                    os.close(created)
        directory = descend(parent, ["plugin-consent"], paths.config)
    finally:
        os.close(parent)
    try:
        st = os.fstat(directory)
        if st.st_uid != plugin_policy.OWNER or stat.S_IMODE(st.st_mode) != 0o755:
            raise ValueError("config/plugin-consent must be root-owned with mode 0755.")
    except BaseException:
        os.close(directory)
        raise
    return directory


def _release_id(value):
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(c) < 32 for c in value):
        raise ValueError("Active release_id must be a nonempty string of at most 256 characters.")
    return value


def _active_consent(paths, project):
    """Read switch state and the corresponding installed tree, never staging."""
    state_dir = open_dir_beneath(paths.root, ["state", "deploy"])
    try:
        state = json.loads(_read(state_dir, project + ".json", MAX_SNAPSHOT_BYTES))
    finally:
        os.close(state_dir)
    if not isinstance(state, dict):
        raise ValueError("Active deploy state must contain an object.")
    release_id = _release_id(state.get("current_ref"))
    tree = open_dir_beneath(paths.root, ["projects", project])
    try:
        try:
            releases = descend(tree, [".releases"], paths.project_dir(project))
        except FileNotFoundError:
            releases = None
        if releases is not None:
            try:
                try:
                    live = json.loads(_read(releases, "live.json", MAX_SNAPSHOT_BYTES))
                except FileNotFoundError:
                    live = None
            finally:
                os.close(releases)
            if live is not None and (not isinstance(live, dict) or live.get("ref") != release_id):
                raise ValueError("The installed release differs from the recorded active release; finish its release switch first.")
        try:
            repo = descend(tree, ["repo"], paths.project_dir(project))
        except FileNotFoundError:
            repo = None
        if repo is None:
            body = _read(tree, "manifest.yml", PROJECT_YAML_LIMIT_BYTES)
        else:
            try:
                # Generated project-level manifest links are not followed. Only
                # the validated target recorded at registration chooses the file.
                target = GitTarget(state.get("git_manifest", "manifest.yml"))
                directory = descend(repo, target.parts[:-1], paths.project_dir(project) / "repo")
                try:
                    body = _read(directory, target.parts[-1], PROJECT_YAML_LIMIT_BYTES)
                finally:
                    os.close(directory)
            finally:
                os.close(repo)
    finally:
        os.close(tree)
    try:
        manifest = yaml.safe_load(io.StringIO(body.decode("utf-8")))
    except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
        raise ValueError(f"The active manifest for {project} could not be parsed as UTF-8 YAML.") from exc
    if not isinstance(manifest, dict):
        raise ValueError(f"The active manifest for {project} must contain a mapping.")
    return release_id, parse_project_consent(manifest.get("plugins"))


def publish(paths, project):
    """Root publishes consent from this project's recorded active release."""
    _root()
    validate_storage_project_name(project)
    release_id, consent = _active_consent(paths, project)
    allow = dict(consent.allow)
    if consent.wildcard:
        allow["*"] = consent.wildcard
    body = (json.dumps({"release_id": release_id, "consent": {"allow": allow}}, sort_keys=True) + "\n").encode()
    if len(body) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Consent snapshot exceeds 64 KiB.")
    directory = _directory(paths, create=True)
    os.close(directory)
    atomic_write_bytes(paths.config / "plugin-consent" / f"{project}.json", body,
                       mode=0o644, owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)


def remove(paths, project):
    """Root removes a deleted project's snapshot and named box consent."""
    _root()
    validate_storage_project_name(project)
    try:
        directory = _directory(paths)
    except FileNotFoundError:
        directory = None
    if directory is not None:
        try:
            try:
                os.unlink(project + ".json", dir_fd=directory)
            except FileNotFoundError:
                pass
            os.fsync(directory)
        finally:
            os.close(directory)
    BoxConsent.clear_project(paths, project)


def read_snapshot(paths, project):
    """Return (release_id, consent) from a checked root-held snapshot only."""
    validate_storage_project_name(project)
    file = paths.config / "plugin-consent" / f"{project}.json"
    try:
        directory = _directory(paths)
        try:
            doc = json.loads(_read(directory, project + ".json", MAX_SNAPSHOT_BYTES, root_owned=True))
        finally:
            os.close(directory)
        if not isinstance(doc, dict) or set(doc) != {"release_id", "consent"}:
            raise ValueError("Snapshot must contain release_id and consent only.")
        return _release_id(doc["release_id"]), parse_project_consent(doc["consent"])
    except (OSError, ValueError, RecursionError) as exc:
        raise SnapshotUnavailable(f"{file} is unavailable: {exc}. No custom project consent was loaded; publish it at the release switch.") from exc


def snapshot_projects(paths):
    """List project names in the checked snapshot directory, absent means none."""
    try:
        directory = _directory(paths)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise SnapshotUnavailable(f"{paths.config / 'plugin-consent'} is unavailable: {exc}") from exc
    try:
        projects = []
        for filename in os.listdir(directory):
            if filename.endswith(".json"):
                project = filename[:-5]
                validate_storage_project_name(project)
                projects.append(project)
        return sorted(projects)
    except (OSError, ValueError) as exc:
        raise SnapshotUnavailable(f"{paths.config / 'plugin-consent'} is unavailable: {exc}") from exc
    finally:
        os.close(directory)
