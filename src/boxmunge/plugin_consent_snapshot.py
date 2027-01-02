# SPDX-License-Identifier: Apache-2.0
"""Publish root-held project consent from the recorded active release.

Active release records and release trees currently belong to deploy. They
are inputs, not root authority: publication must be invoked by root at the
release switch. No caller may provide a release, manifest path or consent.
"""
import hashlib
import io
import json
import os
import stat
from pathlib import Path
from datetime import datetime, timezone

import yaml

from boxmunge import plugin_policy
from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import descend, open_dir_beneath
from boxmunge.git_target import GitTarget
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.access import enrolment
from boxmunge.access.ids import AccessFileError
from boxmunge.access.store import consent_lock
from boxmunge.project_registry import load_registered_projects, read_only_registry
from boxmunge import plugin_store
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.consent_snapshot_records import record_operation

MAX_SNAPSHOT_BYTES = 64 * 1024


class NotDeployed(ValueError):
    """The project has no active release, and nothing records that it ever had one."""


class SnapshotUnavailable(ValueError):
    """A project's snapshot cannot be read; custom consent must be empty."""


def _root(paths, operation, project):
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError(f"Plugin consent snapshots require root. Run sudo {paths.bin / 'boxmunge-consent-snapshot'} {operation} {project}.")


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
            body = _read(tree, "manifest.yml", MAX_SNAPSHOT_BYTES)
        else:
            try:
                # Generated project-level manifest links are not followed. Only
                # the validated target recorded at registration chooses the file.
                target = GitTarget(state.get("git_manifest", "manifest.yml"))
                directory = descend(repo, target.parts[:-1], paths.project_dir(project) / "repo")
                try:
                    body = _read(directory, target.parts[-1], MAX_SNAPSHOT_BYTES)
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
    return release_id, _release_id(state.get("deployed_at")), parse_project_consent(manifest.get("plugins")), hashlib.sha256(body).hexdigest()


def _registered(paths, project):
    """Whether the registry names the project. None when there is no registry
    file: that says nothing about any name, and none is inferred."""
    validate_storage_project_name(project)
    if project in plugin_store.installed(paths):
        raise ValueError(f"{project} is a plugin name, not a project.")
    try:
        state = open_dir_beneath(paths.root, ["state"])
        try:
            _read(state, "projects.txt", 1024 * 1024)
        finally:
            os.close(state)
    except FileNotFoundError:
        return None
    with read_only_registry():
        return project in load_registered_projects(paths)


def _old_hash(paths, project):
    try:
        directory = _directory(paths)
        try:
            doc = json.loads(_read(directory, project + ".json", MAX_SNAPSHOT_BYTES, root_owned=True))
        finally:
            os.close(directory)
        _snapshot_values(doc)
        return doc.get("manifest_sha256")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return "unreadable"


def publish(paths, project):
    """Root enrols the registered project if it is not, then publishes its deployed
    manifest's consent. One that was never deployed is enrolled only."""
    _publish(paths, project, enrol=True)


def _publish(paths, project, *, enrol):
    _root(paths, "publish", project)
    validate_project_name(project)
    with consent_lock(paths, "plugin-consent-snapshot.lock"), record_operation(paths, "publish", project) as record:
        if not _registered(paths, project):
            raise ValueError(f"Project {project} is not registered; check the project name or register it first.")
        if enrol:
            enrolment.enrol(paths, project)
        try:
            release_id, switch_id, consent, manifest_hash = _active_consent(paths, project)
        except (OSError, ValueError) as exc:
            if not _never_deployed(paths, project, exc):
                raise
            if enrol:
                return
            raise NotDeployed(str(exc)) from exc
        allow = dict(consent.allow)
        if consent.wildcard:
            allow["*"] = consent.wildcard
        body = (json.dumps({"release_id": release_id, "switch_id": switch_id, "consent": {"allow": allow},
                            "manifest_sha256": manifest_hash,
                            "published_at": datetime.now(timezone.utc).isoformat()}, sort_keys=True) + "\n").encode()
        if len(body) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Consent snapshot exceeds 64 KiB.")
        old_hash = _old_hash(paths, project)
        directory = _directory(paths, create=True)
        os.close(directory)
        record.update(old_hash=old_hash, new_hash=manifest_hash)
        atomic_write_bytes(paths.config / "plugin-consent" / f"{project}.json", body,
                           mode=0o644, owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)


def _never_deployed(paths, project, exc) -> bool:
    from boxmunge.project_inventory import _records_a_deploy
    absent = isinstance(exc, FileNotFoundError) or str(exc).startswith("Active release_id")
    return absent and not _records_a_deploy(paths.project_deploy_state(project))


def publish_all(paths) -> list[str]:
    """Publish every registered project's consent, at an upgrade. Returns a line for
    each one skipped: a project without usable consent never blocks the others.
    The migration, which runs next, enrols them."""
    from boxmunge.project_registry import read_registry
    with exclusive_lock(paths.config / "plugins.lock"):
        with read_only_registry():
            registry = read_registry(paths)
        lines = [f"WARNING: {name.strip()}: consent snapshot skipped: {reason}"
                 for name, reason in zip(registry.unparsed, registry.problems)]
        for project in sorted(registry.names - plugin_store.installed(paths).keys()):
            try:
                _publish(paths, project, enrol=False)
            except NotDeployed:
                lines.append(f"WARNING: {project}: consent snapshot skipped: not deployed yet; its custom consent "
                             "starts empty until its first deploy.")
            except Exception as exc:
                lines.append(f"WARNING: {project}: consent snapshot skipped: {type(exc).__name__}: {exc}")
        return lines


def remove(paths, project):
    """End a deleted project's enrolment, with every grant on it, and remove its
    snapshot. Whoever asks: the registry, and not the caller, says that it is deleted."""
    _root(paths, "remove", project)
    if not _has_consent_state(paths):
        if _registered(paths, project):
            raise ValueError(f"Project {project} is still registered; delete it first.")
        return
    with consent_lock(paths, "plugin-consent-snapshot.lock"), record_operation(paths, "remove", project) as record:
        registered = _registered(paths, project)
        if registered:
            raise ValueError(f"Project {project} is still registered; delete it first.")
        if registered is None:
            registry = paths.state / "projects.txt"
            raise ValueError(f"{registry} does not exist, so nothing says that {project} was deleted, and its access "
                             f"was not ended. Put the file back, or, on a box without projects, make an empty one "
                             f"with: sudo -u deploy touch {registry}")
        old_hash = _old_hash(paths, project)
        # The access file takes its own lock, and not the project lock.
        try:
            enrolment.end(paths, project)
        except FileNotFoundError as exc:
            raise AccessFileError(str(exc)) from exc
        record.update(old_hash=old_hash)
        try:
            directory = _directory(paths)
        except FileNotFoundError:
            return
        try:
            try:
                os.unlink(project + ".json", dir_fd=directory)
            except FileNotFoundError:
                pass
            os.fsync(directory)
        finally:
            os.close(directory)


def _has_consent_state(paths):
    """A box without consent stores needs no cleanup or UI locks."""
    try:
        config = plugin_policy._open_config(paths)
    except FileNotFoundError:
        return False
    try:
        for name in ("plugin-consent", "access.yml", "plugin-access.yml", "plugin-root-flags.yml"):
            try:
                os.stat(name, dir_fd=config, follow_symlinks=False)
            except FileNotFoundError:
                continue
            return True
        return False
    finally:
        os.close(config)


def current_switch(paths, project):
    """Read only deploy switch state; never open a live manifest per request."""
    state_dir = open_dir_beneath(paths.root, ["state", "deploy"])
    try:
        state = json.loads(_read(state_dir, project + ".json", MAX_SNAPSHOT_BYTES))
        return _release_id(state.get("current_ref")), _release_id(state.get("deployed_at"))
    finally:
        os.close(state_dir)


def current_release_id(paths, project):
    return current_switch(paths, project)[0]


def current_snapshot(paths, project):
    release, switch, consent = _snapshot(paths, project)
    try:
        if current_switch(paths, project) != (release, switch):
            raise ValueError("snapshot release differs from the current deployed release")
    except (OSError, ValueError, AttributeError, RecursionError) as exc:
        raise SnapshotUnavailable(
            f"plugin-consent/{project}.json is stale or its deployed release is unavailable: {exc}. "
            f"No custom project consent was loaded; run `sudo {paths.bin / 'boxmunge-consent-snapshot'} publish {project}`.") from exc
    return release, consent


def read_snapshot(paths, project):
    """Return (release_id, consent) from a checked root-held snapshot only."""
    release, _, consent = _snapshot(paths, project)
    return release, consent


def _snapshot(paths, project):
    validate_storage_project_name(project)
    file = paths.config / "plugin-consent" / f"{project}.json"
    try:
        directory = _directory(paths)
        try:
            doc = json.loads(_read(directory, project + ".json", MAX_SNAPSHOT_BYTES, root_owned=True))
        finally:
            os.close(directory)
        return _snapshot_values(doc)
    except (OSError, ValueError, RecursionError) as exc:
        raise SnapshotUnavailable(f"{file} is unavailable: {exc}. No custom project consent was loaded; run `sudo {paths.bin / 'boxmunge-consent-snapshot'} publish {project}`.") from exc



def _snapshot_values(doc):
    if (not isinstance(doc, dict) or not {"release_id", "consent"} <= set(doc)
            or set(doc) - {"release_id", "consent", "manifest_sha256", "published_at", "switch_id"}):
        raise ValueError("Snapshot requires release_id and consent with optional publication metadata.")
    switch = _release_id(doc["switch_id"]) if "switch_id" in doc else None
    return _release_id(doc["release_id"]), switch, parse_project_consent(doc["consent"])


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
