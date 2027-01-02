# SPDX-License-Identifier: Apache-2.0
"""Project registry — allowlist of known project names on this server.

Storage: /opt/boxmunge/state/projects.txt (one name per line, deploy-writable).
Being deploy-writable, anything can be at that name and a line can hold
anything. Root's timers read it, so it is read without following a link or
waiting on a FIFO, up to REGISTRY_LIMIT_BYTES, and every line is validated
as a project name, never trusted.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge import consent_snapshot_client
from boxmunge.offsite_deleted import forget_deleted
from boxmunge.fileutil import registry_lock
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import SELF_TEST_PROJECT, InvalidProjectName, validate_project_name, validate_storage_project_name
from boxmunge.recovery import switch
from boxmunge.project_inventory import known_deployed, project_dirs
from boxmunge.state import StateError
from boxmunge.cmd_hint import cmd_hint

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


# A name is at most 63 bytes, so this holds over sixteen thousand projects.
REGISTRY_LIMIT_BYTES = 1024 * 1024
# Only the current readiness invocation sees this snapshot. Ordinary reads
# retain the historical on-disk migration, and other threads are unaffected.
_READ_ONLY_REGISTRY: ContextVar[dict | None] = ContextVar("read_only_registry", default=None)


@contextmanager
def read_only_registry():
    """Reconstruct a missing registry in memory for this whole operation.

    Nested users share the same snapshot, including name validation inside
    the upgrade dry run. No registry or migration warning is written.
    """
    if _READ_ONLY_REGISTRY.get() is not None:
        yield
        return
    token = _READ_ONLY_REGISTRY.set({})
    try:
        yield
    finally:
        _READ_ONLY_REGISTRY.reset(token)


def _registry_path(paths: BoxPaths) -> Path:
    return paths.state / "projects.txt"


def _read_text(registry: Path) -> str | None:
    """The registry's text, or None when nothing is at its name. Anything
    else there (a link, dangling or not, a FIFO, a file past the cap, bytes
    that are not text) is a ProjectRegistryError: its names are unknown, so
    no caller may carry on as if it were empty or not yet written."""
    try:
        return read_text_nofollow_or_none(registry, limit=REGISTRY_LIMIT_BYTES)
    except (OSError, UnicodeDecodeError) as e:
        raise ProjectRegistryError(
            f"Cannot read the project registry {registry}: {e}\n"
            "It must be a regular file holding one project name per line. As "
            f"root, remove what is there (`sudo rm {registry}`): the next "
            "command rebuilds the registry from the deployed projects, and "
            "`project-add <name>` registers again any project not yet deployed."
        ) from e


def _validate_registered_name(name: str) -> None:
    """Read old registrations without admitting new platform-prefixed names."""
    validate_storage_project_name(name)
    if name == SELF_TEST_PROJECT:
        validate_project_name(name)  # the shipped canary is not a public project


def _migration_entries(paths: BoxPaths) -> tuple[set[str], tuple[str, ...]]:
    """The legacy directory scan, shared by persisted and read-only migration."""
    names: set[str] = set()
    invalid: list[str] = []
    for d in project_dirs(paths):
        try:
            if _READ_ONLY_REGISTRY.get() is not None:
                try:
                    (d / "manifest.yml").stat()
                except FileNotFoundError:
                    has_manifest = False
                else:
                    has_manifest = True
            else:
                has_manifest = (d / "manifest.yml").exists()
        except OSError:
            if _READ_ONLY_REGISTRY.get() is None:
                raise
            # Keep this candidate in the read-only snapshot so readiness
            # can block on its unreadable controls instead of hiding it.
            has_manifest = True
        if has_manifest:
            try:
                _validate_registered_name(d.name)
            except InvalidProjectName:
                invalid.append(d.name)
                continue
            names.add(d.name)
    return names, tuple(invalid)


def _auto_migrate(paths: BoxPaths, registry: Path) -> None:
    """One-time migration, retaining invalid old directory names as lines."""
    names, invalid = _migration_entries(paths)
    if names or invalid:
        _save(registry, names, invalid)
        # Already on disk, so registered anyway; add_project refuses new ones.
        pairs = overlapping_pairs(names)
        if pairs:
            from boxmunge.log import log_warning
            log_warning(
                "project-registry",
                "overlapping project names can share container names: "
                + ", ".join(f"{a} / {b}" for a, b in pairs),
                paths,
            )


def _registry_text(names: set[str], unparsed: tuple[str, ...]) -> str:
    return "".join(f"{n}\n" for n in [*sorted(names), *unparsed])


def _save(registry: Path, names: set[str], unparsed: tuple[str, ...]) -> None:
    """Write the valid names, then every line that is not one, verbatim:
    rewriting the registry must never silently drop a line."""
    from boxmunge.fileutil import atomic_write_text
    atomic_write_text(registry, _registry_text(names, unparsed))


class ProjectRegistryError(StateError):
    """projects.txt cannot be read as a registry (_read_text); or it has
    lines that are not valid project names and the caller lists the
    registry, so they would otherwise go unseen."""


@dataclass(frozen=True)
class RegistryRead:
    """The registry's valid names; each line that is not one, verbatim; and
    one `<file>:<line>: <reason>` per such line."""

    names: frozenset[str]
    unparsed: tuple[str, ...]
    problems: tuple[str, ...]


def read_registry(paths: BoxPaths) -> RegistryRead:
    """Every valid registered name, with each invalid line and its problem.

    A bad line can never equal a valid name, so membership checks use
    `names` and carry on: one bad line must not stop every project. Fleet
    loops report `problems`; listings call load_registered_projects.
    Raises ProjectRegistryError when the file itself cannot be read.
    """
    registry = _registry_path(paths)
    snapshots = _READ_ONLY_REGISTRY.get()
    if snapshots is not None and registry in snapshots:
        return snapshots[registry]
    text = _read_text(registry)
    if text is None:
        if snapshots is None:
            _auto_migrate(paths, registry)
            text = _read_text(registry) or ""
        else:
            text = _registry_text(*_migration_entries(paths))
    names: set[str] = set()
    unparsed: list[str] = []
    problems: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        name = line.strip()
        if not name:
            continue
        try:
            _validate_registered_name(name)
        except InvalidProjectName as e:
            unparsed.append(line)
            problems.append(f"{registry}:{lineno}: {e}")
            continue
        names.add(name)
    result = RegistryRead(frozenset(names), tuple(unparsed), tuple(problems))
    if snapshots is not None:
        snapshots[registry] = result
    return result


def registry_problem_message(problems: tuple[str, ...]) -> str:
    """What is wrong with the registry, and what to do about it."""
    return (
        "the project registry has lines that are not project names:\n  "
        + "\n  ".join(problems)
        + "\nIt holds one project name per line. Correct or delete each line "
          "listed (as root); every valid project keeps working meanwhile."
    )


def load_registered_projects(paths: BoxPaths) -> set[str]:
    """The registered project names, for a listing. Raises
    ProjectRegistryError, naming each bad line, rather than list a registry
    with entries left out. Membership checks use is_registered."""
    read = read_registry(paths)
    if read.problems:
        raise ProjectRegistryError(registry_problem_message(read.problems))
    return set(read.names)


def deployed_among(names: frozenset[str] | set[str], paths: BoxPaths) -> list[str]:
    """Those of `names` that have been deployed, sorted: manifest present, or
    gone from a project that was deployed (project_inventory: that one is
    damaged, and the fleet check reports it).

    A project registered but never deployed has no images to scan or watch,
    so fleet-wide checks skip it rather than report it failing every run.
    """
    return known_deployed(names, paths)


def missing_among(names: frozenset[str] | set[str], paths: BoxPaths) -> list[str]:
    """Those of `names` with no project directory, sorted: not yet deployed
    (project-add), or left behind by a removal that did not finish
    (unfinished_removals tells them apart). Nothing to scan either way."""
    return sorted(name for name in names if not paths.project_dir(name).exists())


def unfinished_removals(names: frozenset[str] | set[str], paths: BoxPaths) -> list[str]:
    """Those of `names` with no project directory that still have deploy,
    scan or health state: a project that was deployed and then (partly)
    removed. A name never deployed has none, and is just awaiting its first
    deploy."""
    return [name for name in missing_among(names, paths)
            if any(os.path.lexists(f) for f in (paths.project_deploy_state(name),
                                        paths.project_scan_state(name),
                                        paths.project_health_state(name)))]


def forget_advice(name: str) -> str:
    return (f"{name} was deployed and its project directory is gone (an unfinished "
            f"removal): finish it by running `{cmd_hint(f'project-delete {name}')}` again, or "
            f"drop the entry as the supervisor with "
            f"`sudo boxmunge-server project-forget {name}`")


def name_collisions(name: str, others: set[str]) -> list[str]:
    """Other project names that `name` extends with `-<anything>`, or that
    extend it. Compose names containers `<project>-<service>-1`, so project
    `foo` with service `bar-web` and project `foo-bar` with service `web`
    would both own `foo-bar-web-1`."""
    return sorted(
        other for other in others
        if other != name and (other.startswith(name + "-") or name.startswith(other + "-"))
    )


def overlapping_pairs(names: set[str]) -> list[tuple[str, str]]:
    """Every registered pair whose names collide (name_collisions)."""
    return sorted({tuple(sorted((n, c))) for n in names for c in name_collisions(n, names)})


def check_new_name(name: str, paths: BoxPaths, *, plugin: bool = False) -> None:
    """Raise ValueError if a new project `name` collides with a registered
    one (name_collisions)."""
    _require_new_name(name, paths, set(read_registry(paths).names), plugin=plugin)


def _require_new_name(name: str, paths: BoxPaths, names: set[str], *, plugin: bool) -> None:
    validate_project_name(name)
    if not plugin:
        require_ordinary_project(name, paths)
    clashes = name_collisions(name, names)
    if clashes:
        raise ValueError(
            f"Project name '{name}' overlaps registered project "
            f"{', '.join(repr(c) for c in clashes)}: one name is the other "
            f"plus '-<something>'. Compose names containers "
            f"'<project>-<service>-1', so a service in one project could "
            f"take the other's container names. Choose a name that neither "
            f"starts with '<existing>-' nor is the start of one."
        )


def add_project(name: str, paths: BoxPaths, *, plugin: bool = False) -> bool:
    """Register a project name, then enrol it. Raises ValueError for invalid names,
    and for a new name that collides with a registered one (check_new_name).
    Pairs registered before that rule keep working; doctor warns about them.

    False when it is registered but root could not enrol it, which was printed
    with the command that does. Registering it again tries that again.

    The load -> mutate -> save sequence is wrapped in a registry-wide flock
    so concurrent add/remove calls cannot lose each other's writes.
    """
    validate_storage_project_name(name)
    if not plugin:
        require_ordinary_project(name, paths)
        _end_leftover_access(name, paths)
    with registry_lock(paths):
        register_project_locked(name, paths, plugin=plugin)
    return plugin or consent_snapshot_client.enrol(paths, name)


def _end_leftover_access(name: str, paths: BoxPaths) -> None:
    """A deletion cut short can leave the deleted project's enrolment live, and a
    new project of its name would get every grant on it: end it first, or raise.
    A grant made by name before any project had it (UNREGISTERED_ORIGIN) stays."""
    from boxmunge.access import enrolment
    from boxmunge.access.migration import UNREGISTERED_ORIGIN
    try:
        # In this order: another command registers a name before it enrols it.
        row = enrolment.live(paths, name)
    except OSError as e:
        raise ValueError(f"cannot tell whether '{name}' still has a deleted project's access: {e}") from e
    if row is None or row.origin == UNREGISTERED_ORIGIN or is_registered(name, paths):
        return
    if not consent_snapshot_client.end(paths, name):
        raise ValueError(f"a deleted project named '{name}' still has access that could not be ended, and the new "
                         f"project would get it. '{name}' was not registered. End it with the command above, "
                         f"then add the project again")


def register_project_locked(name: str, paths: BoxPaths, *, plugin: bool = False,
                        read: RegistryRead | None = None) -> None:
    """Register under registry_lock, optionally from its pre-publication read.

    Plugin provision must check ownership and publish its directory under this
    same lock. An existing ordinary registration cannot be adopted by a plugin.
    """
    validate_storage_project_name(name)
    if not plugin:
        # Recheck after waiting for a plugin's publication and registration.
        require_ordinary_project(name, paths)
    if read is None:
        read = read_registry(paths)
    if name in read.names:
        if plugin:
            raise ValueError("This name belongs to a registered project. Choose another plugin name.")
        return
    _require_new_name(name, paths, set(read.names), plugin=plugin)
    try:   # a new project of a deleted one's name: its off-site snapshots are its own
        forget_deleted(paths, name)
    except OSError as e:
        raise ValueError(f"the record that '{name}' was deleted (for off-site expiry) "
                         f"cannot be removed: {e}") from e
    try:   # nor does it start with that one's rehearsals, or their switch
        switch.forget(paths, name)
    except OSError as e:
        raise ValueError(f"the rehearsal records of an earlier '{name}' cannot be "
                         f"removed: {e}") from e
    _save(_registry_path(paths), {*read.names, name}, read.unparsed)


def remove_project(name: str, paths: BoxPaths) -> None:
    """Unregister a project name. Raises ValueError if not registered.

    The load -> mutate -> save sequence is wrapped in a registry-wide flock
    so concurrent add/remove calls cannot lose each other's writes.
    """
    with registry_lock(paths):
        read = read_registry(paths)
        if name not in read.names:
            raise ValueError(f"Project '{name}' is not registered on this server.")
        switch.forget(paths, name)
        _save(_registry_path(paths), set(read.names - {name}), read.unparsed)


def is_registered(name: str, paths: BoxPaths) -> bool:
    """Check if a project name is registered."""
    return name in read_registry(paths).names


def require_ordinary_project(name: str, paths: BoxPaths) -> None:
    from boxmunge.platform_names import compose_project_collision
    collision = compose_project_collision(paths, name)
    if collision:
        raise ValueError(f"{collision.message}. {collision.remedy}")
    from boxmunge.plugin_store import installed
    if os.path.lexists(paths.config / "plugin-runtime" / name) or name in installed(paths):
        raise ValueError(f"{name} is reserved for a plugin. Use plugin install/remove for its lifecycle, or choose a different project name.")
