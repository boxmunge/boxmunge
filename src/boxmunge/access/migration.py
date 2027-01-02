# SPDX-License-Identifier: Apache-2.0
"""Move a box to the access file: the owner's keys, the projects and the plugin access.

`migrate` runs at `upgrade --apply` and on a fresh install. It starts afresh from
the version 1 files until the marker says that it finished, so it can be stopped
anywhere and run again. A version 1 consent file beside the marker was written by
an older release that ran in between, so it is the newer of the two and is migrated.
`import_owner_keys` enrols the keys alone, and may run before or after.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from boxmunge.access import edit, enrolment, keys_file, plugin_grants, store, version1
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint
from boxmunge.access.schema import (
    ALL_PROJECTS,
    AccessFile,
    Credential,
    OwnerPrincipal,
    PluginPrincipal,
    Project,
    parse_access,
)
from boxmunge.access.view import AccessView
from boxmunge.crashpoint import crash_point
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags

RELEASE = "0.14.1"
PROJECT_ORIGIN = f"upgrade {RELEASE}"
UNREGISTERED_ORIGIN = "v1 grant for an unregistered project"
KEY_ORIGIN = "imported from ~deploy/.ssh/authorized_keys"
_PROJECT_ROW = 115                             # an enrolment takes no more than this and its name


@dataclass
class _Keys:
    lines: list = field(default_factory=list)
    notices: list[str] = field(default_factory=list)


def _owner_keys() -> _Keys:
    file = version1.authorized_keys()
    return _Keys(*version1.read_keys(file)) if file else _Keys()


def earlier_copy(paths):
    """Root's own copy of the access file a downgrade put aside."""
    return paths.access_state / "downgraded.yml"


def _earlier(paths) -> AccessView | None:
    """This box's last access file, if it had one."""
    file = paths.access_file if store.migrated(paths) else earlier_copy(paths)
    try:
        access = parse_access(read_bytes_nofollow(file))
    except FileNotFoundError:
        return None
    ledger = store.ledger_for(paths, access.head)
    if ledger.fault:
        raise AccessFileError(f"{paths.access_tombstones} no longer holds every revocation that {file} knows of. "
                              f"Put back a copy of it, or remove {file} to go on without them.")
    return AccessView(access, ledger)


def _reinstated(earlier: AccessView | None) -> dict[str, str]:
    """{public key: the revocation it was reinstated against}, for the owner's keys on
    the last access file. An authorized_keys file cannot say it."""
    if earlier is None:
        return {}
    access = earlier.access
    return {row.public_key: row.reinstates for row in access.credentials.values()
            if row.principal == access.owner and row.reinstates}


def _enrol_keys(work, keys: _Keys, reinstated: dict[str, str]) -> int:
    added = 0
    for line in keys.lines:
        where = f"{version1.authorized_keys()} line {line.number}"
        held = work.view.credential_for_key(line.key.fingerprint)
        if held and (row := work.access.credentials.get(held)) and row.principal == work.access.owner:
            continue
        newest = work.view.newest_for_key(line.key.fingerprint, line.key.line)
        if held:
            raise AccessFileError(f"{where} holds a key that is enrolled as {held}, which is not the owner's. "
                                  "Remove that line, then try again.")
        if newest and reinstated.get(line.key.line) != newest.hash:
            raise AccessFileError(f"{where} holds a key that was revoked at {newest.revoked_at}: {newest.reason}. "
                                  "Remove that line, then try again.")
        work.access = edit.add_credential(work.access, work.ledger, mint(IdKind.CREDENTIAL), Credential(
            work.access.owner, line.key.kind, line.key.fingerprint, line.key.line, line.label,
            format_time(work.now), None, KEY_ORIGIN, newest.hash if newest else None))
        added += 1
    return added


def import_owner_keys(paths) -> list[str]:
    """Enrol each key in deploy's authorized_keys that is not enrolled yet, and render them
    for sshd. Returns lines to print."""
    keys, added = _owner_keys(), []
    with store.consent_lock(paths):
        # Without the marker an access file is an unfinished migration's, which starts afresh.
        existing = store.read_access(paths) if store.migrated(paths) else None
        reinstated = _reinstated(_earlier(paths))
        view = store.apply(paths, existing, lambda work: added.append(_enrol_keys(work, keys, reinstated)))
        keys_file.render(paths, view)
    return [*keys.notices, f"Access: {added[0]} owner key{'s' * (added[0] != 1)} enrolled."]


def _registered(paths) -> set[str]:
    from boxmunge import plugin_store
    from boxmunge.project_registry import read_only_registry, read_registry
    with read_only_registry():
        return set(read_registry(paths).names) - set(plugin_store.installed(paths))


def _enrol_projects(work, projects) -> list[str]:
    """Enrol those that are not, up to the limit for new projects. Returns a line about
    the others: a box with more projects than fit must still upgrade."""
    room, rows, left = enrolment.room(work.access), {}, []
    for project in sorted(projects - set(work.access.projects)):
        room -= _PROJECT_ROW + len(project)
        if room < 0:
            left.append(project)
        else:
            rows[project] = Project(mint(IdKind.PROJECT), format_time(work.now), PROJECT_ORIGIN)
    work.access = edit.add_projects(work.access, rows)
    if not left:
        return []
    names = left[0] if len(left) == 1 else f"{left[0]} to {left[-1]}"
    return [f"WARNING: {len(left)} project{'s' * (len(left) != 1)} not enrolled: {names}. The access file would be over "
            f"{enrolment.FULL_PERCENT}% of its limit, and the rest is kept for keys and grants. What is not enrolled "
            "works as before, but no project key can be given access to it. Projects, keys or grants may be what fills "
            "the file. Remove what is no longer needed; for a project, with: project-delete PROJECT"]


def _carry_over(work, paths, box: BoxConsent, flags: RootFlags, registered: set[str]) -> None:
    for project in sorted({*box.entries, *flags.sensitive} - {ALL_PROJECTS}):
        plugin_grants.project_id(work, project, PROJECT_ORIGIN if project in registered else UNREGISTERED_ORIGIN)
    for project, plugin in sorted({(project, plugin) for table in (box.entries, flags.sensitive)
                                   for project, plugins in table.items() for plugin in plugins}):
        entry = box.entries.get(project, {}).get(plugin)
        reads = flags.sensitive.get(project, {}).get(plugin, ())
        plugin_grants.add(work, paths, project, plugin, entry and entry.tier, reads, entry and entry.origin)
    for plugin in sorted(flags.security):
        plugin_grants.set_security(work, paths, plugin, True)


def _same(view, box: BoxConsent, flags: RootFlags) -> bool:
    """Whether the access file says what the version 1 files say. An empty entry says nothing."""
    def said(box, flags):
        return ({(project, plugin): (entry.tier, entry.origin)
                 for project, plugins in box.entries.items() for plugin, entry in plugins.items()},
                {(project, plugin): reads
                 for project, plugins in flags.sensitive.items() for plugin, reads in plugins.items() if reads},
                flags.security)
    return said(BoxConsent.in_force(view), RootFlags.in_force(view)) == said(box, flags)


def _holds_more(earlier: AccessView, view: AccessView, box: BoxConsent, flags: RootFlags) -> bool:
    """Whether the earlier file says anything that *view*, made from the version 1 files, does not."""
    old, new = earlier.access, view.access
    return (not _same(earlier, box, flags) or bool(old.inert or old.extra or old.pairings)
            or any(not isinstance(row, OwnerPrincipal | PluginPrincipal) for row in old.principals.values())
            or not {row.public_key for row in old.credentials.values()}
            <= {row.public_key for row in new.credentials.values()})


def _file_v1(paths) -> None:
    """Copy the version 1 files to state/migrations, as a record. Nothing reads it."""
    for path in store.v1_files(paths):
        atomic_write_bytes(paths.state / "migrations" / RELEASE / path.name, read_bytes_nofollow(path),
                           mode=store.PRIVATE_MODE, owner=store.file_owner())


def _require_consent_file(paths, plugins) -> None:
    """Every release that installs plugins makes the file, so a box with plugins and
    without it has lost it. Going on would drop what it said without a word."""
    if plugins:
        raise AccessFileError(
            f"{paths.config / version1.CONSENT_FILE} does not exist, but plugins are installed "
            f"({', '.join(sorted(plugins))}), so their access cannot be carried over. Put the file back. If it is lost, "
            "make it again with exactly two lines, `version: 1` and `entries: {}`, owner root:deploy, mode 0644. Then "
            "give each plugin its access again with: sudo boxmunge-server plugin access add PLUGIN --project PROJECT "
            "--level LEVEL. Then upgrade again.")


def migrate(paths) -> list[str]:
    """Move this box to the access file, or finish moving it. Returns lines to print."""
    from boxmunge import plugin_store
    projects = _registered(paths)
    with store.consent_lock(paths):
        consent = version1.read_consent(paths)
        if store.migrated(paths) and consent is None:
            return _keep(paths, projects)
        if consent is None:
            _require_consent_file(paths, plugin_store.installed(paths))
        flags, keys = version1.read_flags(paths), _owner_keys()
        box, earlier = consent or BoxConsent(), _earlier(paths)
        reinstated = _reinstated(earlier)
        lines = list(keys.notices)

        def fill(work):
            _enrol_keys(work, keys, reinstated)
            _carry_over(work, paths, box, flags, projects)
            lines.extend(_enrol_projects(work, projects))
            if not _same(work.view, box, flags):
                raise AccessFileError("The plugin access could not be carried over exactly. Nothing was changed.")
            # After a stop between the marker and the drop below, the earlier file says the same.
            # Printed now: once the file is written, a stop would leave nothing to tell it from.
            if store.migrated(paths) and earlier and _holds_more(earlier, work.view, box, flags):
                print(f"WARNING: {paths.access_file} is replaced: an older release ran since, and its "
                      f"{paths.config / version1.CONSENT_FILE} is used instead. Access and keys that only the replaced "
                      "file held are not carried over. See what plugins have with: boxmunge-server plugin access show",
                      flush=True)

        view = store.apply(paths, None, fill)
        crash_point("access-migration-written")
        # sshd reads these files from this release on, so the box is not moved without them.
        keys_file.render(paths, view)
        crash_point("access-migration-rendered")
        _file_v1(paths)
        crash_point("access-migration-filed")
        store.write_marker(paths, f"{RELEASE}\n")
        crash_point("access-migration-marked")
        store.drop_v1_files(paths)
    return [*lines, summary(view.access)]


def _keep(paths, projects: set[str]) -> list[str]:
    """The box is on the access file already: enrol projects registered since, and render
    the SSH keys into this release's slot."""
    access = store.read_access(paths)
    held = {*access.projects, *(row.key for row in access.inert_in("projects"))}
    lines = []
    try:
        if projects - held:
            store.apply(paths, access, lambda work: lines.extend(_enrol_projects(work, projects - held)))
    except AccessFileError as exc:
        # The owner's keys and every project work without this. A damaged file must not
        # keep a box from an upgrade.
        lines = [f"WARNING: {', '.join(sorted(projects - held))} not enrolled: {exc}"]
    finally:
        store.drop_v1_files(paths)
    try:
        keys_file.render(paths, store.load_view(paths))
    except (OSError, ValueError) as exc:       # sshd goes on with the owner's keys it has
        lines.append(f"WARNING: {exc}")
    return lines


def summary(access: AccessFile) -> str:
    keys = sum(row.principal == access.owner for row in access.credentials.values())
    return (f"Access: {keys} owner key{'s' * (keys != 1)}, {len(access.projects)} "
            f"project{'s' * (len(access.projects) != 1)} enrolled; plugin access unchanged.")


def upgrade_access(paths) -> None:
    """The step of `upgrade --apply`. A failure stops it before the release is active."""
    from boxmunge.commands.upgrade_steps import UpgradeGateError
    from boxmunge.plugin_consent_snapshot import publish_all
    from boxmunge.state import StateError
    try:
        for line in [*publish_all(paths), *migrate(paths)]:
            print(line)
    except (OSError, ValueError, StateError) as exc:
        raise UpgradeGateError(f"The access files were not moved to {paths.access_file}, and the release was not "
                               f"activated: {exc}") from exc


if __name__ == "__main__":                     # bootstrap/plugin-access.sh, on a fresh install
    import sys
    from pathlib import Path
    from boxmunge.commands.upgrade_steps import UpgradeGateError
    from boxmunge.paths import BoxPaths
    if len(sys.argv) != 2:
        raise SystemExit("Use: python -m boxmunge.access.migration BOX_ROOT")
    try:
        upgrade_access(BoxPaths(Path(sys.argv[1])))
    except UpgradeGateError as exc:
        raise SystemExit(str(exc))
