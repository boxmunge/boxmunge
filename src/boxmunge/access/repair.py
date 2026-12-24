# SPDX-License-Identifier: Apache-2.0
"""`access verify --repair`: a tombstone file that verifies again, with every
revocation that can still be read.

The entries that verify stay. Each later line that is whole, by its own hash, is
appended after them in a new chain. The damaged file is copied first and the copy
is never removed. It is also what lets a repair that was cut short finish: only
there are the old hashes that the access file may still name.

`run` is the whole command; `plan` only reads. The writes come in the order copy,
tombstones, access file, audit entry.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, replace
from types import MappingProxyType

from boxmunge import plugin_policy
from boxmunge.access import keys_file, store
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import ALL_PROJECTS, AccessFile, PresetGrant
from boxmunge.access.tombstones import (
    GENESIS, REPAIR_COMMAND, TOMBSTONES_MAX_BYTES, Ledger, Tombstone, _canonical, _tombstone, read_ledger,
)
from boxmunge.access.view import AccessView
from boxmunge.closed_manifest import shown
from boxmunge.crashpoint import crash_point
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow

ACTION = "access.repair"                       # in the audit log
REVOKE_ACTION = "access.revoke"
WORD = "repair"                                # what the owner types
READ_LIMIT = 4 * TOMBSTONES_MAX_BYTES          # an oversize file is still worth reading
_COPY = "access-tombstones.damaged-"


@dataclass(frozen=True)
class _Salvage:
    """What one damaged file still holds."""
    entries: tuple[Tombstone, ...]             # the new chain: the verified ones, then the salvaged
    verified: int
    hashes: dict[str, str]                     # every whole line's hash, to its hash in the new chain
    unreadable: int
    unusable: tuple[str, ...]                  # whole lines that are no tombstone, as text
    highest: int                               # the highest seq seen


@dataclass(frozen=True)
class Repair:
    """What a repair would write, and what the owner is asked about."""
    access: AccessFile | None                  # as it will be; None on a box without one
    ledger: Ledger                             # as it will be
    verified: int
    salvaged: int
    lost: int | None                           # None when it cannot be told
    unusable: tuple[str, ...]
    old_head: str | None
    changed_access: bool
    original: bytes | None                     # the damaged bytes to copy and replace; None to leave the file
    interrupted: str | None                    # the copy an earlier, unfinished repair left

    @property
    def view(self) -> AccessView | None:
        return AccessView(self.access, self.ledger) if self.access else None


# --- reading ----------------------------------------------------------------

def file_problem(paths) -> str | None:
    """A wrong owner, mode or type, with its exact correction; None when they are right or missing."""
    for path, kind, mode in ((paths.access_state, stat.S_ISDIR, store.DIRECTORY_MODE),
                             (paths.access_tombstones, stat.S_ISREG, store.TOMBSTONES_MODE)):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if not kind(st.st_mode) or (kind is stat.S_ISREG and st.st_nlink != 1):
            what = "a plain directory" if kind is stat.S_ISDIR else "a plain file with one link"
            return f"{path} must be {what}. Put the real one in its place as root, then try again."
        if (st.st_uid, stat.S_IMODE(st.st_mode)) != (plugin_policy.OWNER, mode):
            return (f"{path} must belong to root:deploy with mode {mode:04o}. Correct it with: "
                    f"sudo chown root:deploy {path} && sudo chmod {mode:04o} {path}")
    return None


def _file(paths, path) -> bytes:
    try:
        directory = store._open_state(paths)
        try:
            data = store._read(directory, path, READ_LIMIT, None)
        finally:
            os.close(directory)
    except FileNotFoundError:
        raise
    except (OSError, ValueError) as exc:
        raise AccessFileError(f"Nothing was repaired: {path} cannot be read ({exc}).") from exc
    if len(data) > READ_LIMIT:
        raise AccessFileError(f"Nothing was repaired: {path} is over {READ_LIMIT} bytes, so it is not what "
                              "boxmunge wrote. Put the real one in its place as root, then try again.")
    return data


def _copies(paths) -> list:
    """The damaged files earlier repairs kept, newest first."""
    try:
        names = os.listdir(paths.access_state)
    except FileNotFoundError:
        return []
    return [paths.access_state / name for name in sorted(names, reverse=True)
            if name.startswith(_COPY) and name.endswith(".jsonl")]


def _whole(line: bytes) -> tuple[str, dict] | None:
    """(hash, the rest) of a line whose content still has the hash it carries."""
    try:
        record = json.loads(line)
        digest = record.pop("hash")
        if "sha256:" + hashlib.sha256(_canonical(record)).hexdigest() == digest:
            return digest, record
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        pass
    return None


def _content(record: dict) -> bytes:
    """What a line says, wherever it stands in a chain."""
    return _canonical({name: value for name, value in record.items() if name not in ("seq", "prev", "hash")})


def _salvage(data: bytes) -> _Salvage:
    kept = read_ledger(data[:TOMBSTONES_MAX_BYTES], GENESIS).entries
    entries = list(kept)
    hashes = {entry.hash: entry.hash for entry in kept}
    placed = {_content(json.loads(entry.line)): entry.hash for entry in kept}
    unreadable, unusable, highest = 0, [], len(kept)
    for line in data.splitlines(keepends=True)[len(kept):]:
        found = _whole(line)
        if found is None:
            unreadable += 1
            continue
        digest, record = found
        try:
            _tombstone(record, record["seq"], record["prev"])
        except (ValueError, KeyError, TypeError) as exc:
            unusable.append(f"{line.decode('ascii', 'replace').strip()} ({shown(exc)})")
            continue
        highest = max(highest, record["seq"])
        content = _content(record)
        if content not in placed:
            seq, prev = len(entries) + 1, entries[-1].hash if entries else GENESIS
            entries.append(_tombstone(record | {"seq": seq, "prev": prev}, seq, prev))
            placed[content] = entries[-1].hash
        hashes[digest] = placed[content]
    return _Salvage(tuple(entries), len(kept), hashes, unreadable, tuple(unusable), highest)


def _old_hashes(paths, copies, entries) -> dict[str, str]:
    """Old hash to new one, for what the copies hold; the newest copy decides."""
    placed = {_content(json.loads(entry.line)): entry.hash for entry in entries}
    hashes: dict[str, str] = {}
    for path in copies:
        for line in _file(paths, path).splitlines(keepends=True):
            if (found := _whole(line)) and (new := placed.get(_content(found[1]))):
                hashes.setdefault(found[0], new)
    return hashes


# --- deciding ---------------------------------------------------------------

def _reinstatements(access: AccessFile, ledger: Ledger, hashes: dict[str, str], *, may_clear: bool) -> AccessFile:
    """Each `reinstates` with the hash its revocation has now. One whose revocation is lost
    becomes null when nothing else revokes that key; otherwise it stays and refuses the key."""
    present = {entry.hash for entry in ledger.entries}
    view = AccessView(access, ledger)

    def now_names(old, fingerprint, public_key):
        if not isinstance(old, str) or old in present:
            return old
        if old in hashes:
            return hashes[old]
        return None if may_clear and view.newest_for_key(fingerprint, public_key) is None else old

    rows = {id: replace(row, reinstates=now_names(row.reinstates, row.fingerprint, row.public_key))
            for id, row in access.credentials.items()}
    inert = tuple(replace(row, raw=MappingProxyType(dict(row.raw) | {"reinstates": now_names(
        row.raw["reinstates"], row.raw.get("fingerprint"), row.raw.get("public_key"))}))
        if row.section == "credentials" and row.raw.get("reinstates") else row for row in access.inert)
    return replace(access, credentials=MappingProxyType(rows), inert=inert)


def plan(paths) -> Repair | None:
    """What a repair would do, or None when there is nothing to repair."""
    if problem := file_problem(paths):
        raise AccessFileError(f"Nothing was repaired. {problem}")
    try:
        access = store.read_access(paths)
    except FileNotFoundError:                  # after a downgrade, before the box is upgraded again
        access = None
    try:
        data = _file(paths, paths.access_tombstones)
    except FileNotFoundError:
        data = None
    head = access.head if access else None
    fault = read_ledger(data, head or GENESIS).fault
    source = _salvage(data or b"")
    ledger, copies, interrupted = Ledger(source.entries), _copies(paths), None
    text = b"".join(entry.line for entry in source.entries)
    damaged = data is not None and text != data
    if not damaged:
        # Sound in itself. If it is what a copy was repaired to, that repair has the counts.
        for path in copies:
            earlier = _salvage(_file(paths, path))
            if head in earlier.hashes and source.entries[:len(earlier.entries)] == earlier.entries:
                source, interrupted = earlier, str(path)
                break
    hashes = _old_hashes(paths, copies, ledger.entries) | {
        old: new for old, new in source.hashes.items() if old != new}
    repaired = access and _reinstatements(access, ledger, hashes, may_clear=bool(fault or copies))
    if not fault and repaired == access:
        return None
    if len(text) > TOMBSTONES_MAX_BYTES:
        raise AccessFileError(f"Nothing was repaired: what can be read of {paths.access_tombstones} is over "
                              f"{TOMBSTONES_MAX_BYTES} bytes.")
    told = head == GENESIS or head in source.hashes
    lost = max(source.highest - len(source.hashes), source.unreadable + len(source.unusable))
    result = repaired and replace(repaired, head=ledger.head)
    return Repair(result, ledger, source.verified, len(source.entries) - source.verified,
                  lost if told else None, source.unusable, head, result != access,
                  data if damaged else None, interrupted)


# --- showing ----------------------------------------------------------------

def _audited(paths) -> tuple[frozenset[str], str | None]:
    """Every id a recorded revocation names, and why the log could not be read, if so."""
    ids: set[str] = set()

    def collect(value):
        if isinstance(value, str):
            ids.add(value)
        elif isinstance(value, dict):
            collect(list(value.values()))
        elif isinstance(value, list):
            for item in value:
                collect(item)

    try:
        with os.fdopen(open_regular_nofollow(paths.audit_log, os.O_RDONLY), "rb") as log:
            for line in log:
                try:
                    record = json.loads(line)
                    if record["action"] == REVOKE_ACTION and record["outcome"] == "succeeded":
                        collect(record.get("params"))
                except (ValueError, KeyError, TypeError, RecursionError):
                    continue                   # another writer's line; this check is best effort
    except OSError as exc:
        return frozenset(), str(exc)
    return frozenset(ids), None


def active(view: AccessView, audited: frozenset[str] = frozenset()) -> list[str]:
    """Everything in force, one line each; marked where the audit log says it was revoked."""
    access, now, lines = view.access, store.now(), []

    def add(text, *ids):
        lines.append(text + (" -- THE AUDIT LOG SAYS THIS WAS REVOKED" if audited.intersection(ids) else ""))

    def project(id):
        return "every project" if id == ALL_PROJECTS else view.project_name(id) or id

    for id, row in access.credentials.items():
        if view.credential_refusal(id, now) is None:
            whose = "owner key" if row.principal == access.owner else \
                f"project key of {access.principals[row.principal].label}"
            add(f"{whose} {row.label} {row.fingerprint} ({id})", id, row.principal)
    for grant in access.grants:
        if view.grant_refusal(grant, now) is None:
            what = grant.preset if isinstance(grant, PresetGrant) else \
                ", ".join([*([grant.tier] if grant.tier else []), *grant.reads])
            add(f"{access.principals[grant.principal].label} on {project(grant.project)}: {what} ({grant.id})",
                grant.id, grant.principal, grant.project)
    for principal in access.flags:
        if view.security_view(principal):
            add(f"{access.principals[principal].label}: security view ({principal})", principal)
    for pairing in access.pairings:
        if view.pairing_refusal(pairing, now) is None:
            consumer, provider = pairing.consumer, pairing.provider
            add(f"pairing of {project(consumer.project)} with {project(provider.project)} ({pairing.id})",
                pairing.id, consumer.principal, consumer.project, provider.project)
    return lines


def describe(paths, repair: Repair) -> list[str]:
    lines = []
    if repair.interrupted:
        lines.append(f"An earlier repair did not finish. This one goes on from {repair.interrupted}.")
    lost = "an unknown number" if repair.lost is None else repair.lost
    lines.append(f"Revocations in {paths.access_tombstones}: {repair.verified} verified, "
                 f"{repair.salvaged} salvaged, {lost} lost.")
    lines += [f"Lost, not usable as a revocation: {text}" for text in repair.unusable]
    if repair.view is None:
        return [*lines, f"This box has no access file. After the repair, make it with: {store.MIGRATE_COMMAND}"]
    audited, unread = _audited(paths)
    lines.append("In force after the repair:")
    lines += [f"  {text}" for text in active(repair.view, audited)] or ["  nothing"]
    if unread:
        lines.append(f"The audit log could not be read ({unread}), so nothing was compared with it.")
    if repair.lost != 0:
        lines.append("A lost revocation no longer holds. Look for anything in this list that you had revoked, "
                     "and revoke it again after the repair.")
    return lines


# --- writing ----------------------------------------------------------------

def _keep_copy(paths, data: bytes) -> str:
    for path in _copies(paths):
        if _file(paths, path) == data:
            return path.name
    path = paths.access_state / f"{_COPY}{store.now():%Y%m%dT%H%M%S.%fZ}.jsonl"
    if os.path.lexists(path):
        raise AccessFileError(f"Nothing was repaired: {path} exists already. Try again.")
    atomic_write_bytes(path, data, mode=store.PRIVATE_MODE, owner=store.file_owner(), refuse_link=True)
    return path.name


def _write(paths, repair: Repair) -> None:
    copy = repair.interrupted and os.path.basename(repair.interrupted)
    if repair.original is not None:
        copy = _keep_copy(paths, repair.original)
        crash_point("access-repair-copied")
        atomic_write_bytes(paths.access_tombstones, b"".join(entry.line for entry in repair.ledger.entries),
                           mode=store.TOMBSTONES_MODE, owner=store.file_owner(), refuse_link=True)
        crash_point("access-repair-tombstones")
    if repair.changed_access:
        store.write_access(paths, repair.access)
        crash_point("access-repair-access")
    from boxmunge.api.audit import AuditError, AuditLog, audit_record
    try:
        AuditLog(paths.audit_log, create=False).append(audit_record(
            repair.access.owner if repair.access else "root", ACTION, "succeeded", params={
                "old_head": repair.old_head, "new_head": repair.ledger.head, "verified": repair.verified,
                "salvaged": repair.salvaged, "lost": repair.lost, "copy": copy}))
    except AuditError as exc:
        raise AccessFileError(f"The repair is done, but it is not in the audit log: {exc}") from exc


def typed_confirmation() -> bool:
    """The owner's own word at a terminal. No option answers it."""
    from boxmunge.commands.confirm import ask
    answer = ask("access verify --repair", f"Type {WORD} to write this",
                 retry=f"run it at a terminal: {REPAIR_COMMAND}")
    return answer == WORD


def run(paths, *, confirm=typed_confirmation, show=print) -> bool:
    """Show, ask and repair. True when the file is sound at the end; False when the owner declined."""
    repair = plan(paths)
    if repair is None:
        show("The tombstone file is sound. There is nothing to repair.")
        return True
    for line in describe(paths, repair):
        show(line)
    if not confirm():
        show("Nothing was changed.")
        return False
    with store.consent_lock(paths):
        if plan(paths) != repair:
            raise AccessFileError(f"Nothing was repaired: the files changed meanwhile. Try again: {REPAIR_COMMAND}")
        _write(paths, repair)
        show(f"Repaired. {paths.access_tombstones} holds {len(repair.ledger.entries)} revocations.")
        if repair.view is not None:            # which keys are in force can have changed
            keys_file.render(paths, repair.view)
    return True
