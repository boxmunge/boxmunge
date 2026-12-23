# SPDX-License-Identifier: Apache-2.0
"""The access file, version 2: parsing, rendering, and what is in force.

Everything here is a pure function over bytes; opening, locking and writing the
files belong to the store. config/access.yml says who holds what, and
access-tombstones.jsonl (tombstones.py) says what was revoked. The access file
records the newest tombstone hash it knows (the head). An AccessView is the two
together, and is what callers ask.

What a later release added is kept as parsed and written back, never interpreted:
an unknown top-level key, and a row with an unknown principal type, preset or
field, or one that belongs to such a row. That is an InertRow: never in force,
and named in the notices. The owner's rows are strict, and so is every value of
a known field: there an unknown field or a wrong value is an error that names it.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field, fields, is_dataclass, replace
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Callable, ClassVar, Mapping

import yaml

from boxmunge.access.ids import (
    ACCESS_FILE, KEY_KINDS, AccessFileError, IdKind, check_id, data_name, format_time, hash_text, id_of, nonce_text,
    nonempty, nullable, one_of, parse_public_key, parse_time, plugin_name, text, time_text, true_or_false,
    unique_list,
)
from boxmunge.access.presets import PRESETS
from boxmunge.access.tombstones import Ledger, Tombstone
from boxmunge.closed_manifest import check_fields, shown
from boxmunge.paths import validate_storage_project_name

VERSION = 2
ACCESS_MAX_BYTES = 256 * 1024
TOMBSTONES_NAME = "access-tombstones"          # the pointer in access.yml
ALL_PROJECTS = "*"
CLOCK_ALLOWANCE = timedelta(minutes=5)         # how far the clock may be behind an expiring row's own date
# A read in a plugin grant, and the operation it opens.
READS: Mapping[str, str] = MappingProxyType({"logs": "project.logs", "security": "security.project"})
TIERS = ("observe", "operate", "manage")
APPROVALS = ("confirm", "envelope")

_LOGGER = logging.getLogger("boxmunge")


# --- rows -------------------------------------------------------------------

@dataclass(frozen=True)
class Project:
    id: str
    enrolled_at: str
    origin: str


@dataclass(frozen=True)
class OwnerPrincipal:
    TYPE: ClassVar[str] = "owner"
    label: str
    created_at: str


@dataclass(frozen=True)
class AgentPrincipal:
    TYPE: ClassVar[str] = "project-agent"
    label: str
    created_at: str
    issued_by: str
    receipt: str | None


@dataclass(frozen=True)
class PluginPrincipal:
    TYPE: ClassVar[str] = "plugin"
    label: str
    plugin: str
    install_nonce: str | None    # a source plugin's; registry plugins have none


@dataclass(frozen=True)
class WorkloadPrincipal:
    """Reserved for pairings; valid here, created by nothing yet."""
    TYPE: ClassVar[str] = "project-workload"
    label: str
    created_at: str
    project: str


Principal = OwnerPrincipal | AgentPrincipal | PluginPrincipal | WorkloadPrincipal


@dataclass(frozen=True)
class Credential:
    principal: str
    kind: str
    fingerprint: str
    public_key: str
    label: str
    added_at: str
    expires_at: str | None
    origin: str
    reinstates: str | None           # the hash of the tombstone it lifts


@dataclass(frozen=True)
class PresetGrant:
    """A project key's grant."""
    id: str
    principal: str
    project: str
    preset: str
    granted_at: str
    granted_by: str
    receipt: str | None
    expires_at: str | None


@dataclass(frozen=True)
class PluginGrant:
    """A plugin's grant. tier is None for a grant of sensitive reads alone."""
    id: str
    principal: str
    project: str                 # a project id, or "*"
    tier: str | None
    reads: tuple[str, ...]
    origin: str
    approvals: str = "confirm"   # as written; use effective_approvals

    @property
    def effective_approvals(self) -> str:
        """Always confirm: envelope takes effect from 0.14.4."""
        return "confirm"


Grant = PresetGrant | PluginGrant


@dataclass(frozen=True)
class Flags:
    security_view: bool


@dataclass(frozen=True)
class PairingConsumer:
    project: str
    principal: str


@dataclass(frozen=True)
class PairingProvider:
    project: str


@dataclass(frozen=True)
class Pairing:
    id: str
    consumer: PairingConsumer
    provider: PairingProvider
    data: tuple[str, ...]
    events: bool
    approved_by: str
    receipt: str
    created_at: str
    expires_at: str | None


@dataclass(frozen=True)
class InertRow:
    """A row this release cannot use: kept and written back as read, never in force."""
    section: str
    key: str                     # its id; a project's name, a flag's principal
    raw: Mapping[Any, Any]
    reason: str


_PRINCIPAL_ID, _PROJECT_ID = id_of(IdKind.PRINCIPAL), id_of(IdKind.PROJECT)
_RECEIPT = id_of(IdKind.RECEIPT)
_LABELLED = {"label": text, "created_at": time_text}
_CHECKS: Mapping[type, dict[str, Callable[[Any, str], Any]]] = {
    Project: {"id": _PROJECT_ID, "enrolled_at": time_text, "origin": text},
    OwnerPrincipal: _LABELLED,
    AgentPrincipal: {**_LABELLED, "issued_by": _PRINCIPAL_ID, "receipt": nullable(_RECEIPT)},
    PluginPrincipal: {"label": text, "plugin": plugin_name, "install_nonce": nullable(nonce_text)},
    WorkloadPrincipal: {**_LABELLED, "project": _PROJECT_ID},
    Credential: {"principal": _PRINCIPAL_ID, "kind": one_of(tuple(KEY_KINDS)), "fingerprint": text,
                 "public_key": nonempty, "label": text, "added_at": time_text,
                 "expires_at": nullable(time_text), "origin": text, "reinstates": nullable(hash_text)},
    PresetGrant: {"id": id_of(IdKind.GRANT), "principal": _PRINCIPAL_ID, "project": _PROJECT_ID,
                  "preset": one_of(tuple(PRESETS)), "granted_at": time_text, "granted_by": _PRINCIPAL_ID,
                  "receipt": nullable(_RECEIPT), "expires_at": nullable(time_text)},
    PluginGrant: {"id": id_of(IdKind.GRANT), "principal": _PRINCIPAL_ID,
                  "project": lambda value, path: value if value == ALL_PROJECTS else _PROJECT_ID(value, path),
                  "tier": nullable(one_of(TIERS)), "reads": unique_list(one_of(tuple(READS))),
                  "origin": nonempty, "approvals": one_of(APPROVALS)},
    Flags: {"security_view": true_or_false},
    PairingConsumer: {"project": _PROJECT_ID, "principal": _PRINCIPAL_ID},
    PairingProvider: {"project": _PROJECT_ID},
}
_CHECKS[Pairing] = {
    "id": id_of(IdKind.PAIRING), "consumer": lambda value, path: _row(PairingConsumer, value, path),
    "provider": lambda value, path: _row(PairingProvider, value, path), "data": unique_list(data_name),
    "events": true_or_false, "approved_by": _PRINCIPAL_ID, "receipt": _RECEIPT, "created_at": time_text,
    "expires_at": nullable(time_text)}
_NESTED = {Pairing: {"consumer": PairingConsumer, "provider": PairingProvider}}
_PRINCIPAL_TYPES = {cls.TYPE: cls for cls in (OwnerPrincipal, AgentPrincipal, PluginPrincipal, WorkloadPrincipal)}


def _row(cls, value, path, extra=()):
    checks = _CHECKS[cls]
    optional = {"approvals"} & set(checks)
    check_fields(value, path, (set(checks) | set(extra)) - optional, optional)
    return cls(**{name: check(value[name], f"{path}.{name}") for name, check in checks.items() if name in value})


def _known(cls, value, path, extra=()):
    """(*value* without the fields this release does not know, why they make the row inert or None)"""
    known, reason = {}, None
    for name, item in _mapped(value, path).items():
        if name not in _CHECKS[cls] and name not in extra:
            reason = reason or f"it has a field this release does not know (`{shown(name)}`)"
            continue
        if name in _NESTED.get(cls, {}):
            item, nested = _known(_NESTED[cls][name], item, f"{path}.{name}")
            reason = reason or nested
        known[name] = item
    return known, reason


@dataclass(frozen=True)
class AccessFile:
    owner: str
    projects: Mapping[str, Project]            # by project name
    principals: Mapping[str, Principal]
    credentials: Mapping[str, Credential]
    grants: tuple[Grant, ...]
    flags: Mapping[str, Flags]                 # by plugin principal
    pairings: tuple[Pairing, ...]
    head: str                                  # the newest tombstone hash known here
    inert: tuple[InertRow, ...] = ()
    extra: Mapping[Any, Any] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def notices(self) -> tuple[str, ...]:
        envelopes = (f"{grant.id}: approvals: envelope needs 0.14.4; treated as confirm until then"
                     for grant in self.grants if isinstance(grant, PluginGrant) and grant.approvals == "envelope")
        return (*envelopes, *(f"{row.section}: {row.key} is kept but not in force: {row.reason}"
                              for row in self.inert))

    def inert_in(self, section: str) -> tuple[InertRow, ...]:
        return tuple(row for row in self.inert if row.section == section)


# --- parsing ----------------------------------------------------------------

class _Loader(yaml.SafeLoader):
    """SafeLoader that refuses what a rewrite could not keep, or would hide."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are not used in this file.")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _value in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ValueError("YAML merge keys are not used in this file.")
            key = self.construct_object(key_node, deep=True)
            try:
                repeated = key in seen
            except TypeError as exc:
                raise ValueError("A key must be a plain value.") from exc
            if repeated:
                raise ValueError(f"`{shown(key)}` appears twice.")
            seen.add(key)
        return super().construct_mapping(node, deep)


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


_KNOWN = ("version", "owner", "projects", "principals", "credentials", "grants", "flags", "pairings",
          "tombstones")


def parse_access(data: bytes) -> AccessFile:
    """The access file, checked; an AccessFileError names what is wrong."""
    access = _parse(data)
    for notice in access.notices:
        _LOGGER.warning("%s: %s", ACCESS_FILE, notice)
    return access


def _parse(data: bytes) -> AccessFile:
    if len(data) > ACCESS_MAX_BYTES:
        raise AccessFileError(f"{ACCESS_FILE} is over {ACCESS_MAX_BYTES} bytes.")
    try:
        return _access(yaml.load(data.decode("utf-8"), Loader=_Loader))  # noqa: S506 - a SafeLoader
    except RecursionError as exc:
        raise AccessFileError(f"{ACCESS_FILE} is nested too deeply.") from exc
    except (yaml.YAMLError, ValueError) as exc:
        raise AccessFileError(f"{ACCESS_FILE} is not valid: {exc}") from exc


def _access(raw) -> AccessFile:
    if not isinstance(raw, dict):
        raise ValueError("it must be a mapping.")
    if type(raw.get("version")) is not int or raw["version"] != VERSION:
        raise ValueError(f"version must be {VERSION}.")
    missing = [name for name in _KNOWN if name not in raw]
    if missing:
        raise ValueError(f"Missing required section {', '.join(missing)}.")
    owner = check_id(IdKind.PRINCIPAL, raw["owner"], "owner")
    inert, unused = [], set()                  # unused: the ids of inert projects and principals

    def in_force(section, key, value, reason, *belongs_to) -> bool:
        held = next((id for id in belongs_to if id in unused), None)
        reason = reason or (held and f"it belongs to {held}, which is not in force")
        if reason:
            inert.append(InertRow(section, key, MappingProxyType(value), reason))
        return not reason

    projects = {}
    for name, value in _mapped(raw["projects"], "projects").items():
        validate_storage_project_name(name)
        known, reason = _known(Project, value, f"projects.{name}")
        row = _row(Project, known, f"projects.{name}")
        if in_force("projects", name, value, reason):
            projects[name] = row
        else:
            unused.add(row.id)
    principals = {}
    for key, value in _mapped(raw["principals"], "principals").items():
        path = f"principals.{check_id(IdKind.PRINCIPAL, key, f'principals key {shown(key)}')}"
        kind = text(_mapped(value, path).get("type"), f"{path}.type")
        cls, row, reason = _PRINCIPAL_TYPES.get(kind), None, f"this release does not know principal type `{shown(kind)}`"
        if cls:
            known, reason = (value, None) if cls is OwnerPrincipal else _known(cls, value, path, ("type",))
            row = _row(cls, known, path, ("type",))
        if in_force("principals", key, value, reason, getattr(row, "project", None)):
            principals[key] = row
        else:
            unused.add(key)
    credentials = {}
    for key, value in _mapped(raw["credentials"], "credentials").items():
        path = f"credentials.{check_id(IdKind.CREDENTIAL, key, f'credentials key {shown(key)}')}"
        of_owner = _mapped(value, path).get("principal") == owner
        known, reason = (value, None) if of_owner else _known(Credential, value, path)
        row = _credential(_row(Credential, known, path), path)
        if in_force("credentials", key, value, reason, row.principal):
            credentials[key] = row
    grants = []
    for n, value in enumerate(_list(raw["grants"], "grants")):
        row, reason = _grant(value, f"grants[{n}]", principals, unused)
        if in_force("grants", value["id"], value, reason, value["principal"], getattr(row, "project", None)):
            grants.append(row)
    flags = {}
    for key, value in _mapped(raw["flags"], "flags").items():
        path = f"flags.{check_id(IdKind.PRINCIPAL, key, f'flags key {shown(key)}')}"
        known, reason = _known(Flags, value, path)
        row = _row(Flags, known, path)
        if in_force("flags", key, value, reason, key):
            flags[key] = row
    pairings = []
    for n, value in enumerate(_list(raw["pairings"], "pairings")):
        known, reason = _known(Pairing, value, f"pairings[{n}]")
        row = _row(Pairing, known, f"pairings[{n}]")
        if in_force("pairings", row.id, value, reason, row.consumer.project, row.consumer.principal,
                    row.provider.project):
            pairings.append(row)
    pointer = raw["tombstones"]
    check_fields(pointer, "tombstones", ("file", "head"))
    if pointer["file"] != TOMBSTONES_NAME:
        raise ValueError(f"tombstones.file must be {TOMBSTONES_NAME}.")
    access = AccessFile(
        owner, MappingProxyType(projects), MappingProxyType(principals), MappingProxyType(credentials),
        tuple(grants), MappingProxyType(flags), tuple(pairings), hash_text(pointer["head"], "tombstones.head"),
        tuple(inert),
        MappingProxyType({key: value for key, value in raw.items() if key not in _KNOWN}))
    _check_references(access)
    return access


def _mapped(value, path):
    if not isinstance(value, dict):
        raise ValueError(f"{path} must be a mapping.")
    return value


def _list(value, path):
    if not isinstance(value, list):
        raise ValueError(f"{path} must be a list.")
    return value


def _unique(values, path, name):
    seen = set()
    for value in values:
        if value in seen:
            raise ValueError(f"{path} has {name} {value} twice.")
        seen.add(value)


def _credential(row: Credential, path: str) -> Credential:
    kind, _, encoded = row.public_key.partition(" ")
    key = parse_public_key(kind, encoded, f"{path}.public_key")
    if key.kind != row.kind:
        raise ValueError(f"{path}.kind does not match its public key.")
    if key.fingerprint != row.fingerprint:
        raise ValueError(f"{path}.fingerprint does not match its public key.")
    return row


def _grant(value, path, principals, unused) -> tuple[Grant | None, str | None]:
    """(the grant, None), or (None, why it is inert), or (None, None) when its holder is."""
    holder = check_id(IdKind.PRINCIPAL, _mapped(value, path).get("principal"), f"{path}.principal")
    check_id(IdKind.GRANT, value.get("id"), f"{path}.id")
    if holder in unused:
        return None, None
    cls = {AgentPrincipal: PresetGrant, PluginPrincipal: PluginGrant}.get(type(principals.get(holder)))
    if cls is None:
        raise ValueError(f"{path}.principal must be a project-agent or plugin principal in this file.")
    known, reason = _known(cls, value, path)
    if cls is PresetGrant and "preset" in known and text(known["preset"], f"{path}.preset") not in PRESETS:
        reason = f"this release does not know preset `{shown(known.pop('preset'))}`"
    if reason:                       # a shape of a later release: it may lack fields too
        for name, item in known.items():
            _CHECKS[cls][name](item, f"{path}.{name}")
        return None, reason
    grant = _row(cls, value, path)
    if cls is PresetGrant:
        return grant, None
    if grant.project == ALL_PROJECTS and grant.reads:
        raise ValueError(f'{path}.reads must be empty on project "*".')
    if grant.tier is None and not grant.reads:
        raise ValueError(f"{path}.tier may be null only when reads names something.")
    return grant, None


def _check_references(access: AccessFile) -> None:
    kinds, projects = access.principals, {row.id for row in access.projects.values()}

    def principal(value, path, *types):
        if not isinstance(kinds.get(value), types):
            raise ValueError(f"{path} must name a principal in this file of type {' or '.join(cls.TYPE for cls in types)}.")

    def project(value, path):
        if value not in projects:
            raise ValueError(f"{path} names a project that is not enrolled in this file.")

    def unique(rows, section, name):
        """An inert row counts too: a later release will use it again."""
        _unique([*(getattr(row, name) for row in rows), *(row.raw[name] for row in access.inert_in(section))],
                section, name)

    unique(access.projects.values(), "projects", "id")
    principal(access.owner, "owner", OwnerPrincipal)
    if sum(isinstance(row, OwnerPrincipal) for row in kinds.values()) != 1:
        raise ValueError("principals must hold exactly one owner.")
    _unique([row.plugin for row in kinds.values() if isinstance(row, PluginPrincipal)], "principals", "plugin")
    for key, row in kinds.items():
        if isinstance(row, WorkloadPrincipal):
            project(row.project, f"principals.{key}.project")
    for key, row in access.credentials.items():
        principal(row.principal, f"credentials.{key}.principal", OwnerPrincipal, AgentPrincipal)
    unique(access.credentials.values(), "credentials", "fingerprint")
    unique(access.grants, "grants", "id")
    _unique([f"{grant.principal} on {grant.project}" for grant in access.grants], "grants", "principal")
    for n, grant in enumerate(access.grants):
        if grant.project != ALL_PROJECTS:
            project(grant.project, f"grants[{n}].project")
    for key in access.flags:
        principal(key, f"flags.{key}", PluginPrincipal)
    unique(access.pairings, "pairings", "id")
    for n, row in enumerate(access.pairings):
        path = f"pairings[{n}]"
        project(row.consumer.project, f"{path}.consumer.project")
        project(row.provider.project, f"{path}.provider.project")
        principal(row.consumer.principal, f"{path}.consumer.principal", WorkloadPrincipal)
        if kinds[row.consumer.principal].project != row.consumer.project:
            raise ValueError(f"{path}.consumer.principal belongs to another project.")
        if row.consumer.project == row.provider.project:
            raise ValueError(f"{path} must join two different projects.")
        if not row.data and not row.events:
            raise ValueError(f"{path} must share data or events.")


# --- rendering --------------------------------------------------------------

def plain(value):
    """A row, or any part of one, as it is written."""
    if is_dataclass(value):
        kind = {"type": value.TYPE} if hasattr(value, "TYPE") else {}
        return kind | {item.name: plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    return [plain(item) for item in value] if isinstance(value, tuple) else value


def _same(left, right) -> bool:
    """Equal in value and in type, all the way down."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return len(left) == len(right) and all(
            _same(a, b) and _same(left[a], right[b]) for a, b in zip(left, right))
    if isinstance(left, list):
        return len(left) == len(right) and all(map(_same, left, right))
    return repr(left) == repr(right) if isinstance(left, (float, datetime)) else left == right


def _opaque(access: AccessFile) -> list:
    """What this release does not interpret, to compare as plain data."""
    return [dict(access.extra), [[row.section, row.key, dict(row.raw)] for row in access.inert]]


def render_access(access: AccessFile) -> bytes:
    """The bytes to write, read back and compared before they are returned."""
    clash = [name for name in _KNOWN if name in access.extra]
    if clash:
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: {clash[0]} is not an unknown key.")
    document = {"version": VERSION, "owner": access.owner}
    document |= {name: plain(getattr(access, name)) for name in _KNOWN[2:-1]}
    for row in access.inert:
        section = document[row.section]
        if isinstance(section, list):
            section.append(dict(row.raw))
        elif row.key in section:
            raise AccessFileError(f"{ACCESS_FILE} cannot be written: {row.section} has {row.key} twice.")
        else:
            section[row.key] = dict(row.raw)
    document["tombstones"] = {"file": TOMBSTONES_NAME, "head": access.head}
    try:
        dumped = yaml.dump(document | dict(access.extra), Dumper=_Dumper, sort_keys=False, width=float("inf"))
        data = dumped.encode("utf-8")
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: {exc}") from exc
    back = _parse(data)
    if replace(back, extra=access.extra, inert=access.inert) != access or not _same(_opaque(back), _opaque(access)):
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: a value would change when read back.")
    return data


# --- the two together -------------------------------------------------------

@dataclass(frozen=True)
class AccessView:
    """What is in force. Every *now* is an aware datetime."""
    access: AccessFile
    ledger: Ledger

    def revocation(self, id: str) -> Tombstone | None:
        return next((entry for entry in reversed(self.ledger.entries) if entry.id == id), None)

    def newest_for_key(self, fingerprint: str) -> Tombstone | None:
        """The tombstone a reinstated credential must name."""
        return next((entry for entry in reversed(self.ledger.entries) if entry.fingerprint == fingerprint), None)

    def credential_for_key(self, fingerprint: str) -> str | None:
        """The credential id holding this key, active or not; credential_refusal says why not."""
        held = {row.fingerprint: key for key, row in self.access.credentials.items()}
        held |= {row.raw["fingerprint"]: row.key for row in self.access.inert_in("credentials")}
        return held.get(fingerprint)

    def project_name(self, project_id: str) -> str | None:
        return next((name for name, row in self.access.projects.items()
                     if row.id == project_id and not self.revocation(project_id)), None)

    def credential_refusal(self, credential_id: str, now: datetime) -> str | None:
        """Why this credential may not be used now, or None."""
        row = self.access.credentials.get(credential_id)
        if row is None:
            kept = next((row for row in self.access.inert_in("credentials") if row.key == credential_id), None)
            return (f"{credential_id} is enrolled but not in force: {kept.reason}." if kept
                    else f"{credential_id} is not an enrolled key.")
        owner = row.principal == self.access.owner
        if self.ledger.fault and not owner:
            return f"Project keys are refused: {self.ledger.fault}"
        for id in (credential_id, row.principal):
            if entry := self.revocation(id):
                return _revoked(id, entry)
        newest = self.newest_for_key(row.fingerprint)
        if row.reinstates is None:
            if newest:
                return _revoked("this key", newest)
        elif newest is None or newest.hash != row.reinstates:
            # Behind a fault the named entry may be in the part that did not
            # verify. The owner's key still works, to repair the file.
            hashes = {entry.hash for entry in self.ledger.entries}
            if not (self.ledger.fault and row.reinstates not in hashes):
                return f"{credential_id} was reinstated against a revocation that is not the newest for its key."
        return (None if owner else _clock_behind(credential_id, row.added_at, row.expires_at, now)) \
            or _expired(credential_id, row.expires_at, now)

    def grant_refusal(self, grant: Grant, now: datetime) -> str | None:
        """Why this grant is not in force now, or None."""
        refusal = self._refusal((grant.id, grant.principal, grant.project), getattr(grant, "expires_at", None), now)
        if refusal or not isinstance(grant, PresetGrant):
            return refusal
        return _clock_behind(grant.id, grant.granted_at, grant.expires_at, now)

    def grants_for(self, principal_id: str, now: datetime) -> tuple[Grant, ...]:
        """The grants in force; empty for the owner, whose authority is implicit."""
        if self.ledger.fault and principal_id != self.access.owner:
            raise AccessFileError(self.ledger.fault)
        return tuple(grant for grant in self.access.grants
                     if grant.principal == principal_id and self.grant_refusal(grant, now) is None)

    def pairing_refusal(self, pairing: Pairing, now: datetime) -> str | None:
        """Why this pairing is not in force now, or None."""
        consumer, provider = pairing.consumer, pairing.provider
        return self._refusal((pairing.id, consumer.principal, consumer.project, provider.project),
                             pairing.expires_at, now)

    def _refusal(self, ids: tuple[str, ...], expires_at: str | None, now: datetime) -> str | None:
        if self.ledger.fault:
            return self.ledger.fault
        for id in ids:
            if entry := self.revocation(id):
                return _revoked(id, entry)
        return _expired(ids[0], expires_at, now)

    def security_view(self, principal_id: str) -> bool:
        if self.ledger.fault:
            raise AccessFileError(self.ledger.fault)
        flags = self.access.flags.get(principal_id)
        return flags is not None and flags.security_view and not self.revocation(principal_id)


def _revoked(what: str, entry: Tombstone) -> str:
    return f"{what} was revoked at {entry.revoked_at}: {entry.reason}"


def _clock_behind(what: str, since: str, expires_at: str | None, now: datetime) -> str | None:
    """An expiry means nothing while the clock is before the day the row was made."""
    if expires_at is None or parse_time(since) - now <= CLOCK_ALLOWANCE:
        return None
    return (f"The box's clock is behind: it says {format_time(now)}, but {what} was added at {since}. Correct the "
            f"clock; if {what} was added while the clock was ahead, revoke it and add it again.")


def _expired(what: str, expires_at: str | None, now: datetime) -> str | None:
    if expires_at is None or now < parse_time(expires_at):
        return None
    return f"{what} expired at {expires_at}."
