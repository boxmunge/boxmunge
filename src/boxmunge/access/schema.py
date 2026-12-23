# SPDX-License-Identifier: Apache-2.0
"""The access file, version 2, and its tombstones: parsing, rendering, resolving.

Everything here is a pure function over bytes; opening, locking and writing the
files belong to the store. config/access.yml says who holds what. The
tombstone file says what was revoked: it only ever grows, each line carries the
hash of the one before, and the access file records the newest hash it knows
(the head). An AccessView is the two together, and is what callers ask.

An unknown field inside a row is an error that names it. An unknown top-level
key is kept as parsed and written back, never interpreted.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field, fields, is_dataclass, replace
from datetime import datetime
from types import MappingProxyType
from typing import Any, Callable, ClassVar, Mapping

import yaml

from boxmunge.access.ids import (
    FINGERPRINT_RE, KEY_KINDS, IdKind, check_id, data_name, format_time, hash_text, id_of, is_id,
    is_service_id, nonce_text, nonempty, nullable, one_of, parse_public_key, parse_time, plugin_name, text,
    time_text, true_or_false, unique_list,
)
from boxmunge.access.presets import PRESETS
from boxmunge.closed_manifest import check_fields, shown
from boxmunge.paths import validate_storage_project_name

VERSION = 2
ACCESS_MAX_BYTES = 256 * 1024
TOMBSTONES_MAX_BYTES = 4 * 1024 * 1024
TOMBSTONES_NAME = "access-tombstones"          # the pointer in access.yml
ACCESS_FILE = "config/access.yml"
TOMBSTONES_FILE = "/var/lib/boxmunge/access/access-tombstones.jsonl"
GENESIS = "sha256:" + "0" * 64                 # the head before any tombstone
REPAIR_COMMAND = "sudo boxmunge-server access verify --repair"
ALL_PROJECTS = "*"
# A read in a plugin grant, and the operation it opens.
READS: Mapping[str, str] = MappingProxyType({"logs": "project.logs", "security": "security.project"})
TIERS = ("observe", "operate", "manage")
APPROVALS = ("confirm", "envelope")

_LOGGER = logging.getLogger("boxmunge")


class AccessFileError(ValueError):
    """The access file cannot be used, or a change to it cannot be written."""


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
_PRINCIPAL_TYPES = {cls.TYPE: cls for cls in (OwnerPrincipal, AgentPrincipal, PluginPrincipal, WorkloadPrincipal)}


def _row(cls, value, path, extra=()):
    checks = _CHECKS[cls]
    optional = {"approvals"} & set(checks)
    check_fields(value, path, (set(checks) | set(extra)) - optional, optional)
    return cls(**{name: check(value[name], f"{path}.{name}") for name, check in checks.items() if name in value})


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
    extra: Mapping[Any, Any] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def notices(self) -> tuple[str, ...]:
        return tuple(f"{grant.id}: approvals: envelope needs 0.14.4; treated as confirm until then"
                     for grant in self.grants
                     if isinstance(grant, PluginGrant) and grant.approvals == "envelope")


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
    projects = {}
    for name, row in _mapped(raw["projects"], "projects").items():
        validate_storage_project_name(name)
        projects[name] = _row(Project, row, f"projects.{name}")
    _unique([row.id for row in projects.values()], "projects", "id")
    principals = {}
    for key, row in _mapped(raw["principals"], "principals").items():
        path = f"principals.{check_id(IdKind.PRINCIPAL, key, f'principals key {shown(key)}')}"
        cls = _PRINCIPAL_TYPES[one_of(tuple(_PRINCIPAL_TYPES))(_mapped(row, path).get("type"), f"{path}.type")]
        principals[key] = _row(cls, row, path, ("type",))
    credentials = {}
    for key, row in _mapped(raw["credentials"], "credentials").items():
        path = f"credentials.{check_id(IdKind.CREDENTIAL, key, f'credentials key {shown(key)}')}"
        credentials[key] = _credential(_row(Credential, row, path), path)
    flags = {key: _row(Flags, row, f"flags.{shown(key)}") for key, row in _mapped(raw["flags"], "flags").items()}
    grants = tuple(_grant(row, f"grants[{n}]", principals) for n, row in enumerate(_list(raw["grants"], "grants")))
    pairings = tuple(_row(Pairing, row, f"pairings[{n}]")
                     for n, row in enumerate(_list(raw["pairings"], "pairings")))
    pointer = raw["tombstones"]
    check_fields(pointer, "tombstones", ("file", "head"))
    if pointer["file"] != TOMBSTONES_NAME:
        raise ValueError(f"tombstones.file must be {TOMBSTONES_NAME}.")
    access = AccessFile(
        check_id(IdKind.PRINCIPAL, raw["owner"], "owner"), MappingProxyType(projects),
        MappingProxyType(principals), MappingProxyType(credentials), grants, MappingProxyType(flags), pairings,
        hash_text(pointer["head"], "tombstones.head"),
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


def _grant(value, path, principals) -> Grant:
    holder = principals.get(check_id(IdKind.PRINCIPAL, _mapped(value, path).get("principal"), f"{path}.principal"))
    if isinstance(holder, AgentPrincipal):
        return _row(PresetGrant, value, path)
    if not isinstance(holder, PluginPrincipal):
        raise ValueError(f"{path}.principal must be a project-agent or plugin principal in this file.")
    grant = _row(PluginGrant, value, path)
    if grant.project == ALL_PROJECTS and grant.reads:
        raise ValueError(f'{path}.reads must be empty on project "*".')
    if grant.tier is None and not grant.reads:
        raise ValueError(f"{path}.tier may be null only when reads names something.")
    return grant


def _check_references(access: AccessFile) -> None:
    kinds, projects = access.principals, {row.id for row in access.projects.values()}

    def principal(value, path, *types):
        if not isinstance(kinds.get(value), types):
            raise ValueError(f"{path} must name a principal in this file of type {' or '.join(cls.TYPE for cls in types)}.")

    def project(value, path):
        if value not in projects:
            raise ValueError(f"{path} names a project that is not enrolled in this file.")

    principal(access.owner, "owner", OwnerPrincipal)
    if sum(isinstance(row, OwnerPrincipal) for row in kinds.values()) != 1:
        raise ValueError("principals must hold exactly one owner.")
    _unique([row.plugin for row in kinds.values() if isinstance(row, PluginPrincipal)], "principals", "plugin")
    for key, row in kinds.items():
        if isinstance(row, WorkloadPrincipal):
            project(row.project, f"principals.{key}.project")
    for key, row in access.credentials.items():
        principal(row.principal, f"credentials.{key}.principal", OwnerPrincipal, AgentPrincipal)
    _unique([row.fingerprint for row in access.credentials.values()], "credentials", "fingerprint")
    _unique([grant.id for grant in access.grants], "grants", "id")
    _unique([f"{grant.principal} on {grant.project}" for grant in access.grants], "grants", "principal")
    for n, grant in enumerate(access.grants):
        if grant.project != ALL_PROJECTS:
            project(grant.project, f"grants[{n}].project")
    for key in access.flags:
        principal(key, f"flags.{shown(key)}", PluginPrincipal)
    _unique([row.id for row in access.pairings], "pairings", "id")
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

def _plain(value):
    if is_dataclass(value):
        kind = {"type": value.TYPE} if hasattr(value, "TYPE") else {}
        return kind | {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    return [_plain(item) for item in value] if isinstance(value, tuple) else value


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


def render_access(access: AccessFile) -> bytes:
    """The bytes to write, read back and compared before they are returned."""
    clash = [name for name in _KNOWN if name in access.extra]
    if clash:
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: {clash[0]} is not an unknown key.")
    document = {"version": VERSION, "owner": access.owner}
    document |= {name: _plain(getattr(access, name)) for name in _KNOWN[2:-1]}
    document["tombstones"] = {"file": TOMBSTONES_NAME, "head": access.head}
    try:
        dumped = yaml.dump(document | dict(access.extra), Dumper=_Dumper, sort_keys=False, width=float("inf"))
        data = dumped.encode("utf-8")
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: {exc}") from exc
    back = _parse(data)
    if replace(back, extra=access.extra) != access or not _same(dict(back.extra), dict(access.extra)):
        raise AccessFileError(f"{ACCESS_FILE} cannot be written: a value would change when read back.")
    return data


# --- tombstones -------------------------------------------------------------

_TOMBSTONE_KINDS = {kind.name.lower(): kind for kind in (
    IdKind.CREDENTIAL, IdKind.GRANT, IdKind.PRINCIPAL, IdKind.PROJECT, IdKind.PAIRING)}


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class Tombstone:
    seq: int
    kind: str
    id: str
    fingerprint: str | None      # a credential's; absent from the line otherwise
    revoked_at: str
    by: str
    reason: str
    prev: str
    hash: str

    @property
    def line(self) -> bytes:
        """The whole line to append, newline included."""
        return _canonical({key: value for key, value in vars(self).items() if value is not None}) + b"\n"


def _tombstone(record: dict, seq: int, prev: str) -> Tombstone:
    """*record*, without its hash, checked as entry *seq* after *prev*."""
    kind = one_of(tuple(_TOMBSTONE_KINDS))(record.get("kind"), "kind")
    names = ["seq", "kind", "id", "revoked_at", "by", "reason", "prev"]
    check_fields(record, "tombstone", names + (["fingerprint"] if kind == "credential" else []))
    if type(record["seq"]) is not int or record["seq"] != seq or record["prev"] != prev:
        raise ValueError("it does not follow the line before it")
    check_id(_TOMBSTONE_KINDS[kind], record["id"], "id")
    time_text(record["revoked_at"], "revoked_at")
    text(record["reason"], "reason")
    if not is_id(IdKind.PRINCIPAL, record["by"]) and not is_service_id(record["by"]):
        raise ValueError("by must be a principal id or a platform service.")
    fingerprint = record.get("fingerprint")
    if kind == "credential" and (not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint)):
        raise ValueError("fingerprint must be a SHA256 key fingerprint.")
    digest = "sha256:" + hashlib.sha256(_canonical(record)).hexdigest()
    return Tombstone(**{"fingerprint": None, **record}, hash=digest)


@dataclass(frozen=True)
class Ledger:
    """The tombstones that verified, and what is wrong with the rest, if anything."""
    entries: tuple[Tombstone, ...]
    pending: int = 0             # entries newer than the recorded head
    fault: str | None = None

    @property
    def head(self) -> str:
        return self.entries[-1].hash if self.entries else GENESIS


def read_ledger(data: bytes | None, head: str, *, unreadable: str | None = None) -> Ledger:
    """The tombstone file's bytes checked against the head in the access file.

    *data* is None for a missing file; *unreadable* is why it could not be read.
    Entries that verify always apply, a fault or not: they can only revoke.
    """
    def fault(entries, problem):
        return Ledger(tuple(entries), 0, f"{problem} The owner repairs it with: {REPAIR_COMMAND}")

    if unreadable is not None:
        return fault((), f"{TOMBSTONES_FILE} cannot be read ({unreadable}).")
    if data is None:
        if head == GENESIS:
            return Ledger(())
        return fault((), f"{TOMBSTONES_FILE} is missing, but {ACCESS_FILE} records revocations.")
    if len(data) > TOMBSTONES_MAX_BYTES:
        return fault((), f"{TOMBSTONES_FILE} is over {TOMBSTONES_MAX_BYTES} bytes.")
    entries, last = [], GENESIS
    for seq, line in enumerate(data.splitlines(keepends=True), 1):
        try:
            record = json.loads(line)
            digest = record.pop("hash")
            entry = _tombstone(record, seq, last)
            if entry.hash != digest or entry.line != line:
                raise ValueError("its hash or form is wrong")
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError) as exc:
            return fault(entries, f"{TOMBSTONES_FILE} is corrupt at line {seq} ({shown(exc)}).")
        entries.append(entry)
        last = entry.hash
    chain = [GENESIS, *(entry.hash for entry in entries)]
    if head not in chain:
        return fault(entries, f"{ACCESS_FILE} and {TOMBSTONES_FILE} do not match: the recorded head is not "
                              "in the file.")
    return Ledger(tuple(entries), len(entries) - chain.index(head))


def next_tombstone(ledger: Ledger, *, kind: str, id: str, by: str, reason: str, revoked_at: datetime,
                   fingerprint: str | None = None) -> Tombstone:
    """The entry that follows *ledger*; its hash is the head to record."""
    if ledger.fault:
        raise AccessFileError(f"Nothing was revoked. {ledger.fault}")
    if any(entry.id == id for entry in ledger.entries):
        raise AccessFileError(f"{id} is already revoked.")
    seq = len(ledger.entries) + 1
    record = {"seq": seq, "kind": kind, "id": id, "revoked_at": format_time(revoked_at), "by": by,
              "reason": reason, "prev": ledger.head}
    entry = _tombstone(record | ({} if fingerprint is None else {"fingerprint": fingerprint}), seq, ledger.head)
    if sum(len(item.line) for item in (*ledger.entries, entry)) > TOMBSTONES_MAX_BYTES:
        raise AccessFileError(f"Nothing was revoked: {TOMBSTONES_FILE} would pass {TOMBSTONES_MAX_BYTES} bytes.")
    return entry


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
        """The credential id holding this key, active or not."""
        return next((key for key, row in self.access.credentials.items() if row.fingerprint == fingerprint), None)

    def project_name(self, project_id: str) -> str | None:
        return next((name for name, row in self.access.projects.items()
                     if row.id == project_id and not self.revocation(project_id)), None)

    def credential_refusal(self, credential_id: str, now: datetime) -> str | None:
        """Why this credential may not be used now, or None."""
        row = self.access.credentials.get(credential_id)
        if row is None:
            return f"{credential_id} is not an enrolled key."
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
        return _expired(credential_id, row.expires_at, now)

    def grant_refusal(self, grant: Grant, now: datetime) -> str | None:
        """Why this grant is not in force now, or None."""
        return self._refusal((grant.id, grant.principal, grant.project), getattr(grant, "expires_at", None), now)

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


def _expired(what: str, expires_at: str | None, now: datetime) -> str | None:
    if expires_at is None or now < parse_time(expires_at):
        return None
    return f"{what} expired at {expires_at}."
