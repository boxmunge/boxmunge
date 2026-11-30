# SPDX-License-Identifier: Apache-2.0
"""The operator's supply-chain decisions, one record each.

`state/supply-chain/decisions/<project>.json` holds a project's pins, its
trusted publishers and the history of its one-shot `skip_cooldown` and
`accept_drift` decisions; `decisions/.host.json` holds the host's trusted
publishers (project null). Deploy owns both: govern jobs run in the
deploy-user job worker.

Every write goes through update_decisions, which holds the file's
decision-write lock (`paths.supply_chain_govern`) around the read, change
and write; a check-then-add (refuse a second pin of a service, say) goes
inside its `change`, so it is atomic. add_decision and remove_decision
are thin wrappers. Lock order: the project lock (taken by the caller),
then the decision-write lock, then a ledger lock
(supply_chain.ledger.update_ledger), innermost. The lock is taken through
supply_chain.locks.write_lock: a `change` that writes the same file's
decisions again raises RuntimeError rather than hang.

Fields by kind: `pin`, `skip_cooldown` and `accept_drift` are a project's,
name its `service` and `digest`, and have no identity or attestation. A
`trust` has an `identity` and the publisher's `name`, and no service or
digest; a project trust (an
agent may make one) carries the `attestation` of what was checked, a host
trust (project null, operator-only) none. Only a trust may be the
host's. A trust's identity is verify.Identity, so a record whose identity
cosign could not be asked to check (an unanchored subject regexp, a
non-canonical match_prefix) is refused when made and corrupt when read.
A record out of shape is corrupt (StateError naming the file), never
defaulted. Root reads the file through fs_nofollow.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal, get_args

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.state import StateError
from boxmunge.supply_chain.locks import write_lock
from boxmunge.supply_chain.refs import DIGEST_RE
from boxmunge.supply_chain.timestamps import parse_z, to_z, utc_aware
from boxmunge.supply_chain.verify import Identity

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

DECISIONS_VERSION = 1
REASON_MAX = 500
ATTESTATION_MIN, ATTESTATION_MAX = 40, 2000

Kind = Literal["pin", "trust", "skip_cooldown", "accept_drift"]
KINDS: tuple[str, ...] = get_args(Kind)

_ULID_RE = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
_URL_RE = re.compile(r"https://[^\s/]+\.[^\s/]+")


def text_problem(what: str, value: object) -> str | None:
    """Why `value` cannot be a decision's free text (a name, reason or
    attestation): it is not a string, or it holds a newline, tab or other
    character that is not printable. That text reaches the operator's
    push and terminal, where a newline could forge a line of its own and an
    escape sequence could rewrite the screen. None when it is fine."""
    if not isinstance(value, str):
        return f"{what} is not text"
    bad = next((c for c in value if not c.isprintable()), None)
    if bad is not None:
        return (f"{what} holds {bad!r}: write it on one line, without control "
                f"characters")
    return None


def attestation_problem(text: object) -> str | None:
    """Why `text` cannot be a project trust's attestation, or None."""
    problem = text_problem("the attestation", text)
    if problem is not None:
        return problem
    assert isinstance(text, str)
    size = len(text.strip())
    if not ATTESTATION_MIN <= size <= ATTESTATION_MAX:
        return (f"the attestation is {size} characters without its surrounding space; it "
                f"needs {ATTESTATION_MIN}-{ATTESTATION_MAX}: say what was checked and where")
    if not _URL_RE.search(text):
        return ("the attestation names no https:// URL: give the address of the publisher's "
                "docs or release workflow where the identity was confirmed")
    return None
NAME_MAX = 100
_FIELDS = ("id", "kind", "project", "service", "repository", "digest", "identity",
           "reason", "attestation", "actor", "created_at", "name")
_IDENTITY_FIELDS = ("issuer", "subject_regexp", "match_prefix", "source_repository")


@dataclass(frozen=True)
class Decision:
    id: str
    kind: Kind
    project: str | None
    service: str | None
    repository: str | None
    digest: str | None
    identity: Identity | None
    reason: str
    attestation: str | None
    actor: str
    created_at: datetime
    # A trust's publisher name (1-NAME_MAX characters); None for every other kind.
    name: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"decision kind {self.kind!r} is not one of {KINDS}")
        if not isinstance(self.id, str) or not _ULID_RE.fullmatch(self.id):
            raise ValueError(f"decision id {self.id!r} is not a ulid")
        if not isinstance(self.reason, str) or not self.reason.strip() \
                or len(self.reason) > REASON_MAX:
            raise ValueError(f"decision reason must be 1-{REASON_MAX} characters")
        problem = text_problem("the reason", self.reason)
        if problem is not None:
            raise ValueError(problem)
        for field in ("project", "service", "repository"):
            value = getattr(self, field)
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"decision {field} {value!r} is not a string")
        if self.digest is not None and (
                not isinstance(self.digest, str) or not DIGEST_RE.fullmatch(self.digest)):
            raise ValueError(f"decision digest {self.digest!r} is not sha256:<64 hex>")
        if not isinstance(self.actor, str) or not self.actor:
            raise ValueError(f"decision actor {self.actor!r} is not a principal id")
        utc_aware(self.created_at, "decision created_at")
        if self.kind == "trust":
            self._check_trust()
        else:
            self._check_service_decision()

    def _check_service_decision(self) -> None:
        for field in ("project", "service", "digest"):
            if getattr(self, field) is None:
                raise ValueError(f"a {self.kind} decision needs a {field}")
        if self.identity is not None:
            raise ValueError(f"a {self.kind} decision has no identity: only a trust does")
        if self.attestation is not None:
            raise ValueError("only a project trust carries an attestation")
        if self.name is not None:
            raise ValueError(f"a {self.kind} decision has no name: only a trust does")

    def _check_trust(self) -> None:
        if not isinstance(self.identity, Identity):
            raise ValueError("a trust decision needs an identity")
        if self.service is not None or self.digest is not None:
            raise ValueError("a trust decision names no service or digest")
        if not isinstance(self.name, str) or not self.name.strip() \
                or len(self.name) > NAME_MAX or self.name != self.name.strip():
            raise ValueError(f"a trust decision needs its publisher's name: 1-{NAME_MAX} "
                             f"characters, no leading or trailing space")
        problem = text_problem("the name", self.name)
        if problem is not None:
            raise ValueError(problem)
        if self.project is None:
            if self.attestation is not None:
                raise ValueError("only a project trust carries an attestation")
            return
        problem = attestation_problem(self.attestation)
        if problem is not None:
            raise ValueError(f"a project trust needs an attestation: {problem}")


def read_decisions(paths: BoxPaths, project: str | None) -> tuple[Decision, ...]:
    """The project's decisions (the host's for None), oldest first; () when
    there is no file. Raises StateError, naming the file, for one that
    cannot be read or used (a link or other non-regular file is refused)."""
    path = paths.supply_chain_decisions(project)
    try:
        text = read_text_nofollow_or_none(path)
    except (OSError, UnicodeDecodeError) as e:
        raise StateError(f"cannot read {path}: {e}") from e
    if text is None:
        return ()
    try:
        return _parse(json.loads(text), project)
    except (ValueError, TypeError) as e:
        raise StateError(f"{path} is not a supply-chain decisions record: {e}") from e


def update_decisions(
    paths: BoxPaths, project: str | None,
    change: Callable[[tuple[Decision, ...]], tuple[Decision, ...]],
) -> tuple[Decision, ...]:
    """Apply `change` to the file's decisions under its decision-write
    lock, write the result and return it. Every decision returned must be
    the file's own (ValueError otherwise). `change` may take a ledger lock
    (it is inner), never this lock again (RuntimeError)."""
    with write_lock(paths.supply_chain_govern(project)):
        decisions = change(read_decisions(paths, project))
        for d in decisions:
            _owned(d, project)
        if len({d.id for d in decisions}) != len(decisions):
            raise ValueError("a decision id would be recorded twice")
        _write(paths, project, decisions)
    return decisions


def add_decision(paths: BoxPaths, project: str | None, decision: Decision) -> None:
    def add(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
        if any(d.id == decision.id for d in decisions):
            raise ValueError(f"decision {decision.id} is already recorded")
        return (*decisions, decision)
    update_decisions(paths, project, add)


def remove_decision(paths: BoxPaths, project: str | None, id: str) -> Decision:
    """Remove and return decision `id`. Raises KeyError when there is none."""
    removed: list[Decision] = []

    def remove(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
        removed.extend(d for d in decisions if d.id == id)
        if not removed:
            raise KeyError(id)
        return tuple(d for d in decisions if d.id != id)
    update_decisions(paths, project, remove)
    return removed[0]


def pinned_services(paths: BoxPaths, project: str) -> frozenset[str]:
    """The project's held services. A pin's `digest` is informational: the
    digest approved when the pin was made. What a held service runs is its
    ledger approval (an approve moves it, and the pin stays)."""
    return frozenset(d.service for d in read_decisions(paths, project)
                     if d.kind == "pin" and d.service is not None)


def _write(paths: BoxPaths, project: str | None, decisions: tuple[Decision, ...]) -> None:
    doc = {"version": DECISIONS_VERSION, "decisions": [_doc(d) for d in decisions]}
    atomic_write_text(paths.supply_chain_decisions(project), json.dumps(doc, indent=1) + "\n",
                      0o640, refuse_link=True)


def _owned(decision: Decision, project: str | None) -> None:
    if decision.project != project:
        raise ValueError(f"decision {decision.id} is for {decision.project or 'the host'}, "
                         f"not {project or 'the host'}")


def _doc(d: Decision) -> dict[str, Any]:
    doc = {field: getattr(d, field) for field in _FIELDS}
    doc["identity"] = None if d.identity is None else {
        f: getattr(d.identity, f) for f in _IDENTITY_FIELDS}
    doc["created_at"] = to_z(d.created_at)
    return doc


def _parse(doc: object, project: str | None) -> tuple[Decision, ...]:
    if not isinstance(doc, dict) or set(doc) != {"version", "decisions"}:
        raise ValueError('expected {"version", "decisions"}')
    if type(doc["version"]) is not int or doc["version"] != DECISIONS_VERSION:
        raise ValueError(f"version {doc['version']!r}, expected {DECISIONS_VERSION}")
    if not isinstance(doc["decisions"], list):
        raise ValueError("decisions must be a list")
    decisions = []
    for entry in doc["decisions"]:
        if not isinstance(entry, dict) or set(entry) != set(_FIELDS):
            raise ValueError(f"each decision is exactly {{{', '.join(_FIELDS)}}}, got {entry!r}")
        identity = entry["identity"]
        if identity is not None and (not isinstance(identity, dict)
                                     or set(identity) != set(_IDENTITY_FIELDS)):
            raise ValueError(f"identity must be exactly {_IDENTITY_FIELDS}, got {identity!r}")
        decision = Decision(**{
            **entry, "identity": None if identity is None else Identity(**identity),
            "created_at": parse_z(entry["created_at"], f"decision {entry['id']!r} created_at")})
        _owned(decision, project)
        decisions.append(decision)
    if len({d.id for d in decisions}) != len(decisions):
        raise ValueError("a decision id is recorded twice")
    return tuple(decisions)
