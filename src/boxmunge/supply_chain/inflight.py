# SPDX-License-Identifier: Apache-2.0
"""The record of a container update in progress, for undoing an interrupted one.

container-update approves the digests it applies before it recreates
(container_update_apply). Just before that approval, under the target's
ledger lock, it writes `state/supply-chain/inflight/<target>.json`: when it
started and, for each service it changes, the digest it applies and the
approval, image ID and last failure the ledger held before. A healthy run,
a finished rollback, or a failure that changed nothing removes it.

A record still there means the run was killed or interrupted (SIGTERM,
an exception) between the approval and its end: the ledger may approve a
digest the containers do not run, or one that never passed its health
check. The next container-update of the target puts the previous approvals
back (each one a newer approval has not superseded), renders, recreates
on them and waits for health, and reports the interrupted update;
the `container-updates` health check shows the record until then. A
service whose new digest had already failed its health check (`failed`)
keeps that failure.

Deploy owns state/; root reads the file through fs_nofollow and writes it
atomically, refusing a link. A record out of shape is corrupt (StateError
naming the file), never defaulted.
"""
from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import HOWS, Approval
from boxmunge.supply_chain.refs import DIGEST_RE
from boxmunge.supply_chain.timestamps import parse_z, to_z, utc_aware

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

INFLIGHT_VERSION = 1


@dataclass(frozen=True)
class Pending:
    """One service an update changes: the `digest` it applies and the `how`
    it approves it by, and what the ledger held before. `failed`: the
    digest failed its health check."""

    digest: str
    how: str
    approved: Approval | None
    image_id: str | None
    last_failed: str | None
    failed: bool

    def __post_init__(self) -> None:
        for field in ("digest", "image_id", "last_failed"):
            value = getattr(self, field)
            if value is not None and (not isinstance(value, str)
                                      or not DIGEST_RE.fullmatch(value)):
                raise ValueError(f"in-flight {field} {value!r} is not sha256:<64 hex>")
        if self.digest is None:
            raise ValueError("an in-flight service needs the digest it applies")
        if self.how not in HOWS:
            raise ValueError(f"in-flight how {self.how!r} is not one of {HOWS}")
        if self.approved is not None and not isinstance(self.approved, Approval):
            raise ValueError(f"in-flight approved {self.approved!r} is not an Approval")
        if not isinstance(self.failed, bool):
            raise ValueError(f"in-flight failed {self.failed!r} is not a boolean")


@dataclass(frozen=True)
class InFlight:
    target: str
    started_at: datetime
    services: Mapping[str, Pending]

    def __post_init__(self) -> None:
        utc_aware(self.started_at, "in-flight started_at")
        if not self.services or not all(isinstance(p, Pending) for p in self.services.values()):
            raise ValueError("an in-flight record names at least one service, each a Pending")


def read_inflight(paths: BoxPaths, target: str) -> InFlight | None:
    """The target's in-flight record, or None. Raises StateError naming the
    file for one that cannot be read or used (a link is refused)."""
    path = paths.supply_chain_inflight(target)
    try:
        text = read_text_nofollow_or_none(path)
    except (OSError, UnicodeDecodeError) as e:
        raise StateError(f"cannot read {path}: {e}") from e
    if text is None:
        return None
    try:
        return _parse(json.loads(text), target)
    except (ValueError, TypeError, KeyError) as e:
        raise StateError(f"{path} is not an in-flight update record: {e}") from e


def write_inflight(paths: BoxPaths, record: InFlight) -> None:
    doc = {"version": INFLIGHT_VERSION, "target": record.target,
           "started_at": to_z(record.started_at),
           "services": {svc: {"digest": p.digest, "how": p.how,
                              "approved": _approval_doc(p.approved),
                              "image_id": p.image_id, "last_failed": p.last_failed,
                              "failed": p.failed}
                        for svc, p in sorted(record.services.items())}}
    path = paths.supply_chain_inflight(record.target)
    # atomic_write_text makes inflight/ deploy-owned (mkdir_p_deploy).
    atomic_write_text(path, json.dumps(doc, indent=1) + "\n", 0o640, refuse_link=True)


def clear_inflight(paths: BoxPaths, target: str) -> None:
    path = paths.supply_chain_inflight(target)
    if os.path.lexists(path):
        path.unlink()


def inflight_targets(paths: BoxPaths) -> list[str]:
    """The targets with a record left, by name (for the health check)."""
    directory = paths.supply_chain_inflight("caddy").parent
    if not directory.is_dir():
        return []
    return sorted(p.stem for p in directory.glob("*.json"))


def _approval_doc(a: Approval | None) -> dict[str, Any] | None:
    return None if a is None else {"digest": a.digest, "how": a.how, "at": to_z(a.at)}


def _parse(doc: object, target: str) -> InFlight:
    if not isinstance(doc, dict) or set(doc) != {"version", "target", "started_at", "services"}:
        raise ValueError('expected {"version", "target", "started_at", "services"}')
    if type(doc["version"]) is not int or doc["version"] != INFLIGHT_VERSION:
        raise ValueError(f"version {doc['version']!r}, expected {INFLIGHT_VERSION}")
    if doc["target"] != target:
        raise ValueError(f"target {doc['target']!r}, expected {target!r}")
    if not isinstance(doc["services"], dict):
        raise ValueError("services must be an object")
    services = {}
    for svc, entry in doc["services"].items():
        fields = {"digest", "how", "approved", "image_id", "last_failed", "failed"}
        if not isinstance(entry, dict) or set(entry) != fields:
            raise ValueError(f"services.{svc} must be exactly {sorted(fields)}")
        a = entry["approved"]
        if a is not None and (not isinstance(a, dict) or set(a) != {"digest", "how", "at"}
                              or a["how"] not in HOWS):
            raise ValueError(f"services.{svc}.approved is not an approval")
        services[svc] = Pending(
            digest=entry["digest"], how=entry["how"],
            approved=None if a is None else Approval(
                a["digest"], a["how"], parse_z(a["at"], f"services.{svc}.approved.at")),
            image_id=entry["image_id"], last_failed=entry["last_failed"],
            failed=entry["failed"])
    return InFlight(target, parse_z(doc["started_at"], "started_at"), services)
