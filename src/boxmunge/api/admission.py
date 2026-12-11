# SPDX-License-Identifier: Apache-2.0
"""Immutable, versioned admission evidence alongside unchanged job records.

Only apid publishes these. Publication is a no-replace rename of a synced
0600 file, followed by directory fsync, BEFORE a job may become runnable.
The hash binds the legacy job identity/parameters to its pinned plan; it is
an integrity binding, not a signature against the deploy user (who already
owns the queue). Plugins and the gate have no mount of this directory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from typing import Any

from boxmunge.api.jobs import JOB_ID_PATTERN
from boxmunge.fs_nofollow import mkdir_p_deploy, read_text_nofollow
from boxmunge.fs_walk import fchown_deploy, open_dir_path, rename_noreplace
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

VERSION = 1
MAX_BYTES = 128 * 1024
_FIELDS = {"version", "job", "action", "principal", "params", "plan", "binding"}
_ID = re.compile(JOB_ID_PATTERN)


def canonical(value: Any) -> str:
    """Deterministic JSON for admission hashes (finite JSON values only)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise ValueError("non-finite JSON value")


def parse(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)


def admission_path(paths: BoxPaths, job_id: str):
    if not isinstance(job_id, str) or not _ID.fullmatch(job_id):
        raise ValueError("Admission id must be a job ULID.")
    return paths.jobs_dir / f"{job_id}.admission.json"


def document(record: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    params = parse(record["params"])
    if not isinstance(params, dict) or not isinstance(plan, dict):
        raise ValueError("An admission needs object parameters and a plan.")
    body = {"version": VERSION, "job": record["id"], "action": record["action"],
            "principal": record["principal"], "params": canonical(params), "plan": plan}
    return {**body, "binding": hashlib.sha256(canonical(body).encode()).hexdigest()}


def write(paths: BoxPaths, record: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """Publish once; never replace an existing admission, even on retry.

    A failed final fsync must prevent job publication; an immutable orphan
    is retained for inspection and eventually removed with job retention.
    """
    target = admission_path(paths, record["id"])
    doc = document(record, plan)
    payload = (canonical(doc) + "\n").encode()
    if len(payload) > MAX_BYTES:
        raise ValueError(f"Admission exceeds {MAX_BYTES} bytes; narrow its plan.")
    mkdir_p_deploy(paths.jobs_dir)
    directory = open_dir_path(paths.jobs_dir)
    temp = f".{record['id']}.{secrets.token_hex(8)}.admission.tmp"
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            fchown_deploy(stream.fileno(), str(target))
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        rename_noreplace(directory, temp, target.name)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass
        finally:
            os.close(directory)
    return doc


def read(paths: BoxPaths, record: dict[str, Any]) -> dict[str, Any]:
    """A validated admission bound to this exact job, or an actionable error."""
    target = admission_path(paths, record["id"])
    try:
        doc = parse(read_text_nofollow(target, limit=MAX_BYTES))
        if not isinstance(doc, dict) or set(doc) != _FIELDS:
            raise ValueError("unexpected admission fields")
        if type(doc["version"]) is not int or doc["version"] != VERSION:
            raise ValueError("unsupported admission version")
        expected = document(record, doc["plan"])
        if not isinstance(doc["binding"], str) or not hmac.compare_digest(
                canonical(expected), canonical(doc)):
            raise ValueError("job/action/parameters/principal/plan binding mismatch")
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise StateError(
            f"Admission {target} is missing, unreadable or mismatched ({exc}). Nothing "
            "was run. Inspect the job with job show, then request a new approval or "
            "run the action again over SSH; never repair an admission in place.") from exc
    return doc


def reuse_or_write(paths: BoxPaths, record: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """Recover an identical immutable orphan; caller holds publication lock.

    Re-sync both the existing file and directory before publishing a queue
    record. A previous failed fsync is not proof that admission is durable.
    """
    from boxmunge.fs_nofollow import open_regular_nofollow
    try:
        return write(paths, record, plan)
    except FileExistsError:
        existing = read(paths, record)
        if canonical(existing) != canonical(document(record, plan)):
            raise StateError("Existing admission belongs to a different plan. Request a new approval; never edit the sidecar.")
        fd = open_regular_nofollow(admission_path(paths, record["id"]), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        directory = open_dir_path(paths.jobs_dir)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return existing
