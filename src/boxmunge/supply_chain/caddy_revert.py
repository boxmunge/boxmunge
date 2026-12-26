# SPDX-License-Identifier: Apache-2.0
"""`boxmunge-server supply-chain caddy-revert`: Caddy back on its previous approved digest.

The identity gate probe can fail on the Caddy that runs (its daily run, or
after a container-update approved a new digest). Its fix names this command.
Root only, as the supervisor; it changes nothing it can't name:

1. The previous digest is the one Caddy ran before its last switch, from
   root's record of each switch (`config/caddy-approvals.json`, written by
   caddy_digest.render as it moves Caddy). Digests reverted from are never
   offered again by this command.
2. Through the supply-chain ledger: the previous digest is approved (`how`
   approve: the owner's decision) and the one reverted from is marked failed,
   so the nightly container-update does not offer it again.
3. caddy_digest.render writes Caddy's override; on a box using identity it
   first runs the gate probe on that digest in a throwaway Caddy, and a
   failure puts the ledger back and changes nothing else.
4. Caddy is recreated through the site files' check, the gate probe runs on
   the live Caddy, and an audit line records the revert and its result. While
   a realm restore is unfinished that realm's gates can't answer (nor any
   realm's while the identity service is down): they are left out, which the
   lines and the audit say, and the run is no pass.
"""
from __future__ import annotations

import fcntl
import json
import os
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMMAND = "sudo boxmunge-server supply-chain caddy-revert"
VERB = "caddy-revert"
ACTION = "supply_chain.caddy_revert"
HISTORY_NAME = "caddy-approvals.json"
KEEP = 8
_LIMIT = 64 * 1024


def history_path(paths: BoxPaths):
    return paths.config / HISTORY_NAME


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_history(paths: BoxPaths) -> dict:
    """{"previous": [{"image", "until"}...], "reverted": [image...]}; empty when there is no record."""
    from boxmunge.fs_nofollow import read_bytes_nofollow
    path = history_path(paths)
    try:
        doc = json.loads(read_bytes_nofollow(path, limit=_LIMIT))
    except FileNotFoundError:
        return {"previous": [], "reverted": []}
    except (OSError, ValueError) as e:
        raise StateError(f"cannot read Caddy's approval record {path} ({e}). Remove it as root; the "
                         f"next Caddy switch writes it again") from e
    if (not isinstance(doc, dict) or set(doc) != {"previous", "reverted"}
            or not all(isinstance(p, dict) and set(p) == {"image", "until"} for p in doc["previous"])
            or not all(isinstance(r, str) for r in doc["reverted"])):
        raise StateError(f"Caddy's approval record {path} is not in the shape this release writes. Remove it "
                         f"as root; the next Caddy switch writes it again")
    return doc


def _write(paths: BoxPaths, doc: dict) -> None:
    from boxmunge.fileutil import atomic_write_bytes
    atomic_write_bytes(history_path(paths), (json.dumps(doc, indent=1) + "\n").encode(), 0o644,
                       (os.geteuid(), os.getegid()), refuse_link=True)


def note_switch(paths: BoxPaths, previous: str | None, new: str) -> None:
    """caddy_digest.render moved Caddy from `previous` to `new` (repository@digest)."""
    if previous is None or previous == new:
        return
    doc = read_history(paths)
    doc["previous"] = (doc["previous"] + [{"image": previous, "until": _now()}])[-KEEP:]
    _write(paths, doc)


def previous_image(paths: BoxPaths, current: str) -> str | None:
    doc = read_history(paths)
    for entry in reversed(doc["previous"]):
        if entry["image"] != current and entry["image"] not in doc["reverted"]:
            return entry["image"]
    return None


def _target(paths: BoxPaths):
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.supply_chain.caddy_digest import COMPOSE_FILES
    return UpdateTarget(name="caddy", project_dir=paths.caddy, compose_files=list(COMPOSE_FILES),
                        strategy="leave_broken", has_backup=False, cooldown_hours=0, is_caddy=True)


def _swap_ledger(paths: BoxPaths, current_digest: str, previous_digest: str):
    """Approve `previous_digest` and fail `current_digest`; returns the entry it replaced."""
    from boxmunge.supply_chain.caddy_digest import SERVICE, TARGET
    from boxmunge.supply_chain.ledger import approve, fail, observe, update_ledger
    old = {}

    def change(ledger):
        entry = ledger.services.get(SERVICE)
        if entry is None or entry.approved is None or entry.approved.digest != current_digest:
            raise StateError(f"the Caddy ledger does not approve the digest Caddy runs ({current_digest}); "
                             f"nothing was changed. Run boxmunge supply-chain to see what it approves")
        old["entry"] = entry
        now = datetime.now(timezone.utc)
        moved = approve(observe(entry, previous_digest, now), previous_digest, "approve", now, image_id=None)
        return replace(ledger, services={**ledger.services, SERVICE: fail(moved, current_digest)})

    update_ledger(paths, TARGET, change)
    return old["entry"]


def _put_back(paths: BoxPaths, entry) -> None:
    from boxmunge.supply_chain.caddy_digest import SERVICE, TARGET
    from boxmunge.supply_chain.ledger import update_ledger
    update_ledger(paths, TARGET, lambda ledger: replace(ledger, services={**ledger.services, SERVICE: entry}))


def revert(paths: BoxPaths, *, recreate=None, probe=None) -> list[str]:
    """Steps 1-4 under container-update's lock. Raises StateError naming the fix."""
    from boxmunge.identity.gate_probe import deploy_blocked, probe_command, run_live, running_image
    from boxmunge.identity.gate_probe_cmd import waiting_restores
    from boxmunge.lock_file import open_root_lock
    from boxmunge.supply_chain.caddy_digest import REPOSITORY, render
    from boxmunge.supply_chain.refs import parse_image_ref
    lock = open_root_lock(paths, paths.container_update_lock)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StateError("a container-update is running; nothing was changed. Retry when it has "
                             "finished") from None
        current = running_image(paths)
        previous = previous_image(paths, current)
        if previous is None:
            raise StateError(f"this box has no earlier approved Caddy digest than {current} on record (the "
                             f"record starts with 0.14.0); nothing was changed. Keep Caddy as it is and report "
                             f"the failing probe check")
        prev_ref, cur_ref = parse_image_ref(previous), parse_image_ref(current)
        if prev_ref.repository != REPOSITORY or prev_ref.digest is None or cur_ref.digest is None:
            raise StateError(f"Caddy's approval record names {previous}, not a digest of {REPOSITORY}; "
                             f"nothing was changed. Remove {history_path(paths)} as root")
        replaced = _swap_ledger(paths, cur_ref.digest, prev_ref.digest)
        try:
            render(paths)
        except StateError:
            _put_back(paths, replaced)
            raise
        doc = read_history(paths)
        doc["reverted"] = (doc["reverted"] + [current])[-KEEP:]
        _write(paths, doc)
        try:
            (recreate or _recreate)(paths)
        except (StateError, OSError) as e:
            # The ledger and the override already name the previous digest: say so in the audit.
            _audit(paths, current, previous, False, failed=str(e))
            raise
        try:
            waiting = waiting_restores(paths)
            problems = [] if waiting.every else (probe or run_live)(paths, waiting.left_out)
        except (StateError, OSError) as e:
            unprobed = (f"Caddy runs {previous} again, but the gate probe could not run on it: {e}. Fix that, then "
                        f"run {probe_command(paths)}")
            _audit(paths, current, previous, None, failed=unprobed)
            raise StateError(unprobed) from e
    finally:
        os.close(lock)
    lines = [f"Caddy runs {previous} again (reverted from {current}, which is not offered again)."]
    if problems:
        lines.append(f"The gate probe still fails on it: {problems[0]} Identity deploys stay stopped; "
                     f"boxmunge health names the check.{waiting.beside()}")
    elif waiting.restores:
        live = "did not run" if waiting.every else "is not complete"
        gates = "no gate can answer yet" if waiting.every else (
            f"the gates of {', '.join(waiting.left_out)} were left out; every other check passed")
        lines.append(f"The gate probe {live} on it: {waiting.why()}, so {gates}. "
                     + ("" if deploy_blocked(paths) else "Until it is complete, identity deploys may go ahead on the "
                        "check of that Caddy image alone. ")
                     + f"Finish the restore (boxmunge health names the command), then run {probe_command(paths)}.")
    else:
        lines.append("The gate probe passed on it; identity deploys may go ahead.")
    said = "failed" if problems else "passed" if not waiting.restores else (
        f"{'not run' if waiting.every else 'not complete'} ({waiting.why()})")
    _audit(paths, current, previous, {"passed": True, "failed": False}.get(said), said)
    return lines


def _recreate(paths: BoxPaths) -> None:
    from boxmunge.compose_guard import ComposeRefused
    from boxmunge.container_update_apply import recreate, restore_command
    from boxmunge.docker import DockerError
    target = _target(paths)
    try:
        recreate(paths, target)
    except (ComposeRefused, DockerError) as e:
        raise StateError(f"Caddy was not recreated on the reverted digest ({e}); the ledger and its override "
                         f"name it already. Start it with: {restore_command(paths, target)}") from e


def _audit(paths: BoxPaths, from_image: str, to_image: str, probe_passed: bool | None,
           probe_said: str = "", *, failed: str | None = None) -> None:
    from boxmunge.api.audit import AuditLog, audit_record
    from boxmunge.log import log_error, log_operation, log_warning
    if failed is None:
        message = f"Caddy reverted from {from_image} to {to_image}; gate probe {probe_said}"
        (log_warning if probe_passed is None else log_operation)("supply-chain", message, paths)
    else:
        message = (f"Caddy's approval and override were reverted from {from_image} to {to_image}, but the "
                   f"revert did not finish: {failed}")
        log_error("supply-chain", message, paths)
    AuditLog(paths.audit_log, create=False).append(
        audit_record("operator:supervisor", ACTION, "failed" if failed else "succeeded",
                     params={"from": from_image, "to": to_image, "probe_passed": probe_passed}, message=message))
