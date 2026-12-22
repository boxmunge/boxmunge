# SPDX-License-Identifier: Apache-2.0
"""Health check: is the managed identity service (the sign-in service) well?

Root-only (root_health.ROOT_CHECKS): realms.json, the admin socket and the
gate probe's record are root's. skip on a box with no identity; otherwise one
line per realm ("community (auth.example.com): forum, shop, 41 users, ok")
followed by whatever is wrong, each with its fix. Reads only: it asks the
service for `health` and `realm.list`, and never exports, mints or changes.
No secret and no user name is ever read, so none can appear.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.identity import gate_probe, realms
from boxmunge.identity.admin_client import ADMIN_SOCKET, AdminClient, IdentityRefusal
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "identity"
PROBE_STALE_AFTER = timedelta(hours=36)   # the probe runs daily
INTENT_STALE_AFTER = timedelta(minutes=15)   # a deploy holds an intent for seconds
_RANK = {"ok": 0, "warn": 1, "error": 2}
_FROM_SIGNER = ("signer_throttled",)   # reported once, from `signer`


class _Findings:
    def __init__(self) -> None:
        self.items: list[tuple[str, str]] = []

    def add(self, status: str, what: str, fix: str) -> None:
        self.items.append((status, f"{what} Fix: {fix}"))

    @property
    def status(self) -> str:
        return max((s for s, _ in self.items), key=_RANK.__getitem__, default="ok")


def _default_client() -> AdminClient:
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _reconcile(realm: str) -> str:
    return f"run sudo boxmunge-server identity reconcile {realm}"


def _utc(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _service(health: dict, found: _Findings) -> None:
    if health["signer"] == "unreachable":
        found.add("error", "The identity service's signer is unreachable, so nobody can sign in.",
                  "restart the identity service; if it stays down, check its container logs")
    elif health["signer"] == "throttled":
        found.add("warn", "The identity service's signer is throttled and is slowing sign-ins.",
                  "wait a few minutes; if it persists, restart the identity service")
    if not health["journal_writable"]:
        found.add("error", "The identity service cannot write its journal, so changes are not being recorded.",
                  "check free disk space and the identity data volume, then restart the service")
    for w in health["warnings"]:
        found.add("warn", f"The identity service reports: {w['message']}",
                  "list its data directory and move aside, after a backup, the store files that belong to no realm")


def _realm_problems(row: dict, found: _Findings, now: datetime) -> None:
    name, state = row["realm"], row["state"]
    if state == "store_too_new":
        found.add("error", f"Realm {name}'s data is newer than the identity service, so it is not being served.",
                  f"run sudo boxmunge-server identity restore {name} --pre-upgrade")
    elif state == "store_not_migrated":
        why = next((w["message"] for w in row["warnings"] if w["code"] == "migration_failed"), "")
        found.add("error", f"Sign-in for realm {name} is paused: its data upgrade failed at start-up. "
                           f"The identity service tries again at every start. {why}".rstrip(),
                  "roll the box back to the previous release, whose identity service still reads the data, "
                  "with `upgrade --target <previous version>` (if that is refused, the operator runs "
                  "sudo boxmunge-upgrade force-target <previous version>), or upgrade again with "
                  "`upgrade --target <version>` once a fixed release is out")
    elif state != "ready":
        found.add("error", f"Realm {name} is {state.replace('_', ' ')} and is not serving sign-ins.",
                  f"run sudo boxmunge-server identity restore {name} --pre-upgrade"
                  if state == "journal_too_new" else f"run sudo boxmunge-server identity restore {name}")
    if row["journal_head_ok"] is False:
        found.add("error", f"Realm {name}'s journal was truncated or changed on this box.",
                  "treat it as a security signal: keep the box's journal copies, and restore the realm from "
                  f"its last snapshot (sudo boxmunge-server identity restore {name})")
    if row["keys_consistent"] is False:
        found.add("error", f"Realm {name}'s signing keys disagree with the signer's.",
                  f"restart the identity service; if it persists, {_reconcile(name)}")
    if row["key_rotation_due_at"] and _utc(row["key_rotation_due_at"]) <= now:
        found.add("warn", f"Realm {name}'s signing key is due for rotation.", "run sudo boxmunge-server identity keys-rotate")
    if row["journal_pending"]:
        found.add("warn", f"Realm {name} has {row['journal_pending']} journal entries not yet written.",
                  "wait a minute; if it persists, restart the identity service")
    for w in row["warnings"]:
        _warning(name, w, found, state)


def _warning(name: str, w: dict, found: _Findings, state: str) -> None:
    code = w["code"]
    if code == "store_schema_tampered":
        found.add("error", f"Realm {name}'s data store looks altered ({w['message']})",
                  f"restore it from its last snapshot: sudo boxmunge-server identity restore {name}")
    elif code == "journal_refused":
        found.add("error", f"Realm {name} refused journal entries ({w['message']}). Treat this as a security signal.",
                  f"keep the journal copies and restore the realm: sudo boxmunge-server identity restore {name}")
    elif code == "no_signable_admin":
        found.add("warn", f"Realm {name} has no admin who can sign in.",
                  f"run boxmunge identity invite {name} --realm-admin")
    elif code == "brand_asset_missing":
        found.add("warn", f"Realm {name}'s sign-in pages are missing a brand image ({w['message']})",
                  f"redeploy a project in realm {name} that declares the brand")
    elif code == "migration_failed" and state == "store_not_migrated":
        return   # reported with the realm's state in _realm_problems
    elif code == "migration_failed":
        found.add("warn", f"Realm {name} reports a failed data upgrade ({w['message']}) but is {state.replace('_', ' ')}.",
                  "roll the box back or upgrade again as for a paused realm, then check this row again")
    elif code == "intent_open":
        return   # a deploy resumes it; boxmunge's own intent age is judged in _members
    elif code not in _FROM_SIGNER:
        raise ValueError(f"realm {name}: unknown health warning code {code!r}")


def _members(name: str, entry: dict, found: _Findings, now: datetime) -> None:
    intent = entry["intent"]
    stale = intent is not None and now - _utc(intent["started"]) > INTENT_STALE_AFTER
    if stale:
        found.add("warn", f"Realm {name} has an unfinished {intent['op']} for {intent['project']} "
                          f"since {intent['started']}.", f"redeploy {intent['project']}, or {_reconcile(name)}")
    fresh = intent is not None and not stale
    for project, m in sorted(entry["members"].items()):
        if m["state"] == "adopted" and m["deployed"] is None:
            found.add("warn", f"{project} is in realm {name} but has not been deployed with it.",
                      f"deploy the release of {project} again, or run sudo boxmunge-server identity prune {name}")
        elif m["pending"] is not None and m["pending"] != m["deployed"] \
                and not (fresh and intent["project"] == project):
            found.add("warn", f"{project}'s identity settings are not what is live in realm {name}.",
                      f"deploy the release of {project} again, or {_reconcile(name)}")


def _line(name: str, entry: dict, row: dict | None) -> str:
    users = "no data" if row is None or row["users_active"] is None else f"{row['users_active']} users"
    state = "ok" if row is not None and row["state"] == "ready" else (row["state"] if row else "not found")
    projects = ", ".join(sorted(entry["members"])) or "no projects"
    return f"{name} ({entry['auth_host']}): {projects}, {users}, {state}"


def _gate_probe(paths: BoxPaths, found: _Findings, now: datetime) -> None:
    command = gate_probe.probe_command(paths)
    try:
        last = gate_probe.last_result(paths)
    except StateError as e:
        found.add("error", str(e), f"run {command}")
        return
    if last is None:
        found.add("warn", "The gate probe has not run yet, so identity deploys are stopped.", f"run {command}")
        return
    try:
        at = _utc(last["at"])
        if last["failed_check"] is not None and not isinstance(last["failed_check"], str):
            raise ValueError("failed_check is not text")
        if not all(isinstance(p, str) for p in last["problems"]):
            raise ValueError("problems are not text")
    except (ValueError, TypeError, AttributeError) as e:
        found.add("error", f"The gate probe's record is malformed ({e}).", f"run {command}")
        return
    if not last["ok"]:
        first = last["problems"][0] if last["problems"] else "(no detail recorded)"
        found.add("error", f"The gate probe failed at {last['at']}, check {last['failed_check']}: {first} "
                           f"Gate cookies or gated routes may not be protected.",
                  f"fix what it names, then run {command}")
    elif now - at > PROBE_STALE_AFTER:
        found.add("warn", f"The daily gate probe last passed at {last['at']}.", f"run {command}")
    try:
        running = gate_probe.running_image(paths)
    except StateError as e:
        found.add("warn", str(e), f"run {command} once Caddy runs an approved digest")
        return
    if last["digest"] != running:
        found.add("warn", f"The gate probe last ran on another Caddy ({last['digest']}) than the one that "
                          f"runs ({running}).", f"run {command}")


def check_identity(paths: BoxPaths, *, client: AdminClient | None = None,
                   now: datetime | None = None) -> HealthCheck:
    now = now or datetime.now(timezone.utc)
    try:
        data = realms.load(paths)
    except PermissionError:
        return HealthCheck(NAME, "skip", "needs root; root's health record shows it")
    except realms.RealmsFileError as e:
        return HealthCheck(NAME, "error", str(e))
    live = {n: e for n, e in (data or realms.empty())["realms"].items() if e["state"] == "ready"}
    if data is None and os.path.lexists(ADMIN_SOCKET):
        return HealthCheck(NAME, "error", f"{realms.realms_path(paths)} is missing, but the identity service is "
                                          f"there. Fix: {_reconcile('<realm>')}")
    if not live:
        return HealthCheck(NAME, "skip", "no identity in use")
    found = _Findings()
    try:
        idp = client or _default_client()
        health, listing = idp.call("health", {}), idp.call("realm.list", {})
    except IdentityRefusal as e:
        found.add("error", f"The identity service did not answer health: {e.message}", e.fix)
        _gate_probe(paths, found, now)
        return _report([], found)
    rows = {r["realm"]: r for r in health["realms"]}
    listed = {r["realm"]: r for r in listing["realms"]}
    _service(health, found)
    lines = []
    for name, entry in sorted(live.items()):
        lines.append(_line(name, entry, listed.get(name)))
        if name not in listed:
            found.add("error", f"Realm {name} is in boxmunge's records but the identity service does not have it.",
                      _reconcile(name))
        if name in rows:
            _realm_problems(rows[name], found, now)
        _members(name, entry, found, now)
    for name in sorted(set(listed) - set(live)):
        found.add("error", f"The identity service has realm {name}, which boxmunge's records do not list.",
                  _reconcile(name))
    _gate_probe(paths, found, now)
    return _report(lines, found)


def _report(lines: list[str], found: _Findings) -> HealthCheck:
    detail = " | ".join(lines + [text for _, text in found.items])
    return HealthCheck(NAME, found.status, detail)
