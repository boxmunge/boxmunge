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
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks import identity_box, identity_journal
from boxmunge.health_checks.identity_findings import Findings as _Findings, utc as _utc
from boxmunge.identity import gate_probe, realms
from boxmunge.identity.admin_client import ADMIN_SOCKET, AdminClient, IdentityRefusal
from boxmunge.identity.image_check import ImageRefused
from boxmunge.identity.root_dir import RootDirError
from boxmunge.identity.service import ServiceError
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "identity"
PROBE_STALE_AFTER = timedelta(hours=36)   # the probe runs daily
INTENT_STALE_AFTER = timedelta(minutes=15)   # a deploy holds an intent for seconds
_FROM_SIGNER = ("signer_throttled",)   # reported once, from `signer`
_RESTART = identity_box.RESTART
PENDING_TEXT = "journal entries not yet written"   # a realm's line in a tick; the next tick looks for it


def _default_client() -> AdminClient:
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _reconcile(realm: str) -> str:
    return f"run sudo boxmunge-server identity reconcile {realm}"


def _service_state(paths: BoxPaths) -> dict:
    from boxmunge.identity.service import service_state
    return service_state(paths)


def _ship_state(paths: BoxPaths) -> dict:
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.journal_ship import read_state
    return read_state(Store(paths, AgeCipher(paths)))


def _adapt(paths: BoxPaths, names: list[str]) -> dict:
    from boxmunge.caddy_site_guard import adapt
    return adapt(paths, names)


def _probe_cert(host: str):
    from boxmunge.cert_probe import probe_host
    return probe_host(host)


def _check_dns(paths: BoxPaths, hosts: list[str]):
    from boxmunge.dns_preflight import check_hosts
    return check_hosts(paths, hosts)


def _earlier_pending(paths: BoxPaths, now: datetime) -> str:
    """The identity line of the previous tick's record: a realm still pending now was pending then."""
    from boxmunge.root_health import RecordUnusable, read_record
    try:
        record = read_record(paths, now)
    except RecordUnusable:
        return ""   # an unusable record is reported by the health command itself
    before = None if record is None else record.checks.get(NAME)
    return "" if before is None else before.detail


def _service(health: dict, found: _Findings) -> None:
    if health["signer"] == "unreachable":
        found.add("error", "The identity service's signer is unreachable, so nobody can sign in.",
                  f"{_RESTART}; if it stays down, check its container logs")
    elif health["signer"] == "throttled":
        found.add("warn", "The identity service's signer is throttled and is slowing sign-ins.",
                  f"wait a few minutes; if it persists, {_RESTART}")
    if not health["journal_writable"]:
        found.add("error", "The identity service cannot write its journal, so changes are not being recorded.",
                  f"check free disk space and the identity data volume, then {_RESTART}")
    for w in health["warnings"]:
        found.add("warn", f"The identity service reports: {w['message']}",
                  "list its data directory and move aside, after a backup, the store files that belong to no realm")


def _realm_problems(row: dict, found: _Findings, now: datetime, before: str) -> None:
    name, state = row["realm"], row["state"]
    if state == "store_too_new":
        found.add("error", f"Realm {name}'s data is newer than the identity service, so it is not being served.",
                  f"run sudo boxmunge-server identity restore {name} --pre-upgrade")
    elif state == "store_not_migrated":
        why = next((w["message"] for w in row["warnings"] if w["code"] == "migration_failed"), "")
        found.add("error", f"Sign-in for realm {name} is paused: its data upgrade failed at start-up "
                           f"(migration_failed). The identity service tries again at every start. {why}".rstrip(),
                  identity_box.ROLLBACK)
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
                  f"{_RESTART}; if it persists, {_reconcile(name)}")
    if row["key_rotation_due_at"] and _utc(row["key_rotation_due_at"]) <= now:
        found.add("warn", f"Realm {name}'s signing key is due for rotation.", f"run sudo boxmunge-server identity keys-rotate {name}")
    if row["journal_pending"]:
        text = f"Realm {name} has {row['journal_pending']} {PENDING_TEXT}."
        if re.search(rf"Realm {re.escape(name)} has \d+ {PENDING_TEXT}", before):
            found.add("warn", f"{text} They were pending at the last check too.",
                      f"{_RESTART}; if it persists, check free disk space")
        else:
            found.notes.append(text)   # not a problem yet: the next tick looks for this line
    for w in row["warnings"]:
        _warning(name, w, found)


def _warning(name: str, w: dict, found: _Findings) -> None:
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
    elif code == "migration_failed":
        return   # reported with the realm's state in _realm_problems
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


def _box_findings(paths: BoxPaths, live: dict, retired: set[str], found: _Findings) -> None:
    """What the box shows without asking the service: gates in Caddy's config, auth hosts, retired realms."""
    for name, entry in sorted(live.items()):
        projects = sorted(entry["members"])
        for project, member in sorted(entry["members"].items()):
            if member["deployed"] is not None:
                identity_box.gate_findings(paths, project, name, member["deployed"], found, _adapt)
        identity_box.auth_host_findings(paths, entry["auth_host"], name, projects[0] if projects else "<project>",
                                        found, _probe_cert, _check_dns)
    identity_box.retired_findings(paths, retired, found)


def _admin_findings(paths: BoxPaths, idp: AdminClient, live: dict, retired: set[str], now: datetime,
                    found: _Findings, state: dict) -> list[str]:
    health, listing = idp.call("health", {}), idp.call("realm.list", {})
    identity_box.release_findings(health, state, found)
    rows = {r["realm"]: r for r in health["realms"]}
    listed = {r["realm"]: r for r in listing["realms"]}
    _service(health, found)
    before = _earlier_pending(paths, now)
    lines = []
    for name, entry in sorted(live.items()):
        lines.append(_line(name, entry, listed.get(name)))
        if name not in listed:
            found.add("error", f"Realm {name} is in boxmunge's records but the identity service does not have it.",
                      _reconcile(name))
        if name in rows:
            _realm_problems(rows[name], found, now, before)
            if rows[name]["state"] == "ready":
                identity_journal.purge_findings(name, idp.call("realm.status", {"realm": name}),
                                                rows[name]["journal_last_at"], now, found)
        _members(name, entry, found, now)
    for name in sorted(set(listed) - set(live) - retired):
        found.add("error", f"The identity service has realm {name}, which boxmunge's records do not list.",
                  _reconcile(name))
    identity_journal.shipping_findings(_ship_state(paths), {n: r for n, r in rows.items() if n in live}, now, found)
    return lines


def check_identity(paths: BoxPaths, *, client: AdminClient | None = None,
                   now: datetime | None = None) -> HealthCheck:
    now = now or datetime.now(timezone.utc)
    try:
        data = realms.load(paths)
    except PermissionError:
        return HealthCheck(NAME, "skip", "needs root; root's health record shows it")
    except realms.RealmsFileError as e:
        return HealthCheck(NAME, "error", str(e))
    service_there = os.path.lexists(ADMIN_SOCKET)
    if data is None and service_there:
        return HealthCheck(NAME, "error", f"{realms.realms_path(paths)} is missing, but the identity service is "
                                          f"there. Fix: {_reconcile('<realm>')}")
    every = (data or realms.empty())["realms"]
    live = {n: e for n, e in every.items() if e["state"] == "ready"}
    retired = {n for n, e in every.items() if e["state"] == "retired"}
    if not live and not retired and not service_there:
        return HealthCheck(NAME, "skip", "no identity in use")
    found = _Findings()
    lines: list[str] = []
    try:
        state = _service_state(paths)
        if identity_box.service_findings(state, found):
            lines = _admin_findings(paths, client or _default_client(), live, retired, now, found, state)
    except IdentityRefusal as e:
        found.add("error", f"The identity service did not answer: {e.message}", e.fix)
    except ImageRefused as e:
        identity_box.refused_finding(e, found)
    except ServiceError as e:
        found.add("error", f"The identity service's containers could not be inspected: {e}", "check Docker")
    except RootDirError as e:
        found.add("error", str(e), "remove the file it names; the next shipping run writes it again")
    _box_findings(paths, live, retired, found)
    if live:
        _gate_probe(paths, found, now)
    if not lines and not found.items and not found.notes:
        return HealthCheck(NAME, "skip", "no identity in use")
    return _report(lines, found)


def _report(lines: list[str], found: _Findings) -> HealthCheck:
    detail = " | ".join(lines + found.notes + [text for _, text in found.items])
    return HealthCheck(NAME, found.status, detail)
