# SPDX-License-Identifier: Apache-2.0
"""Health check: is the managed identity service (the sign-in service) well?

Root-only (root_health.ROOT_CHECKS): realms.json, the admin socket and the
gate probe's record are root's. skip on a box with no identity; otherwise one
line per realm ("community (auth.example.com): forum, shop, 41 users, ok"),
with errors before them and warnings after, each with its fix. Reads only: it asks the
service for `health` and `realm.list`, and never exports, mints or changes.
No secret and no user name is ever read, so none can appear.
"""
from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks import (
    identity_box, identity_intent, identity_journal, identity_start_up, identity_witness,
)
from boxmunge.health_checks.identity_findings import Findings as _Findings, as_root, utc as _utc
from boxmunge.identity import gate_probe, host_paths, realms
from boxmunge.identity.admin_client import ADMIN_SOCKET, AdminClient, IdentityRefusal
from boxmunge.identity.idp_starting import ADMIN_STARTING, STARTING, service_starting
from boxmunge.identity.image_check import ImageRefused
from boxmunge.identity.root_dir import RootDirError
from boxmunge.identity.service import ServiceError
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "identity"
PROBE_STALE_AFTER = timedelta(hours=36)   # the probe runs daily
COMPARE_WITHIN = timedelta(minutes=12)    # the tick runs every 5 minutes: the last one, with slack for a slow one
INTENT_STALE_AFTER = timedelta(minutes=15)   # a deploy holds an intent for seconds
_FROM_SIGNER = ("signer_throttled",)   # reported once, from `signer`
_GRANTS_REFUSED = "sign-ups, new passkeys and new roles are refused (removing access still works)"
_RESTART = identity_box.RESTART
PENDING_TEXT = "journal entries not yet written"   # a realm's line in a tick; the next tick looks for it


def _default_client() -> AdminClient:
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _reconcile(realm: str) -> str:
    return as_root(f"boxmunge-server identity reconcile {realm}")


def _restore(realm: str, *flags: str) -> str:
    return as_root(" ".join(["boxmunge-server identity restore", realm, *flags]))


def _unit_state() -> str:
    """systemd's word for the unit: active, activating, failed, inactive, ..."""
    argv = ["systemctl", "is-active", identity_box.UNIT]
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=identity_box.PROBE_TIMEOUT,
                              check=False).stdout.strip()
    except subprocess.TimeoutExpired:
        raise ServiceError(f"systemctl did not say within {identity_box.PROBE_TIMEOUT} s whether "
                           f"{identity_box.UNIT} runs") from None


def _unit_enabled() -> bool:
    argv = ["systemctl", "is-enabled", "--quiet", identity_box.UNIT]
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=identity_box.PROBE_TIMEOUT,
                              check=False).returncode == 0
    except subprocess.TimeoutExpired:
        raise ServiceError(f"systemctl did not say within {identity_box.PROBE_TIMEOUT} s whether "
                           f"{identity_box.UNIT} is enabled") from None


def _service_state(paths: BoxPaths) -> dict:
    from boxmunge.identity.service import Docker
    return identity_box.health_state(paths, Docker(), _unit_state, _unit_enabled)


def _admin_started() -> datetime:
    from boxmunge.identity.service import Docker
    return identity_box.container_started(Docker(), host_paths.CONTAINERS[1])


def _ship_state(paths: BoxPaths) -> dict:
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.journal_ship import read_state
    return read_state(Store(paths, AgeCipher(paths)))


def _restoring(paths: BoxPaths, found: _Findings) -> dict[str, str]:
    """Each realm whose restore by the owner is not known to have finished, with the file that says
    so. None is known when the directory can't be read: the rows then stay errors, and a note says why."""
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.finalise_record import file_name, unfinished
    root = Store(paths, AgeCipher(paths)).root
    try:
        return {realm: str(root.path / file_name(realm)) for realm in unfinished(root)}
    except (OSError, RootDirError) as e:
        found.notes.append(f"Could not tell whether a restore is unfinished ({e}).")
        return {}


def _witness(paths: BoxPaths, live: dict) -> identity_witness.Look:
    return identity_witness.look(paths, live)


def _adapt(paths: BoxPaths, names: list[str]) -> dict:
    from boxmunge.caddy_site_guard import adapt
    return adapt(paths, names)


def _probe_cert(host: str):
    from boxmunge.cert_probe import probe_host
    return probe_host(host)


def _check_dns(paths: BoxPaths, hosts: list[str]):
    from boxmunge.dns_preflight import check_hosts
    return check_hosts(paths, hosts)


def _earlier_pending(paths: BoxPaths, now: datetime) -> str | None:
    """The identity line of the previous tick's record (a realm still pending now was pending
    then), or None when there is no recent, usable record to compare with."""
    from boxmunge.root_health import RecordUnusable, read_record
    try:
        record = read_record(paths, now)
    except RecordUnusable:
        return None   # an unusable record is reported by the health command itself
    if record is None or now - record.written_at > COMPARE_WITHIN:
        return None
    before = record.checks.get(NAME)
    return None if before is None else before.detail


def _service(health: dict, found: _Findings, seen: identity_witness.Look) -> None:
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
        _instance_warning(w, found, seen)


def _instance_warning(w: dict, found: _Findings, seen: identity_witness.Look) -> None:
    code = w["code"]
    if code == ADMIN_STARTING:
        return   # judged by how long it takes (identity_box.starting_findings)
    if code == "unknown_store":
        found.add("warn", f"The identity service reports: {w['message']}",
                  "list its data directory and move aside, after a backup, the store files that belong to no realm")
    elif code == "journal_space_low":
        # warn, not error: a new error in probation rolls the upgrade back, which frees no disk.
        # One code for both causes; only the service's message says which, with the numbers it has.
        found.add("warn", f"The disk holding the identity journals is low on space, or its free space could not be "
                          f"measured, so {_GRANTS_REFUSED} in every realm ({w['message']})",
                  "do what the message in brackets says; the identity service then resumes by itself")
    elif code == "signer_audit_counts_only":
        found.add("warn", "The identity service's signing log is full, so it records totals instead of each "
                          f"signature. Sign-in keeps working ({w['message']})",
                  "nothing to do: full detail resumes by itself once the oldest records are 7 days old")
    elif code == identity_start_up.RUN_DIR_REFUSED:
        identity_start_up.run_dir_findings(w, seen.ids(host_paths.ADMIN, host_paths.ADMIN), found)
    elif code == identity_start_up.SET_ASIDE:
        identity_start_up.gone_realm_findings(w, found)
    else:
        raise ValueError(f"unknown identity service warning code {code!r}")


def not_serving(realm: str, state: str | None, restoring: bool | None = None) -> tuple[str, str]:
    """What is wrong with a live realm and what the owner does about it, in one sentence each:
    `state` is its state in the service's health (any state of the contract but `ready` and
    `starting`, see identity_box.unsettled_text), or None when the service does not have it. `restoring`: the owner's restore of it is known unfinished
    (True), known not to be (False), or not known (None), for `awaiting_finalise`."""
    if state is None:
        return f"Realm {realm} is in boxmunge's records but the identity service does not have it.", _reconcile(realm)
    if state == "store_too_new":
        return (f"Realm {realm}'s data is newer than the identity service, so it is not being served.",
                _restore(realm, "--pre-upgrade"))
    if state == "journal_too_new":
        return (f"Realm {realm}'s journal is newer than the identity service, so it is not being served.",
                _restore(realm, "--pre-upgrade"))
    if state == "store_not_migrated":
        return (f"Sign-in for realm {realm} is paused: its data upgrade failed at start-up. "
                f"The identity service tries again at every start.", identity_box.ROLLBACK)
    if state == identity_start_up.START_UP_FAILED:
        return identity_start_up.set_aside_text(realm), identity_start_up.set_aside_fix(_restore(realm))
    if state != "awaiting_finalise":   # a state a later contract adds: said plainly, never a crash
        return f"Realm {realm} is {state.replace('_', ' ')} and is not serving sign-ins.", _restore(realm)
    again = f"{_restore(realm, '<snapshot>')} (without a snapshot it lists them)"
    if restoring:
        return (f"Realm {realm} is awaiting finalise: a restore of it isn't finished, and nothing finishes it "
                f"by itself, so it is not serving sign-ins.", f"run the restore again: {again}")
    if restoring is None:
        return (f"Realm {realm} is awaiting finalise: its data is not accepted as it is, so it is not "
                f"serving sign-ins.", f"restore it: {again}")
    return (f"Realm {realm} is awaiting finalise, but no restore of it was started on this box: the identity "
            f"service does not accept its data as it is, so it is not serving sign-ins.", f"restore it: {again}")


def _realm_problems(row: dict, found: _Findings, now: datetime, before: str | None,
                    restore_file: str | None, seen: identity_witness.Look, record: Path) -> None:
    """`restore_file`: the owner's restore of this realm left it, so it is not known to have finished.
    What only finishing it cures is a warning: an error in probation rolls the upgrade back, which
    finishes no restore. `seen`: what the host shows of the realm's records, already reported, so
    what the service makes of it is not; `record`: its record of an operation in progress."""
    name, state = row["realm"], row["state"]
    restoring = restore_file is not None and state == "awaiting_finalise"
    sentence, fix = not_serving(name, state, restoring) if state not in ("ready", STARTING) else ("", "")
    said, half_retired = identity_intent.said(row), identity_intent.half_retired(row)
    unreadable = identity_intent.unreadable(row, record, seen)
    if half_retired is not None:
        found.add("warn", *half_retired)
    elif state in ("store_too_new", "store_not_migrated", "journal_too_new"):
        why = next((w["message"] for w in row["warnings"] if w["code"] == "migration_failed"), "") \
            if state == "store_not_migrated" else ""
        found.add("error", f"{f'{sentence} {why}'.rstrip()}{said}", fix)
    elif state == identity_start_up.START_UP_FAILED:
        identity_start_up.set_aside_findings(row, _restore(name), found)
    elif state == "awaiting_finalise":
        # A record it can't read can be why it takes the realm for a restored one: that is said below.
        if restoring or not (seen.explains_state(name) or unreadable):
            found.add("warn" if restoring else "error", f"{sentence}{said}",
                      fix if restoring else seen.before_restoring() + fix)
    elif state == "ready" and restore_file is not None:
        found.add("warn", f"Realm {name} serves sign-ins, but its last restore did not record that it finished "
                          f"({restore_file} is still there), so its apps may lack their new OIDC secrets.{said}"
                          + (f" {identity_intent.RESTORE_ENDS_BY_HAND}" if identity_intent.restore_open(row) else ""),
                  f"if a restore of it is running now, wait for it. Otherwise {_reconcile(name)}, whether or not "
                  f"the apps work; then sign in to each member app (boxmunge identity realms lists them), and where "
                  f"that fails run boxmunge identity rotate-secret <project> and the redeploy it prints, or only a "
                  f"deploy where it finds no client. Once every app signs in, "
                  f"{as_root(f'rm {restore_file}')}. Only if that doesn't help, or a step is still refused after ten "
                  f"minutes because an operation is being finished and health names no other cause, run the "
                  f"restore again (once more if it says that the realm's data changed): everything since its "
                  f"snapshot is lost once more. IDENTITY.md, \"A restore that stopped near its end\", says more")
    elif sentence:   # a state a later contract adds
        found.add("error", f"{sentence}{said}", fix)
    else:
        identity_intent.open_findings(row, before, found)
    if unreadable is not None and not seen.explains_unreadable(name):
        found.add("warn", *unreadable)
    if row["journal_head_ok"] is False:
        found.add("error", f"Realm {name}'s journal was truncated or changed on this box.",
                  "treat it as a security signal: keep the box's journal copies, and restore the realm from "
                  f"its last snapshot: {_restore(name)}")
    if row["keys_consistent"] is False and not restoring:   # finalise makes new keys, and may have stopped half-way
        found.add("error", f"Realm {name}'s signing keys disagree with the signer's.",
                  f"{_RESTART}; if it persists, {_reconcile(name)}")
    if row["key_rotation_due_at"] and _utc(row["key_rotation_due_at"]) <= now:
        found.add("warn", f"Realm {name}'s signing key is due for rotation.",
                  as_root(f"boxmunge-server identity keys-rotate {name}"))
    if row["journal_pending"]:
        text = f"Realm {name} has {row['journal_pending']} {PENDING_TEXT}."
        if before is None:
            found.notes.append(f"{text} (could not compare with the last check)")
        elif re.search(rf"Realm {re.escape(name)} has \d+ {PENDING_TEXT}", before):
            found.add("warn", f"{text} They were pending at the last check too.",
                      f"{_RESTART}; if it persists, check free disk space")
        else:
            found.notes.append(text)   # not a problem yet: the next tick looks for this line
    for w in row["warnings"]:
        _warning(name, w, found, state, seen, seen.before_restoring(identity_intent.reading_fails(row)))


def _raise_quota(name: str) -> str:
    return (f"check that the realm's activity is expected, then raise the quota (a journal never shrinks): "
            f"{as_root(f'boxmunge-server identity journal-quota {name} <MiB>')}")


def _warning(name: str, w: dict, found: _Findings, state: str, seen: identity_witness.Look, first: str) -> None:
    """`first`: what comes before a restore because of the store's look; "" when nothing does."""
    code = w["code"]
    if code == "store_schema_tampered":
        if seen.explains_altered(name):
            return   # said of a store whose record it can't read; reported with that record
        if seen.explains_state(name):
            first = identity_witness.MEND_FIRST     # another of its records, whose finding says not to restore yet
        found.add("error", f"Realm {name}'s data store looks altered ({w['message']})",
                  f"{first}restore it from its last snapshot: {_restore(name)}")
    elif code == "journal_refused":
        found.add("error", f"Realm {name} refused journal entries ({w['message']}). Treat this as a security signal.",
                  f"keep the journal copies and restore the realm: {_restore(name)}")
    elif code == "no_signable_admin":
        found.add("warn", f"Realm {name} has no admin who can sign in.",
                  f"run boxmunge identity invite {name} --realm-admin")
    elif code == "brand_asset_missing":
        found.add("warn", f"Realm {name}'s sign-in pages are missing a brand image ({w['message']})",
                  f"redeploy a project in realm {name} that declares the brand")
    elif code == "journal_near_quota":
        found.add("warn", f"Realm {name}'s journal is close to its quota; at the quota, {_GRANTS_REFUSED} "
                          f"({w['message']})", _raise_quota(name))
    elif code == "journal_over_quota":
        # warn, not error: a new error in probation rolls the upgrade back, which shrinks no journal.
        found.add("warn", f"Realm {name}'s journal is over its quota, so {_GRANTS_REFUSED} ({w['message']})",
                  _raise_quota(name))
    elif code == "migration_failed" and state == "store_not_migrated":
        return   # reported with the realm's state in _realm_problems
    elif code == "migration_failed":
        found.add("warn", f"Realm {name} reports a failed data upgrade ({w['message']}) but is {state.replace('_', ' ')}.",
                  "roll the box back or upgrade again as for a paused realm, then check this row again")
    elif code in (identity_box.STORE_UNSETTLED, identity_start_up.NOT_READ_IN_TIME):
        return   # judged with the realm's state (identity_box.unsettled_findings)
    elif code == identity_start_up.SET_ASIDE:
        return   # reported with the realm's state in _realm_problems
    elif identity_start_up.store_findings(name, w, _restore(name), found):
        return
    elif code in (identity_intent.OPEN, identity_intent.UNREADABLE):
        return   # reported in _realm_problems (boxmunge's own intent age is judged in _members)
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
                      f"deploy the release of {project} again, or "
                      f"{as_root(f'boxmunge-server identity prune {name}')}")
        elif m["pending"] is not None and m["pending"] != m["deployed"] \
                and not (fresh and intent["project"] == project):
            found.add("warn", f"{project}'s identity settings are not what is live in realm {name}.",
                      f"deploy the release of {project} again, or {_reconcile(name)}")


def _tombstoned(idp: AdminClient, realm: str) -> bool:
    """A realm realm.list doesn't show: retired in the identity service (True), or just missing."""
    from boxmunge.identity.retire import live_status
    try:
        return live_status(idp, realm) is None
    except IdentityRefusal as exc:
        if exc.code == "realm_not_found":
            return False
        raise


def _line(name: str, entry: dict, row: dict | None, tombstoned: bool = False, refusal: str | None = None) -> str:
    users = "no data" if row is None or row["users_active"] is None else f"{row['users_active']} users"
    missing = "retired in the identity service" if tombstoned else "not found"
    state = "ok" if row is not None and row["state"] == "ready" else (row["state"] if row else missing)
    if refusal is not None:
        state = refusal if state == "ok" else f"{state}, {refusal}"
    projects = ", ".join(sorted(entry["members"])) or "no projects"
    return f"{name} ({entry['auth_host']}): {projects}, {users}, {state}"


def _gate_probe(paths: BoxPaths, found: _Findings, now: datetime) -> None:
    command = f"{gate_probe.probe_command(paths)} (needs root)"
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


def _guarded(found: _Findings, what: str, step) -> None:
    """Run one part of the check; whatever it raises becomes an error row, and the other parts still run."""
    try:
        step()
    except IdentityRefusal as e:
        found.add("error", f"The identity service did not answer: {e.message}", e.fix)
    except ImageRefused as e:
        identity_box.refused_finding(e, found)
    except ServiceError as e:
        found.add("error", f"The identity service could not be inspected: {e}",
                  identity_box.DOCKER_FIX)
    except RootDirError as e:
        found.add("error", str(e), "remove the file it names; the next shipping run writes it again")
    except Exception as e:   # noqa: BLE001 - reported as an error row, never swallowed
        found.add("error", f"Could not check {what}: {type(e).__name__}: {e}",
                  "the next check tries again; if this repeats, report it with this text")


def _gate_sites(paths: BoxPaths, live: dict, found: _Findings) -> list[identity_box.GateSite]:
    from boxmunge.manifest import ManifestError
    sites = []
    for name, entry in sorted(live.items()):
        for project, member in sorted(entry["members"].items()):
            if member["deployed"] is not None:
                sites.append(identity_box.production_site(paths, project, name, member["deployed"]))
            try:
                staged = identity_box.staging_site(paths, project)
            except ManifestError as e:
                found.add("error", f"{project}'s staged release cannot be read, so its staging gates are not "
                                   f"confirmed: {e}", f"stage {project} again, or tear its staging down")
                continue
            if staged is not None:
                sites.append(staged)
    return sites


def _box_findings(paths: BoxPaths, live: dict, found: _Findings) -> None:
    """What the box shows without asking the service: gates in Caddy's config, auth hosts."""
    _guarded(found, "Caddy's gates", lambda: identity_box.gate_findings(paths, _gate_sites(paths, live, found), found, _adapt))
    for name, entry in sorted(live.items()):
        projects = sorted(entry["members"])
        _guarded(found, f"sign-in host {entry['auth_host']}", lambda: identity_box.auth_host_findings(
            paths, entry["auth_host"], name, projects[0] if projects else "<project>", found, _probe_cert, _check_dns))


def _admin_findings(paths: BoxPaths, idp: AdminClient, live: dict, retired: set[str], now: datetime,
                    found: _Findings, state: dict, lines: list[str], seen: identity_witness.Look) -> dict[str, dict]:
    """The service's own health of each live realm; appends their lines, returns their health rows."""
    health, listing = idp.call("health", {}), idp.call("realm.list", {})
    identity_box.release_findings(health, state, found)
    rows = {r["realm"]: r for r in health["realms"]}
    listed = {r["realm"]: r for r in listing["realms"]}
    _service(health, found, seen)
    at_start_up = service_starting(health)
    if at_start_up:
        identity_box.starting_findings(_admin_started(), now, health["warnings"], found)
    before, restoring = _earlier_pending(paths, now), _restoring(paths, found)
    for name, entry in sorted(live.items()):
        tombstoned = name not in listed and _tombstoned(idp, name)
        refusal = identity_intent.refusal(rows[name], seen) if name in rows else None
        lines.append(_line(name, entry, listed.get(name), tombstoned, refusal))
        if tombstoned:
            found.add("error", f"Realm {name} was retired in the identity service, but the retire did not finish "
                               f"on this box (its records and its member projects' identity files are left).",
                      as_root(f"boxmunge-server identity retire {name}"))
        elif name not in listed:
            found.add("error", f"Realm {name} is in boxmunge's records but the identity service does not have it.",
                      _reconcile(name))
        if name in rows:
            _realm_problems(rows[name], found, now, before, restoring.get(name), seen,
                            identity_witness.record_path(paths, entry["id"]))
            if rows[name]["state"] == STARTING and not at_start_up:
                identity_box.unsettled_findings(rows[name], before, found)
            if rows[name]["state"] == "ready":
                identity_journal.purge_findings(name, idp.call("realm.status", {"realm": name}),
                                                rows[name]["journal_last_at"], now, found)
        _members(name, entry, found, now)
    for name in sorted(set(listed) - set(live) - retired):
        found.add("error", f"The identity service has realm {name}, which boxmunge's records do not list.",
                  _reconcile(name))
    return {n: r for n, r in rows.items() if n in live}


def _records(paths: BoxPaths, live: dict, found: _Findings) -> identity_witness.Look:
    seen = _witness(paths, live)
    identity_witness.findings(seen, found)
    return seen


def _service_checks(paths: BoxPaths, client: AdminClient | None, live: dict, retired: set[str],
                    now: datetime, found: _Findings, lines: list[str]) -> None:
    state = _service_state(paths)
    if not identity_box.service_findings(state, found):
        return
    seen = _records(paths, live, found)     # first: it holds even when the service doesn't answer
    rows = _admin_findings(paths, client or _default_client(), live, retired, now, found, state, lines, seen)
    _guarded(found, "the identity journal copies",
             lambda: identity_journal.shipping_findings(_ship_state(paths), rows, now, found))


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
    # With every realm retired the service was stopped on purpose (stop_after_last_retire).
    asks_service = bool(live) or (service_there and not retired)
    found = _Findings()
    lines: list[str] = []
    if asks_service:
        _guarded(found, "the identity service", lambda: _service_checks(paths, client, live, retired, now,
                                                                        found, lines))
    if live:
        _box_findings(paths, live, found)
        _guarded(found, "the gate probe", lambda: _gate_probe(paths, found, now))
    if retired:
        _guarded(found, "projects naming a retired realm",
                 lambda: identity_box.retired_findings(paths, retired, found))
    if not lines and not found.items and not found.notes:
        if asks_service:
            return HealthCheck(NAME, "ok", "The identity service runs, with no realm on this box yet.")
        return HealthCheck(NAME, "skip", "no identity in use")
    return _report(lines, found)


def _report(lines: list[str], found: _Findings) -> HealthCheck:
    """Errors first: an upgrade report keeps only the start of the detail (health_judge, health.sh)."""
    errors = [text for status, text in found.items if status == "error"]
    rest = [text for status, text in found.items if status != "error"]
    detail = " | ".join(errors + lines + found.notes + rest)
    return HealthCheck(NAME, found.status, detail)
