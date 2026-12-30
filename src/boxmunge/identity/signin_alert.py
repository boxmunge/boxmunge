# SPDX-License-Identifier: Apache-2.0
"""Root's tick tells the owner when sign-in is down.

Each tick, on a box with a live realm, makes one look (while no restore or image switch holds the
service) and finds the outages: `service` (a container is not running, a restore left the service
stopped, or the admin socket does not answer `health`; realms are then not judged) and
`realm:<name>` (a live realm whose health state is neither ready nor starting, or that the service
does not have, or whose records it can't read, whatever its state says: the service then refuses
the realm). A record directory that can't be searched stops every realm, so that is `service`.
`starting` is a slower outage under the same key. An outage is alerted after
LOOKS looks in a row (LOOKS_STARTING for the slower kind: a service or realm that is starting,
a unit that is being restarted, a restore that is finishing), repeated every REPEAT while it lasts, and
ends with one "works again" notice. Everything due in one tick is one alert. An alert counts as
sent only when `notify` delivered it, so otherwise the next tick tries again.

The record and the counting are signin_record's. A unit the owner turned off, or no live realm,
clears the record silently; a restore or an image switch at work leaves it as it is.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from boxmunge import safe_text
from boxmunge.health_checks import identity_box, identity_intent, identity_witness
from boxmunge.health_checks.identity import not_serving
from boxmunge.health_checks.identity_findings import logs, utc
from boxmunge.identity import host_paths, idp_heal, maintenance, realms
from boxmunge.identity import signin_record as rec
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.idp_starting import STARTING, service_starting
from boxmunge.identity.root_dir import RootDirError
from boxmunge.identity.service import ServiceError
from boxmunge.notify import notify
from boxmunge.state import StateError

COMPONENT = "identity-signin"
SERVICE = rec.SERVICE
Outage = rec.Outage
MORE = "`boxmunge health` shows more."
# The steps for a record that can't be read are longer than a push message, and half of them do harm.
RECORD_STEPS = "leave the record where it is, and follow the steps that `sudo boxmunge-server health` prints"


# ---- one look --------------------------------------------------------------------------------

def _enabled(systemctl: Callable) -> bool:
    return systemctl("is-enabled", "--quiet", host_paths.UNIT).returncode == 0


def _statuses() -> dict[str, str | None]:
    """Each container's state, asked with identity_box's short time limit: the first one Docker
    does not answer for raises ServiceError, and the look is over."""
    from boxmunge.identity.service import Docker
    docker = Docker()
    return {name: identity_box.container_status(docker, name) for name in host_paths.CONTAINERS}


def _unfinished(paths) -> set[str] | None:
    """The realms whose restore by the owner has not finished; None when that cannot be read."""
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.finalise_record import unfinished
    try:
        return unfinished(Store(paths, AgeCipher(paths)).root)
    except (OSError, RootDirError):
        return None


def _witness(paths, live: dict) -> identity_witness.Look:
    """What the host shows of the service's records. When it can't be told, the identity row of
    health says so; here it is no evidence that sign-in is down."""
    return identity_witness.look(paths, live)


def _containers_down(paths, marker: dict | None, down: list[str], systemctl: Callable) -> Outage:
    if marker is None:
        unit = systemctl("show", "--property=ActiveState", "--value", host_paths.UNIT).stdout.strip()
        if unit in idp_heal.BUSY:    # its start or restart is under way: slow, but a stuck one still alerts
            return Outage("The identity service is being started or restarted.",
                          f"nothing to run yet: check boxmunge health again in a few minutes; if it is still "
                          f"at it then, {logs(host_paths.UNIT)}", starting=True)
    state = {"maintenance": False, "left_stopped": marker, "enabled": True, "heal_tries": idp_heal.failures(paths)}
    what = ("The identity service was left stopped." if marker is not None else
            f"The identity service is not running: {', '.join(down)} {'is' if len(down) == 1 else 'are'} stopped.")
    return Outage(what, identity_box.heal_fix(state, ", ".join(down) or "its containers"))


def _stopped(problem: identity_witness.Problem) -> Outage:
    """front refuses what it can't read; what only admin can't read leaves sign-in going for now."""
    return Outage(problem.what, problem.fix, partial=not problem.front)


def _refused(paths, name: str, entry: dict, row: dict | None, seen: identity_witness.Look) -> Outage | None:
    """A realm refused for its records, or half retired: what its state alone doesn't say, or
    says with another fix. None for a realm whose state is the better answer."""
    if row is None or row["state"] not in ("ready", STARTING, "awaiting_finalise"):
        return None
    if (half_retired := identity_intent.half_retired(row)) is not None:
        return Outage(*half_retired)
    stopping = sorted((p for p in seen.realms.get(name, []) if p.front or p.admin), key=lambda p: not p.front)
    if stopping:
        return _stopped(stopping[0])
    unreadable = identity_intent.unreadable(row, identity_witness.record_path(paths, entry["id"]), seen)
    return None if unreadable is None else Outage(unreadable[0], RECORD_STEPS)


def _realm_outage(paths, name: str, row: dict | None, unfinished: Callable, seen: identity_witness.Look) -> Outage:
    state = row and row["state"]
    if state == STARTING:       # by itself: the service can't check its data
        meaning, fix = identity_box.unsettled_text(row)
        return Outage(f"Realm {name}'s data could not be checked at several checks in a row. {meaning}", fix,
                      starting=True, partial=True)
    restoring = None
    if state == "awaiting_finalise":
        pending = unfinished(paths)
        restoring = None if pending is None else name in pending
    sentence, fix = not_serving(name, state, restoring)
    if restoring:
        fix = f"if the restore is still running, let it finish; otherwise {fix}"
    elif state == "awaiting_finalise":
        fix = seen.before_restoring() + fix
    # A restore's finalise can take a quarter of an hour: slow, like a start-up.
    return Outage(sentence, fix, starting=state == "awaiting_finalise" and restoring is not False)


def _look(paths, live: dict, systemctl: Callable, statuses: Callable, client: AdminClient,
          unfinished: Callable, witness: Callable) -> dict[str, Outage]:
    try:
        marker = maintenance.left_stopped(paths)
    except StateError as e:
        return {SERVICE: Outage(safe_text.line(str(e), 400), "fix or remove the file the message names")}
    try:
        down = idp_heal.stopped(statuses())
    except ServiceError as e:
        return {SERVICE: Outage(f"Docker does not answer for the identity service ({safe_text.line(str(e), 200)}).",
                                identity_box.DOCKER_FIX)}
    if marker is not None or down:
        return {SERVICE: _containers_down(paths, marker, down, systemctl)}
    seen = witness(paths, live)
    if seen.directory is not None and (seen.directory.front or seen.directory.admin):
        return {SERVICE: _stopped(seen.directory)}
    try:
        health = client.call("health", {})
    except (IdentityRefusal, OSError) as e:    # no answer, or one that breaks the contract (IdentityRefusal)
        reason = e.message if isinstance(e, IdentityRefusal) else str(e)
        return {SERVICE: Outage(f"The identity service's containers run, but it gives no usable answer "
                                f"({safe_text.line(reason, 200).rstrip('.')}).",
                                f"{identity_box.RESTART}; if that does not help, {logs(host_paths.UNIT)}")}
    rows = {row["realm"]: row for row in health["realms"]}
    refused = {f"realm:{name}": outage for name, entry in sorted(live.items())
               if (outage := _refused(paths, name, entry, rows.get(name), seen)) is not None}
    if service_starting(health):
        text, fix = identity_box.start_up_text(health["warnings"])
        return {SERVICE: Outage(f"The identity service is still at its start-up work, which normally takes seconds. {text}",
                                fix, starting=True, partial=True), **refused}
    down = [name for name in sorted(live) if f"realm:{name}" not in refused
            and (name not in rows or rows[name]["state"] != "ready")]
    return refused | {f"realm:{name}": _realm_outage(paths, name, rows.get(name), unfinished, seen) for name in down}


# ---- the texts ---------------------------------------------------------------------------------

def _where(key: str, live: dict) -> str:
    """The sign-in hosts and projects behind `key`: every realm of `live` for the service."""
    scope = live if key == SERVICE else {key.removeprefix("realm:"): live[key.removeprefix("realm:")]}
    return ", ".join(f"{e['auth_host']} (projects: {', '.join(sorted(e['members'])) or 'none'})"
                     for _, e in sorted(scope.items()))


def _since(entry: dict) -> str:
    return utc(entry["since"]).strftime("%Y-%m-%d %H:%M UTC")


def _paragraph(key: str, outage: Outage, entry: dict, live: dict) -> str:
    fix = outage.fix[0].upper() + outage.fix[1:]
    return (f"{outage.what} Sign-in {'may be' if outage.partial else 'is'} down at {_where(key, live)} since {_since(entry)}. "
            f"{fix}{'' if fix.endswith('.') else '.'}")


def _scope(keys: list[str]) -> str:
    if SERVICE in keys:
        return ""
    return f" for realm {keys[0].removeprefix('realm:')}" if len(keys) == 1 else f" for {len(keys)} realms"


def _title(due: list[str], entries: dict, outages: dict[str, Outage]) -> str:
    still = " still" if all(rec.told(entries[k]) and not rec.worse(entries[k], outages[k]) for k in due) else ""
    down, maybe = [k for k in due if not outages[k].partial], [k for k in due if outages[k].partial]
    if not down:
        return f"Sign-in may{still} be down{_scope(maybe)}"
    return f"Sign-in is{still} down{_scope(down)}" + (f" and may be down{_scope(maybe)}" if maybe else "")


def tick(paths, *, now: datetime | None = None, systemctl: Callable = idp_heal._systemctl,
         statuses: Callable = _statuses, client: AdminClient | None = None,
         unfinished: Callable = _unfinished, witness: Callable = _witness) -> None:
    """One tick's look and what follows from it. Run as root, never read-only."""
    now = now or datetime.now(timezone.utc)
    doc = rec.load(paths)
    data = realms.load(paths)
    live = {n: e for n, e in (data or realms.empty())["realms"].items() if e["state"] == "ready"}
    if not live:
        rec.save(paths, doc, {})
        return
    with maintenance.try_held(paths) as free:    # no restore or switch starts under the look
        if not free:
            return
        if not _enabled(systemctl):              # the owner turned it off
            rec.save(paths, doc, {})
            return
        if client is None:
            from boxmunge.commands.identity_ensure import admin_client
            client = admin_client("operator:supervisor")
        outages = _look(paths, live, systemctl, statuses, client, unfinished, witness)
    new, due, ended = rec.count(doc.get("outages", {}), outages, live, now)
    if due:
        body = "\n".join([*(_paragraph(k, outages[k], new[k], live) for k in due), MORE])
        if notify(paths, _title(due, new, outages), body, component=COMPONENT, priority=1):
            for key in due:
                rec.alerted(new[key], outages[key], now)
    doc = rec.save(paths, doc, new)     # before the notice, so one that fails cannot repeat the alert
    served = {n: e for n, e in live.items() if f"realm:{n}" not in outages}
    if SERVICE in ended and any(not rec.told(new[k]) for k in outages):
        ended.remove(SERVICE)        # a realm still down has not been told: its own alert comes first
    elif SERVICE in ended and not served:
        ended.remove(SERVICE)        # its realms' own alerts and notices cover it
        del new[SERVICE]
    if ended:
        body = " ".join(f"Sign-in works again at {_where(k, served if k == SERVICE else live)}; it "
                        f"{'may have' if new[k].get('partial') else 'had'} been down since {_since(new[k])}." for k in ended)
        if notify(paths, "Sign-in works again", body, component=COMPONENT):
            for key in ended:
                del new[key]
    rec.save(paths, doc, new)
