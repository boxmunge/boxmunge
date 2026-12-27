# SPDX-License-Identifier: Apache-2.0
"""Root's tick tells the owner when sign-in is down.

Each tick, on a box with a live realm, makes one look (while no restore or image switch holds the
service) and finds the outages: `service` (a container is not running, a restore left the service
stopped, or the admin socket does not answer `health`; realms are then not judged) and
`realm:<name>` (a live realm whose health state is neither ready nor starting, or that the service
does not have). `starting` is a slower outage under the same key. An outage is alerted after
LOOKS looks in a row (LOOKS_STARTING for `starting`), repeated every REPEAT while it lasts, and
ends with one "works again" notice. Everything due in one tick is one alert. An alert counts as
sent only when `notify` delivered it, so otherwise the next tick tries again.

The record (upgrade-root/identity-signin.json, root's) keeps per key `looks`, `since` and
`alerted_at`; it is not scoped to a release, so an upgrade does not restart a count. A unit the
owner turned off, or no live realm, clears it silently. A damaged record is an error, never empty.
"""
from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from boxmunge import safe_text
from boxmunge.health_checks import identity_box
from boxmunge.health_checks.identity import not_serving
from boxmunge.health_checks.identity_findings import logs, utc
from boxmunge.identity import host_paths, idp_heal, maintenance, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.idp_starting import STARTING, service_starting
from boxmunge.notify import notify
from boxmunge.root_record import RecordError, read_json, write_json
from boxmunge.state import StateError

COMPONENT = "identity-signin"
RECORD = "identity-signin.json"
WHAT = "sign-in alert record"
SERVICE = "service"
LOOKS = 2
LOOKS_STARTING = 4   # also where the count stops, so a steady outage writes nothing
REPEAT = timedelta(hours=24)
MORE = "`boxmunge health` shows more."
_ENTRY = {"looks", "since", "alerted_at"}


@dataclass(frozen=True)
class Outage:
    what: str
    fix: str
    starting: bool = False


# ---- the record ------------------------------------------------------------------------------

def _damaged(paths, why: str) -> StateError:
    path = paths.upgrade_root / RECORD
    return StateError(f"{path} is damaged ({why}), so sign-in alerts cannot be judged. "
                      f"Remove it with: sudo rm {path}; the next check starts counting again")


def _problem(entry) -> str | None:
    """Why a record entry is not one this release wrote; None when it is. Later keys are kept."""
    if not isinstance(entry, dict) or not _ENTRY <= set(entry):
        return f"each entry needs {sorted(_ENTRY)}"
    if type(entry["looks"]) is not int or entry["looks"] < 0:
        return "looks is not a count"
    for key in ("since", "alerted_at"):
        if entry[key] is None and key == "alerted_at":
            continue
        try:
            utc(entry[key])
        except (ValueError, TypeError, AttributeError):
            return f"{key} is not a time with a time zone"
    return None


def _load(paths) -> dict:
    try:
        doc = read_json(paths, paths.upgrade_root / RECORD, WHAT)
    except RecordError as e:
        raise StateError(f"{e}. If {RECORD} is damaged, remove it with: sudo rm "
                         f"{paths.upgrade_root / RECORD}; the next check starts counting again") from e
    outages = doc.get("outages", {})
    if not isinstance(outages, dict):
        raise _damaged(paths, "outages is not a mapping")
    for key, entry in outages.items():
        if (why := _problem(entry)) is not None:
            raise _damaged(paths, f"{key}: {why}")
    return doc


def _save(paths, doc: dict, outages: dict) -> dict:
    """Write the outages when they differ from the record's; the record as it is now."""
    if outages == doc.get("outages", {}):
        return doc
    doc = {**doc, "outages": copy.deepcopy(outages)}
    write_json(paths, paths.upgrade_root / RECORD, doc, WHAT)
    return doc


# ---- one look --------------------------------------------------------------------------------

def _enabled(systemctl: Callable) -> bool:
    return systemctl("is-enabled", "--quiet", host_paths.UNIT).returncode == 0


def _service_outage(paths, marker: dict | None, down: list[str]) -> Outage:
    state = {"maintenance": False, "left_stopped": marker, "enabled": True, "heal_tries": idp_heal.failures(paths)}
    what = ("The identity service was left stopped." if marker is not None else
            f"The identity service is not running: {', '.join(down)} {'is' if len(down) == 1 else 'are'} stopped.")
    return Outage(what, identity_box.heal_fix(state, ", ".join(down) or "its containers"))


def _look(paths, live: dict, statuses: Callable, client: AdminClient) -> dict[str, Outage]:
    marker = maintenance.left_stopped(paths)
    down = idp_heal.stopped(statuses())
    if marker is not None or down:
        return {SERVICE: _service_outage(paths, marker, down)}
    try:
        health = client.call("health", {})
    except (IdentityRefusal, OSError) as e:
        reason = e.message if isinstance(e, IdentityRefusal) else str(e)
        return {SERVICE: Outage(f"The identity service's containers run, but it does not answer "
                                f"({safe_text.line(reason, 200).rstrip('.')}).",
                                f"{identity_box.RESTART}; if that does not help, {logs(host_paths.UNIT)}")}
    if service_starting(health):
        return {SERVICE: Outage("The identity service is still at its start-up work.",
                                "nothing to run: it finishes by itself; if it stays so, boxmunge health says why",
                                starting=True)}
    states = {row["realm"]: row["state"] for row in health["realms"]}
    out = {}
    for name in sorted(live):
        state = states.get(name)
        if state == "ready":
            continue
        sentence, fix = not_serving(name, state)
        out[f"realm:{name}"] = Outage(sentence, fix, starting=state == STARTING)
    return out


# ---- the counts and the texts -----------------------------------------------------------------

def _count(old: dict, outages: dict[str, Outage], live: dict, now: datetime) -> tuple[dict, list[str], list[str]]:
    """The new entries, the keys due an alert, and the keys that ended after an alert was delivered."""
    stamp = now.isoformat().replace("+00:00", "Z")
    new, due, ended = {}, [], []
    for key, outage in sorted(outages.items()):
        entry = {**old.get(key, {"looks": 0, "since": stamp, "alerted_at": None})}
        entry["looks"] = min(entry["looks"] + 1, LOOKS_STARTING)
        new[key] = entry
        asked = entry["alerted_at"] is not None
        if entry["looks"] >= (LOOKS_STARTING if outage.starting else LOOKS) and (
                not asked or now - utc(entry["alerted_at"]) >= REPEAT):
            due.append(key)
    for key, entry in old.items():
        if key in outages or (key != SERVICE and key.removeprefix("realm:") not in live):
            continue     # counted above, or a realm that is no longer live: dropped without a notice
        if key != SERVICE and SERVICE in outages:
            new[key] = entry     # realms are not judged while the service is down: left as they are
        elif entry["alerted_at"] is not None:
            new[key] = entry     # kept until its notice is delivered
            ended.append(key)
    return new, due, ended


def _where(key: str, live: dict) -> str:
    """The sign-in hosts and projects behind `key`: every live realm's for the service."""
    scope = live if key == SERVICE else {key.removeprefix("realm:"): live[key.removeprefix("realm:")]}
    return ", ".join(f"{e['auth_host']} (projects: {', '.join(sorted(e['members'])) or 'none'})"
                     for _, e in sorted(scope.items()))


def _since(entry: dict) -> str:
    return utc(entry["since"]).strftime("%Y-%m-%d %H:%M UTC")


def _paragraph(key: str, outage: Outage, entry: dict, live: dict) -> str:
    fix = outage.fix[0].upper() + outage.fix[1:]
    return (f"{outage.what} Sign-in is down at {_where(key, live)} since {_since(entry)}. "
            f"{fix}{'' if fix.endswith('.') else '.'}")


def _title(due: list[str], entries: dict) -> str:
    again = all(entries[k]["alerted_at"] is not None for k in due)
    base = "Sign-in is still down" if again else "Sign-in is down"
    if SERVICE in due:
        return base
    return f"{base} for realm {due[0].removeprefix('realm:')}" if len(due) == 1 else f"{base} for {len(due)} realms"


def tick(paths, *, now: datetime | None = None, systemctl: Callable = idp_heal._systemctl,
         statuses: Callable = idp_heal._statuses, client: AdminClient | None = None) -> None:
    """One tick's look and what follows from it. Run as root, never read-only."""
    now = now or datetime.now(timezone.utc)
    doc = _load(paths)
    old = doc.get("outages", {})
    data = realms.load(paths)
    live = {n: e for n, e in (data or realms.empty())["realms"].items() if e["state"] == "ready"}
    if not live:
        _save(paths, doc, {})
        return
    with maintenance.try_held(paths) as free:    # no restore or switch starts under the look
        if not free:
            return
        if not _enabled(systemctl):              # the owner turned it off
            _save(paths, doc, {})
            return
        if client is None:
            from boxmunge.commands.identity_ensure import admin_client
            client = admin_client("operator:supervisor")
        outages = _look(paths, live, statuses, client)
    new, due, ended = _count(old, outages, live, now)
    stamp = now.isoformat().replace("+00:00", "Z")
    if due:
        body = "\n".join([*(_paragraph(k, outages[k], new[k], live) for k in due), MORE])
        if notify(paths, _title(due, new), body, component=COMPONENT, priority=1):
            for key in due:
                new[key]["alerted_at"] = stamp
    doc = _save(paths, doc, new)     # before the notice, so one that fails cannot repeat the alert
    served = {n: e for n, e in live.items() if f"realm:{n}" not in outages}
    if SERVICE in ended and any(new[k]["alerted_at"] is None for k in outages):
        ended.remove(SERVICE)        # a realm still down has not been told: its own alert comes first
    elif SERVICE in ended and not served:
        ended.remove(SERVICE)        # its realms' own alerts and notices cover it
        del new[SERVICE]
    if ended:
        body = " ".join(f"Sign-in works again at {_where(k, served if k == SERVICE else live)}; "
                        f"it had been down since {_since(new[k])}." for k in ended)
        if notify(paths, "Sign-in works again", body, component=COMPONENT):
            for key in ended:
                del new[key]
    _save(paths, doc, new)
