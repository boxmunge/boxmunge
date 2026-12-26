# SPDX-License-Identifier: Apache-2.0
"""Switching the identity service to another image, and what each realm does after.

A switch is the same in both directions: an upgrade to a newer pin, or a
rollback (probation or a slot switch) to an older one. Contract §9.4:

1. pre_upgrade: `export.snapshot` of every realm, then `journal.export`,
   then the heads off-box, one progress line per realm. A realm whose start-up
   migration failed (`store_not_migrated`) is unchanged since the snapshot
   taken before the switch that failed, so that snapshot is reused.
2. switch_records.record_switch, `pending` until the new image runs. Once it is
   `done` the previous pin's pre-upgrade snapshots start their retention
   clock; reused ones, and those from a switch this one undoes, are kept with
   the new pin.
3. Let the realms go that the old image set aside at start-up, so the new one tries them.
   Stop front, then admin, then signer (nothing is staged after admin's final
   journal flush), and start the new image: signer, admin, front. A new image
   that doesn't start is stopped and the old one brought back (the switch is
   `failed`). One still finishing its start-up work when the wait ends keeps running
   and the switch stays `pending`; the journal tick finishes it (switch_finish).
   An old image that reports a realm store_too_new is the defined
   fail-closed result.

Going back to an image that served here before (switch_back: an older release
returning to it) goes ahead even when step 1 fails: the snapshots taken when the
box left that image stand in, and the owner gets one line and one alert. Any
other switch stops at step 1 with the old image serving.

When the running image isn't healthy (a switch killed part-way) and the box
moves on to another image, nothing can be snapshotted through it, so every
realm reuses its snapshot from the switch to that image
(pre_upgrade_offline, the store_not_migrated rule).

After the switch each realm is judged on its own, from `health.realms[]`
(migrations are atomic per store, not per upgrade). A realm at the old schema,
including one whose migration never ran, simply serves. One that was waiting for
a restore to be finished still is: it serves nothing, and the owner is told. A realm
whose store a newer image migrated is `store_too_new`: it fails closed, and
the owner gets one alert naming the exact restore command. Nothing here ever
restores a realm: a restore ends sessions and rotates every app secret, so
only the owner starts one.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup import Backups
from boxmunge.identity.idp_starting import service_starting
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.switch_records import finish_switch, record_switch

TITLE = "Identity realm paused after an identity service switch"


def restore_command(realm: str) -> str:
    return f"sudo boxmunge-server identity restore {realm} --pre-upgrade"


def realm_lines(health: dict) -> tuple[list[str], list[str]]:
    """(lines for every realm, alerts for each realm that is not served), from `health`."""
    lines: list[str] = []
    alerts: list[str] = []
    version = health["version"]
    for row in health["realms"]:
        realm, state = row["realm"], row["state"]
        if state == "ready":
            lines.append(f"Realm {realm}: serving on identity service {version}.")
            continue
        if state == "starting":     # not a failure: health follows it from here
            what = "finishing its start-up work" if service_starting(health) else "checking this realm's data"
            lines.append(f"Realm {realm}: identity service {version} is still {what}.")
            continue
        if state == "store_too_new":
            text = (f"Sign-in for realm {realm} is paused: its data was upgraded by a newer identity service "
                    f"and this box now runs {version}. To roll the realm back to its pre-upgrade snapshot "
                    f"(ends sessions since the upgrade, rotates every app secret, restarts its apps): "
                    f"{restore_command(realm)}. Restore it before any further identity image switch.")
        elif state == "awaiting_finalise":
            text = (f"Sign-in for realm {realm} is paused: it waits for a restore to be finished. Finish it with: "
                    f"sudo boxmunge-server identity restore {realm} <snapshot> (without a name it lists them).")
        elif state == "store_not_migrated":
            text = (f"Sign-in for realm {realm} is paused: its data upgrade failed at start-up "
                    f"(migration_failed); identity service {version} tries again at every start. Roll the "
                    f"box back to the previous release, or upgrade again once a fixed release is out.")
        elif state == "start_up_failed":
            text = (f"Sign-in for realm {realm} is paused: identity service {version} stopped twice while it was "
                    f"starting this realm, so it set the realm aside and its data is kept. Try it again with: sudo "
                    f"boxmunge-server identity retry-start-up. If it is set aside again, restore it with: sudo "
                    f"boxmunge-server identity restore {realm} <snapshot> (without a name it lists them).")
        else:   # journal_too_new
            text = (f"Sign-in for realm {realm} is paused: its journal was written by a newer identity "
                    f"service than {version}. Upgrade again.")
        lines.append(text)
        alerts.append(text)
    return lines, alerts


class SwitchFailed(Exception):
    """The new image did not start; the message says what runs now (`old_runs`)."""

    def __init__(self, message: str, *, old_runs: bool):
        super().__init__(message)
        self.old_runs = old_runs


def let_set_aside_go(idp: AdminClient, progress: Callable[[str], None]) -> None:
    """Before the image that runs is stopped: the realms it set aside at start-up are tried again
    by the next one (contract §6.23). A refusal doesn't stop the switch. An image that gives no
    `health` can't be asked; a realm that is still set aside after the switch is reported then."""
    try:
        health = idp.call("health", {})
    except IdentityRefusal:
        return
    aside = [row["realm"] for row in health["realms"] if row["state"] == "start_up_failed"]
    if not aside and all(w["code"] != "realm_start_up_failed" for w in health["warnings"]):
        return
    try:
        idp.call("realm.retry_start_up", {})
    except IdentityRefusal as exc:
        progress(f"The realms set aside at start-up ({', '.join(aside) or 'one being retired'}) stay set aside for "
                 f"now: {exc.message} After the switch, run: sudo boxmunge-server identity retry-start-up")


def switch(backups: Backups, from_digest: str, to_digest: str, *, release: str,
           schemas: dict[str, int | None] | None, stop: Callable[[], None],
           start: Callable[[], None], fallback: Callable[[], None],
           started: Callable[[], bool] = lambda: True,
           snapshots: Callable[[], list[dict]] | None = None, kept: dict[str, str] | None = None,
           progress: Callable[[str], None] = print,
           now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
    """Steps 1-3. Anything before the stop raises with the old image still serving.
    The switch is recorded `pending` before the stop and finished after: a new
    image that doesn't start is stopped and the old one brought back (`fallback`),
    the record is `failed`, and SwitchFailed says so. `started` waits for the new image's
    start-up work: False leaves the record `pending`, for finish_pending (switch_finish) to
    finish; raising counts as an image that didn't start. `snapshots` defaults to
    pre_upgrade through the running service; `kept`, `release` and
    `schemas` are record_switch's."""
    records = snapshots() if snapshots else pre_upgrade(backups, to_digest, progress)
    reused = {r["realm"]: r["file"] for r in records if r["for_pin"] != to_digest}
    record_switch(backups.store, from_digest, to_digest, now(), reused=reused, state="pending", kept=kept,
                  release=release, schemas=schemas)
    progress(f"Switching the identity service to {to_digest[:19]}…; every realm pauses for a few seconds.")
    let_set_aside_go(backups.idp, progress)
    stop()
    try:
        start()
        done = started()
    except Exception as exc:  # noqa: BLE001 -- any failure here: put the old image back, then raise it
        try:
            stop()
            fallback()
        except Exception as again:  # noqa: BLE001
            finish_switch(backups.store, "failed", now())
            raise SwitchFailed(f"The new identity service image {to_digest[:19]}… did not start ({exc}), and the "
                               f"old one did not start again either ({again}). Every realm is paused. Read docker "
                               f"logs boxmunge-idp-admin, then run: sudo systemctl restart boxmunge-idp.service",
                               old_runs=False) from again
        finish_switch(backups.store, "failed", now())
        raise SwitchFailed(f"The new identity service image {to_digest[:19]}… did not start ({exc}); the old one "
                           f"({from_digest[:19]}…) runs again. Report it; the next upgrade tries again.",
                           old_runs=True) from exc
    if done:
        finish_switch(backups.store, "done", now())


def alert(paths, alerts: list[str], title: str = TITLE) -> None:
    """One priority-1 alert per text (a paused realm each, by default), and the operational log."""
    from boxmunge.log import log_error
    from boxmunge.notify import notify
    for text in alerts:
        log_error("identity", text, paths)
        notify(paths, title, text, component="identity", priority=1)
