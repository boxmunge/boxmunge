# SPDX-License-Identifier: Apache-2.0
"""The new release's side of test_identity_recheck.sh: this tree's real code on the
box under $BOXMUNGE_ROOT, with Docker, Caddy and the services left out.

  probe    the gate probe's outcome, recorded by gate_probe.record: a failure while
           $BOXMUNGE_ROOT/realm-down exists
  journal  the real journal run (journal_ship.tick): its export is refused while
           $BOXMUNGE_ROOT/realm-down exists, and it leaves the export to a later
           run while $BOXMUNGE_ROOT/starting exists. A good export is only recorded
  apply    `upgrade --apply` (upgrade_cmd.run_upgrade). Refreshing the services
           brings the realm back unless $BOXMUNGE_ROOT/stays-down exists; with
           $BOXMUNGE_ROOT/starts-slowly the service is `starting` from then on
  health   `health --json` with the identity check's judgement of both records
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from boxmunge import platform_services
from boxmunge.commands import upgrade_cmd
from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
from boxmunge.health_checks import identity, identity_journal
from boxmunge.health_checks.identity_findings import Findings
from boxmunge.identity import gate_probe, journal_ship
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup import Backups
from boxmunge.identity.backup_state import STATE, empty_state, rfc3339
from boxmunge.identity.backup_store import AgeCipher, Store
from boxmunge.identity.gate_probe_checks import Problem
from boxmunge.identity.offbox import NoOffbox
from boxmunge.paths import BoxPaths
from boxmunge.upgrade_exclusions import Exclusions

ROOT = Path(os.environ["BOXMUNGE_ROOT"])
PATHS = BoxPaths(ROOT)
STORE = Store(PATHS, AgeCipher(PATHS))
DOWN = ROOT / "realm-down"
IMAGE = "docker.io/library/caddy@sha256:" + "1" * 64
NOW = datetime.now(timezone.utc)


def called(text: str) -> None:
    with (ROOT / "calls").open("a") as calls:
        calls.write(text + "\n")


def probe() -> int:
    problems = [Problem("gate", "gate check: realm shop answered 503.")] if DOWN.exists() else []
    gate_probe.record(PATHS, IMAGE, problems)
    return 1 if problems else 0


class Service:
    """The identity service's admin socket, with no realm of its own."""

    def call(self, op, args):
        if op == "health":
            starting = (ROOT / "starting").exists()
            return {"realms": [], "warnings": [{"code": "admin_starting", "message": "x"}] if starting else []}
        raise IdentityRefusal(op, "internal", None, "The service did not answer.", "Check it.")


def journal() -> int:
    if DOWN.exists() or (ROOT / "starting").exists():
        state, _ = journal_ship.tick(Backups(PATHS, Service(), STORE, NoOffbox(), None))
        return 1 if any(not f.get("not_retried") for f in state["failures"]) else 0
    with STORE.lock(0, "the journal run"):
        STORE.write_json(STATE, {**empty_state(), "last_export_at": rfc3339(NOW)})
    return 0


def refresh(paths, **kwargs) -> None:
    called("apply: services refreshed")
    if not (ROOT / "stays-down").exists():
        DOWN.unlink(missing_ok=True)
    if (ROOT / "starts-slowly").exists():
        (ROOT / "starting").touch()


class Timers:
    def restart_enabled(self):
        called("apply: timers started")
        return [], []


def apply() -> int:
    for name, result in (("_migrate_regenerate_reload", (ManifestMigration(), Regeneration(), Exclusions())),
                         ("_restart", Restart()), ("_adopt_snapshots", None), ("_apply_log_bounds", None),
                         ("_update_dashboard", None)):
        setattr(upgrade_cmd, name, lambda *a, result=result: result)
    import boxmunge.access.migration
    import boxmunge.plugin_store
    boxmunge.access.migration.upgrade_access = lambda *a: None
    boxmunge.plugin_store.heal_installed = lambda *a, **kw: None
    platform_services.restart = refresh
    upgrade_cmd.get_build_version = lambda: "0.14.1"
    upgrade_cmd.SystemdTimers = Timers
    return upgrade_cmd.run_upgrade(PATHS, apply_only=True)


def health() -> int:
    found = Findings()
    identity._gate_probe(PATHS, found, NOW)
    identity_journal.shipping_findings(journal_ship.read_state(STORE), {}, NOW, found)
    # Enough healthy realms to fill the 300 characters an upgrade report keeps.
    lines = [f"realm{n} (auth{n}.example.com): shop{n}, forum{n}, 41 users, ok" for n in range(8)]
    row = identity._report(lines, found)
    code = {"ok": 0, "warn": 1, "error": 2}[row.status]
    print(json.dumps({"healthy": code == 0, "exit_code": code, "checks": [
        {"name": row.name, "status": row.status, "detail": row.detail}]}))
    return code


if __name__ == "__main__":
    sys.exit({"probe": probe, "journal": journal, "apply": apply, "health": health}[sys.argv[1]]())
