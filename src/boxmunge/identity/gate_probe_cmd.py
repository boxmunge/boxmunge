# SPDX-License-Identifier: Apache-2.0
"""The root helper's `probe` verb: probe the Caddy that runs and record it.

This is what writes config/gate-probe.json for the running digest, which
identity deploys need before they go ahead (gate_probe.deploy_blocked). The
owner runs it as gate_probe.probe_command names; P3's after-start runs
(install's seed, identity first enabled on a live digest) and P6's daily run
call `run` (or gate_probe.run_live) too. Root only: the throwaway Caddy's
client enters the container's network namespace.
"""
from __future__ import annotations

from boxmunge.identity import gate_probe, host_paths, maintenance, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.finalise_record import unfinished
from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
from boxmunge.identity.root_dir import RootDir, RootDirError
from boxmunge.state import StateError


def waiting_restore(paths, client: AdminClient | None = None) -> str | None:
    """The realm whose restore is not finished. The gates then answer with a maintenance page: that
    says nothing about Caddy, and a failure recorded for it would outlast the restore by a day.
    A realm the identity service serves doesn't wait, whatever its restore left behind (health
    names that). Raises StateError when a record can't be read."""
    stopped = maintenance.left_stopped(paths)
    every = (realms.load(paths) or realms.empty())["realms"]
    if stopped is not None and stopped["by"] == "restore":
        return stopped["realm"]
    try:
        left = unfinished(RootDir(host_paths.identity_root(paths), "backups"))
    except (OSError, RootDirError) as e:
        raise StateError(f"can't tell whether a restore is unfinished: {e}") from e
    waiting = [n for n in sorted(left) if n in every and every[n]["state"] == "ready"]
    if not waiting:
        return None
    served = _served(client or _default_client())
    return next((n for n in waiting if n not in served), None)


def _default_client() -> AdminClient:
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _served(client: AdminClient) -> set[str]:
    """The realms the service reports as ready; none when it doesn't answer (no gate works then)."""
    try:
        return {r["realm"] for r in client.call("health", {})["realms"] if r["state"] == "ready"}
    except IdentityRefusal:
        return set()


def run(paths) -> list[str]:
    """The lines to print on a pass. Raises HelperError on a failure, after
    the failure is recorded (identity deploys then stay stopped)."""
    try:
        waiting = waiting_restore(paths)
    except StateError as e:
        raise HelperError(EXIT_REFUSED, f"The gate probe did not run: {e}. The last result stands.",
                          f"Fix that file, then run {gate_probe.probe_command(paths)}.") from e
    if waiting is not None:
        raise HelperError(EXIT_REFUSED, f"The gate probe did not run: a restore of realm {waiting} is not "
                          f"finished, so its gates can't answer yet. The last result stands.",
                          f"Finish the restore (boxmunge health names the command), then run "
                          f"{gate_probe.probe_command(paths)}.")
    try:
        image = gate_probe.running_image(paths)
        problems = gate_probe.run_live(paths)
    except StateError as e:
        raise HelperError(EXIT_REFUSED, f"The gate probe cannot run: {e}. Nothing was recorded, so "
                          f"identity deploys stay stopped.",
                          "Restore Caddy to an approved digest (boxmunge health names how), then run "
                          "the probe again.") from e
    if problems:
        detail = " ".join(problems[:3]) + (f" ({len(problems) - 3} more)" if len(problems) > 3 else "")
        from boxmunge.supply_chain.caddy_revert import COMMAND as REVERT
        raise HelperError(EXIT_REFUSED, f"The gate probe failed on Caddy {image}, so identity deploys "
                          f"stay stopped: {detail}",
                          f"If Caddy moved to this digest recently, put the previous one back: {REVERT}. "
                          f"Otherwise fix what it names, then run {gate_probe.probe_command(paths)} again.")
    return [f"Gate probe passed on Caddy {image}; identity deploys may go ahead."]
