# SPDX-License-Identifier: Apache-2.0
"""The root helper's `probe` verb: probe the Caddy that runs and record it.

This is what writes config/gate-probe.json for the running digest, which
identity deploys need before they go ahead (gate_probe.deploy_blocked). The
owner runs it as gate_probe.probe_command names; P3's after-start runs
(install's seed, identity first enabled on a live digest) and P6's daily run
call `run` (or gate_probe.run_live) too. Root only: the throwaway Caddy's
client enters the container's network namespace.

A realm whose restore is not finished is left out of the live checks. A run
that left one out is never a pass: it records nothing unless a check failed.
"""
from __future__ import annotations

from typing import NamedTuple

from boxmunge.identity import gate_probe, host_paths, maintenance, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.finalise_record import unfinished
from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
from boxmunge.identity.root_dir import RootDir, RootDirError
from boxmunge.state import StateError


class Waiting(NamedTuple):
    """What unfinished realm restores keep the live checks from asking."""
    restores: list[str]    # the realms whose restore is not finished
    left_out: list[str]    # the realms whose gates can't answer meanwhile; every one while the service is down
    every: bool            # no realm is left to ask

    def why(self) -> str:
        if len(self.restores) == 1:
            return f"a restore of realm {self.restores[0]} is not finished"
        return f"restores of realms {', '.join(self.restores)} are not finished"

    def beside(self) -> str:
        """What a failure message adds: the realms it says nothing about."""
        return f" (Not asked: the gates of {', '.join(self.left_out)}, as {self.why()}.)" if self.left_out else ""


def waiting_restores(paths, client: AdminClient | None = None) -> Waiting:
    """The gates of a realm whose restore is not finished answer with a maintenance page: that says
    nothing about Caddy, and a failure recorded for it would outlast the restore by a day. A realm
    the identity service serves doesn't wait, whatever its restore left behind (health names that).
    Raises StateError when a record can't be read."""
    stopped = maintenance.left_stopped(paths)
    try:
        every = (realms.load(paths) or realms.empty())["realms"]
    except (realms.RealmsFileError, OSError) as e:
        raise StateError(str(e)) from e
    ready = sorted(n for n, entry in every.items() if entry["state"] == "ready")
    if stopped is not None and stopped["by"] == "restore":      # it stopped the whole service
        return Waiting([stopped["realm"]], ready, True)
    try:
        left = unfinished(RootDir(host_paths.identity_root(paths), "backups"))
    except (OSError, RootDirError) as e:
        raise StateError(f"can't tell whether a restore is unfinished: {e}") from e
    waiting = [n for n in ready if n in left]
    if not waiting:
        return Waiting([], [], False)
    served = _served(client or _default_client())
    if served is None:
        return Waiting(waiting, ready, True)
    waiting = [n for n in waiting if n not in served]
    return Waiting(waiting, waiting, bool(waiting) and waiting == ready)


def _default_client() -> AdminClient:
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _served(client: AdminClient) -> set[str] | None:
    """The realms the service reports as ready; None when it doesn't answer (no gate works then)."""
    try:
        return {r["realm"] for r in client.call("health", {})["realms"] if r["state"] == "ready"}
    except IdentityRefusal:
        return None


def run(paths) -> list[str]:
    """The lines to print on a pass. Raises HelperError on a failure, after
    the failure is recorded (identity deploys then stay stopped)."""
    try:
        waiting = waiting_restores(paths)
    except StateError as e:
        raise HelperError(EXIT_REFUSED, f"The gate probe did not run: {e}. The last result stands.",
                          f"Fix that file, then run {gate_probe.probe_command(paths)}.") from e
    finish = f"Finish it (boxmunge health names the command), then run {gate_probe.probe_command(paths)}."
    if waiting.every:
        raise HelperError(EXIT_REFUSED, f"The gate probe did not run: {waiting.why()}, so no gate can answer yet. "
                          f"The last result stands.", finish)
    try:
        image = gate_probe.running_image(paths)
        problems = gate_probe.run_live(paths, waiting.left_out)
    except StateError as e:
        raise HelperError(EXIT_REFUSED, f"The gate probe cannot run: {e}. Nothing was recorded, so "
                          f"identity deploys stay stopped.",
                          "Restore Caddy to an approved digest (boxmunge health names how), then run "
                          "the probe again.") from e
    if problems:
        detail = " ".join(problems[:3]) + (f" ({len(problems) - 3} more)" if len(problems) > 3 else "")
        from boxmunge.supply_chain.caddy_revert import COMMAND as REVERT
        raise HelperError(EXIT_REFUSED, f"The gate probe failed on Caddy {image}, so identity deploys "
                          f"stay stopped: {detail}{waiting.beside()}",
                          f"If Caddy moved to this digest recently, put the previous one back: {REVERT}. "
                          f"Otherwise fix what it names, then run {gate_probe.probe_command(paths)} again.")
    if waiting.left_out:      # an error, so that whoever waits for a recorded result (ensure_probed) stops waiting
        raise HelperError(EXIT_REFUSED, f"The gate probe is not complete: {waiting.why()}, so the gates of "
                          f"{', '.join(waiting.left_out)} were left out. Every other check passed on Caddy {image}. "
                          f"Nothing was recorded: the last result stands.", finish)
    return [f"Gate probe passed on Caddy {image}; identity deploys may go ahead."]
