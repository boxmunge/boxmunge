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

from boxmunge.identity import gate_probe
from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
from boxmunge.state import StateError


def run(paths) -> list[str]:
    """The lines to print on a pass. Raises HelperError on a failure, after
    the failure is recorded (identity deploys then stay stopped)."""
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
