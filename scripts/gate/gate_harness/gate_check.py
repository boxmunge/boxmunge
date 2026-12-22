"""gate-check: run the box checks on a rehearsal VM, as root."""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Registration order is the table's order.
from gate_harness import checks_upgrade, checks_health, checks_host, checks_probe  # noqa: F401
from gate_harness.core import BOX, PROFILES, Ctx, exit_code, format_table, list_checks, run_checks, write_summary

ACTING_FLAGS = ("probe-client-ip",)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gate-check", description=__doc__)
    p.add_argument("--expect-version", help="the release the box should now run, e.g. 0.13.6-rc.2")
    p.add_argument("--profile", choices=PROFILES, default="upgrade")
    p.add_argument("--evidence-dir", help="default: /root/gate-evidence/<version>-<UTC time>")
    p.add_argument("--transcript", help="a file on the box holding the upgrade or install output")
    p.add_argument("--exit-code", type=int, help="the upgrade or install command's exit status")
    p.add_argument("--since", help="UTC start for TRACEBACK, YYYY-MM-DDTHH:MM:SS (default: the upgrade's apply)")
    p.add_argument("--require-probation-ended", action="store_true")
    p.add_argument("--expect-rebaseline", action="store_true",
                   help="the upgrade must have run the AIDE rebaseline (a leg built to prove its re-arm)")
    p.add_argument("--no-http3", action="store_true", help="the box sets http3: {enabled: false}")
    p.add_argument("--source-starter", action="store_true", help="the dashboard is a source build, not ghcr")
    p.add_argument("--probe-client-ip", action="store_true", help="run CLIENT-IP (makes a netns, removes it)")
    p.add_argument("--probe-host", help="the site CLIENT-IP requests (default: the first in caddy/sites)")
    p.add_argument("--only", nargs="+", metavar="ID")
    p.add_argument("--skip", nargs="+", metavar="ID")
    p.add_argument("--list", action="store_true", help="list the checks and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    opts = parser().parse_args(argv)
    if opts.list:
        print(list_checks(BOX))
        return 0
    if not opts.expect_version:
        parser().error("--expect-version is required")
    if os.geteuid() != 0:
        print("gate-check: run it as root (sudo)", file=sys.stderr)
        return 2
    flags = {f for f in ACTING_FLAGS if getattr(opts, f.replace("-", "_"))}
    planned = BOX.plan(opts.profile, flags, opts.only, opts.skip)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence = Path(opts.evidence_dir or f"/root/gate-evidence/{opts.expect_version}-{stamp}")
    evidence.mkdir(parents=True, exist_ok=False)
    rows = run_checks(planned, Ctx(opts), evidence)
    print(format_table(rows))
    print(f"Evidence: {evidence}")
    write_summary(evidence, rows, {"tool": "gate-check", "expect_version": opts.expect_version,
                                   "profile": opts.profile, "at": stamp, "flags": sorted(flags)})
    return exit_code(rows)
