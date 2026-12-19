# SPDX-License-Identifier: Apache-2.0
"""retention [--json]: where the box keeps visitor-linked logs, how each is
bounded, and how old its oldest line is. Read-only, root only (it reads
docker's and the journal's files): sudo boxmunge-server retention. Exit 0
for a successful read, 1 when the configuration cannot be read."""
from __future__ import annotations

import json
import sys

from boxmunge.commands.argv import parse_args
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_walk import running_as_root
from boxmunge.paths import BoxPaths

COMMAND = "retention"


def cmd_retention(args: list[str]) -> None:
    from boxmunge.retention.collect import collect_report
    from boxmunge.retention.render import render_text, to_json_doc
    parsed = parse_args(COMMAND, args, flags={"--json"})
    if not running_as_root():
        print(f"ERROR: {COMMAND} reads docker's and the journal's files as root. Whether the "
              f"bounds are in place needs no root: `health` shows it (retention-bounds and "
              f"retention-holds, from root's five-minute record). The full report: "
              f"sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        report = collect_report(paths, load_config(paths))
    except (ConfigError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(to_json_doc(report), indent=2) if parsed.has("--json")
          else render_text(report))
