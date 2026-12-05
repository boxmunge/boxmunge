# SPDX-License-Identifier: Apache-2.0
"""boxmunge docker-patch — patch Docker Engine, containerd/runc and the CLI
plugins in the maintenance window (boxmunge.docker_patch), or show their state."""
from __future__ import annotations

import os
import sys

from boxmunge.commands.argv import parse_args
from boxmunge.config import ConfigError, load_config
from boxmunge.docker_packages import PackageQueryError, plan, query
from boxmunge.host_patching import RISK, docker_patching
from boxmunge.paths import BoxPaths


def _status(paths: BoxPaths) -> int:
    from boxmunge.docker_patch_record import read_record
    setting = docker_patching(load_config(paths, reads=("host_patching",)))
    if setting.manual:
        print(f"Docker patching: manual (held by host_patching.docker). WARNING: {RISK}")
    else:
        print(f"Docker patching: in the window {setting.window} (local time), nightly")
    try:
        found = plan(query())
    except PackageQueryError as e:
        print(f"Pending: unknown ({e})")
    else:
        pending = ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(found.changes.items()))
        print(f"Pending: {pending or 'none'}")
        for name, version in sorted(found.new_majors.items()):
            print(f"New major (not patched automatically): {name} {version}")
    record = read_record(paths)
    if record:
        print(f"Last run: {record.get('at')}: {record.get('result')}: {record.get('detail')}")
    return 0


def cmd_docker_patch(args: list[str]) -> None:
    parsed = parse_args("docker-patch", args, flags={"--now", "--status"})
    paths = BoxPaths()
    if parsed.has("--now") and parsed.has("--status"):
        print("ERROR: --now and --status are two different runs; give one", file=sys.stderr)
        sys.exit(2)
    try:
        if parsed.has("--status"):
            sys.exit(_status(paths))
        if os.geteuid() != 0:
            print("ERROR: docker-patch installs packages: run it as root "
                  "(sudo boxmunge-server docker-patch)", file=sys.stderr)
            sys.exit(1)
        from boxmunge import docker_patch
        sys.exit(docker_patch.run_now(paths) if parsed.has("--now")
                 else docker_patch.run_scheduled(paths))
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
