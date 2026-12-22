# SPDX-License-Identifier: Apache-2.0
"""boxmunge docker-patch — patch Docker Engine, containerd/runc and the CLI
plugins in the maintenance window (boxmunge.docker_patch), or show their state."""
from __future__ import annotations

import os
import subprocess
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


def _status_as_deploy(paths: BoxPaths) -> int:
    """deploy cannot read the patch record or boxmunge.yml: show root's
    docker-patching result from its five-minute health record."""
    from boxmunge.root_health import root_check
    from boxmunge.health_checks.docker_patching import NAME
    found = root_check(paths, NAME)
    if found is None:
        print(f"Docker patching: root's health record has no {NAME} result yet; "
              "root's health timer writes it every 5 minutes", file=sys.stderr)
        return 1
    print(f"Docker patching: {found.status.upper()}: {found.detail}")
    return 0


# Root's fixed entry for deploy (bootstrap/docker-patch.sh): exactly `now`.
HELPER = "boxmunge-docker-patch"


def _now_as_deploy(paths: BoxPaths) -> int:
    helper = paths.bin / HELPER
    if not os.path.lexists(helper):
        print(f"ERROR: this box has no Docker patch helper yet ({helper}); the upgrade to this "
              "release installs it. Run upgrade, then retry. Nothing was changed.", file=sys.stderr)
        return 1
    return subprocess.run(["sudo", "-n", str(helper), "now"], stdin=subprocess.DEVNULL,
                          check=False,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).returncode


def cmd_docker_patch(args: list[str]) -> None:
    parsed = parse_args("docker-patch", args, flags={"--now", "--status"})
    paths = BoxPaths()
    if parsed.has("--now") and parsed.has("--status"):
        print("ERROR: --now and --status are two different runs; give one", file=sys.stderr)
        sys.exit(2)
    try:
        if os.geteuid() != 0:
            if parsed.has("--status"):
                sys.exit(_status_as_deploy(paths))
            if parsed.has("--now"):
                sys.exit(_now_as_deploy(paths))
            print("ERROR: the scheduled Docker patch run is its timer's (as root); from the "
                  "deploy shell use docker-patch --now or --status", file=sys.stderr)
            sys.exit(1)
        if parsed.has("--status"):
            sys.exit(_status(paths))
        from boxmunge import docker_patch
        sys.exit(docker_patch.run_now(paths) if parsed.has("--now")
                 else docker_patch.run_scheduled(paths))
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
