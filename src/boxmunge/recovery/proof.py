# SPDX-License-Identifier: Apache-2.0
"""Proof that a rehearsal's Compose file shares nothing with a live project
and has no way out, read from the model Docker Compose itself resolves,
before anything is started.

It is a list of what may be there; anything else is a problem. A service
key, a mount type or a network setting this file does not name therefore
stops the rehearsal instead of being let through. isolate.py writes the file
from the same names, and the last check compares every resource with
production's and staging's, as a stage is compared (staging_isolation).
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from boxmunge.recovery.cleanup import LABEL
from boxmunge.staging_isolation import Identities, identities, overlaps

# Settings that act inside the container, carried over from production's model.
CARRIED = frozenset({
    "image", "command", "entrypoint", "environment", "working_dir", "user", "group_add",
    "healthcheck", "read_only", "cap_add", "cap_drop", "security_opt", "init", "tmpfs",
    "stop_signal", "stop_grace_period", "shm_size", "ulimits", "hostname", "runtime",
    "mem_limit", "mem_reservation", "memswap_limit", "cpus", "cpu_count", "cpu_percent",
    "cpu_quota", "cpu_period", "pids_limit", "platform", "tty", "stdin_open", "sysctls",
})
# Written by isolate.py, each checked below.
WRITTEN = frozenset({
    "depends_on", "deploy", "networks", "network_mode", "volumes", "configs", "secrets",
    "env_file", "labels", "restart", "logging", "cpu_shares", "oom_score_adj",
})
NETWORK = {
    "driver": "bridge",
    "internal": True,
    "enable_ipv6": False,
    # No address of the host on the network either (Engine 28, which a run
    # checks for: an older one ignores this setting).
    "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
}
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
LOGGING = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "1"}}


def problems(model: Mapping[str, Any], compose_project: str, run_label: str, run_dir: Path,
             live: list[tuple[str, Identities]]) -> list[str]:
    """Everything in `model` that is not proven separate, described."""
    found = list(_top(model, compose_project, run_label, run_dir))
    services = model.get("services") or {}
    if not services:
        found.append("it has no services")
    for name, svc in services.items():
        found += [f"service {name}: {what}" for what in _service(svc, model, run_label, run_dir)]
    mine = identities(dict(model), compose_project, run_dir)
    for environment, ids in live:
        # The copy runs the images production built, and builds none itself.
        ids = replace(ids, built=set())
        found += [f"shared with {environment}: {what}" for what in overlaps(ids, mine)]
    return found


def _top(model: Mapping[str, Any], compose_project: str, run_label: str,
         run_dir: Path) -> Iterator[str]:
    if model.get("name") != compose_project:
        yield f"its Compose project is {model.get('name')!r}, not {compose_project!r}"
    for key in model:
        if key not in ("name", "services", "networks", "volumes", "configs", "secrets"):
            yield f"it has a top-level {key!r}"
    for key, net in (model.get("networks") or {}).items():
        if {k: v for k, v in net.items() if k not in ("name", "ipam", "labels")} != NETWORK \
                or net.get("ipam"):
            yield f"network {key} is not a plain internal one"
        yield from _named("network", key, net, compose_project, run_label)
    for key, vol in (model.get("volumes") or {}).items():
        if set(vol) - {"name", "labels"}:
            yield f"volume {key} is not a plain local one"
        yield from _named("volume", key, vol, compose_project, run_label)
    for section in ("configs", "secrets"):
        for key, item in (model.get(section) or {}).items():
            if set(item) - {"name", "file", "content"}:
                yield f"{section[:-1]} {key} is not a file or text of its own"
            elif "file" in item and not _within(item["file"], run_dir):
                yield f"{section[:-1]} {key} is the live file {item['file']}"


def _named(kind: str, key: str, item: Mapping[str, Any], compose_project: str,
           run_label: str) -> Iterator[str]:
    if item.get("name") != f"{compose_project}_{key}":
        yield f"{kind} {key} is named {item.get('name')!r}"
    if (item.get("labels") or {}).get(LABEL) != run_label:
        yield f"{kind} {key} does not carry the run's label"


def _within(path: object, run_dir: Path) -> bool:
    return isinstance(path, str) and Path(path).is_relative_to(run_dir) \
        and ".." not in Path(path).parts


def _service(svc: Mapping[str, Any], model: Mapping[str, Any], run_label: str,
             run_dir: Path) -> Iterator[str]:
    for key in sorted(set(svc) - CARRIED - WRITTEN):
        yield f"{key} is set"
    if not _IMAGE_ID.fullmatch(svc.get("image") or ""):   # a tag can be moved
        yield f"its image is {svc.get('image')!r}, not an image ID"
    if (svc.get("labels") or {}).get(LABEL) != run_label:
        yield "it does not carry the run's label"
    if svc.get("restart") != "no":
        yield "it would be restarted"
    if svc.get("logging") != LOGGING:
        yield "its log could go elsewhere"
    deploy = {k: v for k, v in (svc.get("deploy") or {}).items() if v}
    if set(deploy) - {"resources"} or set(deploy.get("resources") or {}) - {"limits"}:
        yield "its deploy settings are more than limits"
    nets = set(svc.get("networks") or {})
    if "network_mode" in svc:
        if svc["network_mode"] != "none" or nets:
            yield f"network_mode is {svc['network_mode']!r}"
    elif not nets:
        yield "it is on no network of the rehearsal's"   # Compose would give it a default one
    for net in sorted(nets - set(model.get("networks") or {})):
        yield f"it joins {net}, which is not the rehearsal's"
    for entry in svc.get("env_file") or []:
        path = entry.get("path") if isinstance(entry, dict) else entry
        if not _within(path, run_dir):
            yield f"it reads the live file {path}"
    for mount in svc.get("volumes") or []:
        yield from _mount(mount, model, run_dir)


def _mount(mount: Mapping[str, Any], model: Mapping[str, Any], run_dir: Path) -> Iterator[str]:
    kind, source, target = mount.get("type"), mount.get("source"), mount.get("target")
    if kind == "tmpfs" or kind == "volume" and not source:
        return
    if kind == "volume":
        if source not in (model.get("volumes") or {}):
            yield f"{target} is the volume {source}, which is not the rehearsal's"
    elif kind == "bind":
        if not _within(source, run_dir):
            yield f"{target} is the live path {source}"
        elif not mount.get("read_only"):
            yield f"{target} is a writable host path"
    else:
        yield f"{target} is mounted from {kind!r}"
