# SPDX-License-Identifier: Apache-2.0
"""Generate the entire plugin Compose model; never merge publisher mounts."""
import re

from boxmunge.paths import validate_project_name
from boxmunge.supply_chain.refs import parse_image_ref

# Caddy reaches the gate and each plugin UI only on these internal networks.
# No project can join or name them (compose_isolation refuses foreign
# networks), unlike the shared boxmunge-proxy network.
GATE_NETWORK = "boxmunge-gate-ingress"

# The one Compose service of every plugin project: generate() writes no
# other, whatever the publisher's manifest says, and the project manifest
# plugin_backend publishes names only it.
PLUGIN_SERVICE = "ui"


def ingress_network(name: str) -> str:
    """The internal network Caddy shares with plugin `name`'s UI alone."""
    # No paths: this is the plugin's own name, which install never grandfathers.
    validate_project_name(name)
    return f"boxmunge-plugin-{name}-ingress"


def generate(name: str, image: str, uid: int, host_uid: int, *, host=None, data_volume=None) -> dict:
    # No paths: this is the plugin's own name, which install never grandfathers.
    validate_project_name(name)
    local_image = bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image))
    pinned = local_image
    if not pinned:
        pinned = bool(parse_image_ref(image).digest)
    if not pinned or not 62000 <= uid < 62128 or type(host_uid) is not int or host_uid < uid:
        raise ValueError("Plugin needs a pinned image and its allocated container and host UID.")
    environment = {"BOXMUNGE_API_SOCKET": "/run/boxmunge/api.sock"}
    if host is not None:
        from boxmunge.ui_config import validate_host
        validate_host(host)
        environment["BOXMUNGE_UI_HOST"] = host
    network = ingress_network(name)
    return {"services": {PLUGIN_SERVICE: {
        "image": image, "pull_policy": "never", "container_name": f"boxmunge-plugin-{name}",
        "user": f"{uid}:{uid}", "read_only": True, "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"], "pids_limit": 64,
        "mem_limit": "256m", "cpus": 0.5, "restart": "unless-stopped",
        "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=16m"],
        "environment": environment,
        "volumes": [{"type": "bind", "source": f"/run/boxmunge/plugins/{host_uid}",
                     "target": "/run/boxmunge", "read_only": True},
                    *([{"type": "volume", "source": "data", "target": "/data", "read_only": False, **({"volume": {"nocopy": True}} if local_image else {})}] if data_volume else [])],
        "networks": {"ingress": {"aliases": [f"boxmunge-plugin-{name}"]}},
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
    }}, **({"volumes": {"data": {"external": True, "name": data_volume}}} if data_volume else {}),
        "networks": {"ingress": {"name": network, "internal": True}}}
