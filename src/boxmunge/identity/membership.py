# SPDX-License-Identifier: Apache-2.0
"""What a project contributes to its realm: clients, gate routes and roles."""
from __future__ import annotations

import hashlib


def gate_route_id(service: str, path: str) -> str:
    """The contract route id of a gated route (`/gate/check?route=<id>`).

    The single definition: Caddy generation and provisioning both call this.
    Stable across deploys, unique per (service, path), and inside the contract
    pattern `^[a-z0-9][a-z0-9._-]{0,63}$`.
    """
    digest = hashlib.sha256(f"{service}\0{path}".encode("utf-8")).hexdigest()
    return "g-" + digest[:20]
