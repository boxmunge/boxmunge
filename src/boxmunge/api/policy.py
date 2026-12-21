# SPDX-License-Identifier: Apache-2.0
"""Deny-by-default policy projection for a plugin's release plan.

Inputs are the full effective Compose model, EVERY source document before
Compose normalization, the manifest, and host-hook/Caddy content hashes.
Never derive this from the generated overlay alone. Unknown keys are policy.
"""
from __future__ import annotations

import hashlib
from copy import deepcopy
from typing import Any

from boxmunge.api.admission import canonical

# Only these leaves are code/config rather than isolation. Do not exclude
# build or deploy as a subtree. Resource limits remain governed here (a
# deliberately stricter choice than the spec's within-project-limits rule).
_CODE = frozenset({"image", "command", "entrypoint", "environment", "env_file", "labels",
                   "healthcheck", "depends_on", "restart", "working_dir", "expose",
                   "stop_signal", "stop_grace_period"})
_BUILD_CODE = frozenset({"context", "dockerfile", "args", "target", "labels"})


def _service(service: dict[str, Any]) -> dict[str, Any]:
    result = {key: deepcopy(value) for key, value in service.items() if key not in _CODE}
    build = result.get("build")
    if isinstance(build, str):
        result.pop("build")  # shorthand context
    elif isinstance(build, dict):
        remaining = {key: value for key, value in build.items() if key not in _BUILD_CODE}
        if remaining:
            result["build"] = remaining
        else:
            result.pop("build")
    return result


def compose_policy(model: dict[str, Any]) -> dict[str, Any]:
    result = {key: deepcopy(value) for key, value in model.items()
              if key not in ("services", "name")}
    services = model.get("services")
    if not isinstance(services, dict) or not services:
        raise ValueError("Policy requires the complete Compose services mapping.")
    if any(not isinstance(service, dict) for service in services.values()):
        raise ValueError("Policy requires a mapping for every Compose service.")
    result["services"] = {name: _service(service) for name, service in services.items()}
    return result


def projection(manifest: dict[str, Any], effective: dict[str, Any],
               sources: list[dict[str, Any]], *, hooks: dict[str, str],
               caddy: str) -> dict[str, Any]:
    if not sources:
        raise ValueError("Policy requires every raw Compose source, including build settings.")
    # ref selects code. Every other manifest field, unknown ones included,
    # stays governed: services.security, admin, source/trust, routes, limits.
    declared = {key: deepcopy(value) for key, value in manifest.items() if key != "ref"}
    result = {"manifest": declared, "effective": compose_policy(effective),
              "sources": [compose_policy(source) for source in sources],
              "hooks": dict(hooks), "caddy": caddy}
    gates = _gates(manifest)
    if gates is not None:  # only with identity:, so other fingerprints are unchanged
        result["gates"] = gates
    return result


def _gates(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """Each gated route by `<service> <path>`: its roles and gate route id,
    so the exposure diff names a gate that appears, changes or goes."""
    from boxmunge.identity.caddy_gate import route_id, spec_of
    spec = spec_of(manifest)
    if spec is None:
        return None
    return {f"{g.service} {g.path}": {"roles": sorted(g.roles), "route_id": route_id(g.service, g.path)}
            for g in spec.gated}


def fingerprint(policy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(policy).encode()).hexdigest()


def differences(before: Any, after: Any, path: str = "policy") -> list[str]:
    """Names only, never values (a policy leaf can contain a secret)."""
    if isinstance(before, dict) and isinstance(after, dict):
        result = []
        for key in sorted(set(before) | set(after)):
            if key not in before or key not in after:
                result.append(f"{path}.{key}")
            else:
                result.extend(differences(before[key], after[key], f"{path}.{key}"))
        return result
    return [] if before == after else [path]
