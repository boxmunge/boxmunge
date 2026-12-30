# SPDX-License-Identifier: Apache-2.0
"""Does a manifest use identity? One reading for every caller (the deploy
path, the probation check and the downgrade refusal). Plain dicts in, no
imports: it must hold for any manifest shape, including ones the loader
would refuse."""
from __future__ import annotations

from typing import Any


def gated_routes(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    """(service, path) of every route with a `gate:`. Services or routes that
    are missing, null or not the expected type hold no gated route."""
    found = []
    services = manifest.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        routes = svc.get("routes") if isinstance(svc, dict) else None
        for route in routes if isinstance(routes, list) else ():
            if isinstance(route, dict) and "gate" in route:
                found.append((str(name), str(route.get("path"))))
    return found


def uses_identity(manifest: Any) -> bool:
    """An `identity:` block or a route `gate:`."""
    return isinstance(manifest, dict) and ("identity" in manifest or bool(gated_routes(manifest)))
