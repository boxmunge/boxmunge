# SPDX-License-Identifier: Apache-2.0
"""Capabilities the local preview can provide without installed box services."""
import json
from urllib.parse import urlsplit


def preview_route(handler):
    if getattr(handler.server, "production", False):
        return False
    parsed = urlsplit(handler.path)
    if parsed.path == "/api/themes":
        if parsed.query:
            raise ValueError("Themes takes no query fields.")
        source = json.loads((handler.server.assets / "themes.json").read_text())
        themes = [{"id": identity, "name": identity.capitalize(), "builtin": True}
                  for identity in source["themes"]]
        handler._json(200, {"ok": True, "data": {"themes": themes}})
        return True
    if parsed.path == "/api/ui":
        if parsed.query:
            raise ValueError("UI configuration takes no query fields.")
        if not getattr(handler.server, "fixture_controls", False):
            # Controls reads this envelope's message and disables actions.
            handler._json(200, {"ok": False, "error": {"code": "unavailable", "message":
                "Actions are not available in this observe-only preview. Enable --dev-controls "
                "on apid and --controls on the preview to try synthetic app actions."}})
            return True
    return False
