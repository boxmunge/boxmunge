# SPDX-License-Identifier: Apache-2.0
"""Capabilities the local preview can provide without installed box services."""
import json
from urllib.parse import urlsplit


def preview_route(handler):
    if getattr(handler.server, "production", False):
        return False
    parsed = urlsplit(handler.path)
    if parsed.path == "/api/session" and not parsed.query:
        if not getattr(handler.server, "fixture_controls", False):
            handler._json(200, {"ok": True, "data": {"preview": True}})
            return True
        status, body = handler._request_api("GET", "/v1/ui", lane="read")
        data = body.get("data", {})
        if status == 200 and body.get("ok") and data.get("fixture") and not data.get("strict_proofs"):
            handler._json(200, {"ok": True, "data": {"test_mode": True, "role": "Test operator"}})
            return True
        # Strict previews and installed dashboards consume the gate's proof.
        return False
    if parsed.path == "/api/appearance":
        if parsed.query:
            raise ValueError("Appearance takes no query fields.")
        status, body = handler._request_api("GET", "/v1/appearance", lane="read")
        if not body.get("ok"):
            body = {"ok": False, "error": {"code": "unavailable", "message":
                "Cannot read preview appearance. Create a fresh fixture with --make-fixture, "
                "then restart apid and the preview."}}
        handler._json(status, body)
        return True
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
