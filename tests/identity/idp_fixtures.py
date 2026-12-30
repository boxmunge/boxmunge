# SPDX-License-Identifier: Apache-2.0
"""Shared request builders for tests against the fake identity service."""
from __future__ import annotations

import struct
import zlib


def _png() -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff")) + chunk(b"IEND", b""))


PNG = _png()
SVG = b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'

COLORS = {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
          "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"}


def apply_args(expected: int, with_brand: bool = True, logo: str | None = None,
               roles=("admin", "member", "editor"), retire=(), realm="shop", mint=True) -> dict:
    spec = {"auth_host": "auth.example.com", "display_name": realm, "roles": list(roles),
            "clients": [{"label": realm,
                         "redirect_uris": [f"https://{realm}.example.com/auth/callback"],
                         "post_logout_redirect_uris": [f"https://{realm}.example.com/"],
                         "allowed_roles": ["admin", "member"],
                         "gate_routes": [{"host": f"{realm}.example.com", "route_id": "web-admin",
                                          "roles": ["admin"]}]}]}
    if retire:
        spec["retire_roles"] = list(retire)
    if with_brand or logo:
        spec["brand"] = {"colors": dict(COLORS), "text": {"en": {"tab_title": "Shop"}}}
        if logo:
            spec["brand"]["logo"] = {"sha256": logo, "alt": "Shop"}
    args = {"realm": realm, "expected_revision": expected, "spec": spec}
    if mint:
        args["mint_for"] = realm
    return args
