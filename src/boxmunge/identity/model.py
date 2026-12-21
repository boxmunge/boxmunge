# SPDX-License-Identifier: Apache-2.0
"""The parsed form of a project's `identity:` block, and the gate's wire contract.

Pure data: nothing here reads a file or the network. `identity.manifest` builds
these values from a manifest; the proxy, provisioning and action layers consume
them. The constants at the foot fix what the generated Caddy gate emits.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field

# Palette keys, in the order the contract lists them (each is `#rrggbb`, lowercase).
BRAND_COLOR_KEYS = ("accent", "accent_text", "background", "surface", "text", "muted_text")
BRAND_FONTS = ("system-sans", "system-serif", "system-rounded", "system-mono")
BRAND_RADII = ("none", "small", "medium", "large")
# Page-text slots and their maximum lengths (characters, after NFC normalisation).
BRAND_TEXT_LIMITS = {
    "tab_title": 60, "sign_in_heading": 80, "sign_in_intro": 280,
    "invite_heading": 80, "invite_intro": 280, "signed_out_message": 280,
}
BRAND_IMAGE_MAX_BYTES = 64 * 1024


@dataclass(frozen=True)
class BrandImage:
    """A brand image named by its path inside the project bundle."""
    path: str
    alt: str | None = None  # the logo only


@dataclass(frozen=True)
class BrandSpec:
    """A realm's look as a manifest declares it (every member optional).

    `text` maps one language tag to its slots. Image files are not read here:
    `to_contract` takes the sha256 of each, computed by the caller.
    """
    colors: Mapping[str, str] | None = None
    colors_dark: Mapping[str, str] | None = None
    font: str | None = None
    radius: str | None = None
    logo: BrandImage | None = None
    favicon: BrandImage | None = None
    text: Mapping[str, Mapping[str, str]] | None = None

    def image_paths(self) -> tuple[str, ...]:
        return tuple(img.path for img in (self.logo, self.favicon) if img is not None)

    def to_contract(self, sha256_by_path: Mapping[str, str]) -> dict:
        """The `spec.brand` object for `realm.apply`, images named by sha256."""
        out: dict = {}
        for key in ("colors", "colors_dark", "font", "radius"):
            value = getattr(self, key)
            if value is not None:
                out[key] = dict(value) if isinstance(value, Mapping) else value
        if self.logo is not None:
            out["logo"] = {"sha256": sha256_by_path[self.logo.path],
                           **({"alt": self.logo.alt} if self.logo.alt else {})}
        if self.favicon is not None:
            out["favicon"] = {"sha256": sha256_by_path[self.favicon.path]}
        if self.text is not None:
            out["text"] = {lang: dict(slots) for lang, slots in self.text.items()}
        return out

    def canonical_digest(self, sha256_by_path: Mapping[str, str]) -> str:
        """Hex sha256 of the canonical brand JSON. Members of a realm that declare
        a brand must agree on this, with each image counted by its content hash."""
        blob = json.dumps(self.to_contract(sha256_by_path), sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class OidcSpec:
    service: str
    callback_paths: tuple[str, ...]
    post_logout_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class GatedRoute:
    """A route only realm members may reach. Empty `roles` means any member."""
    path: str
    service: str
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class IdentitySpec:
    """A project's `identity:` block, validated.

    `realm_explicit` is False when `realm` defaulted to the project name: such a
    project may only create its realm, never join an existing one.
    """
    auth_host: str
    realm: str
    realm_explicit: bool
    roles: tuple[str, ...] = ()
    brand: BrandSpec | None = None
    oidc: OidcSpec | None = None
    gated: tuple[GatedRoute, ...] = field(default_factory=tuple)


# The gate contract the generated Caddy site emits (and the tests pin).
# On a gated host, before `forward_auth`, strip these client-sent request headers
# (the proxy sets its own); the prefix is stripped by name prefix as well.
GATE_STRIP_HEADERS = ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Host",
                      "X-Forwarded-Uri", "X-Forwarded-Method")
GATE_STRIP_HEADER_PREFIXES = ("X-Boxmunge-",)
# Cookies that belong to the gate. They are removed from the `Cookie` header in
# the app's `header_up` (other cookies kept), and never forwarded to the app.
GATE_COOKIE = "__Host-bm-gate"
GATE_TXN_COOKIE = "__Host-bm-gate-txn"
GATE_COOKIES = (GATE_COOKIE, GATE_TXN_COOKIE)
# Route paths under this prefix belong to boxmunge and cannot be declared.
RESERVED_ROUTE_PREFIX = "/__boxmunge"
