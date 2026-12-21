# SPDX-License-Identifier: Apache-2.0
"""What a project contributes to its realm: clients, gate routes and roles."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.identity.model import BRAND_IMAGE_MAX_BYTES, IdentitySpec


def gate_route_id(service: str, path: str) -> str:
    """The contract route id of a gated route (`/gate/check?route=<id>`).

    The single definition: Caddy generation and provisioning both call this.
    Stable across deploys, unique per (service, path), and inside the contract
    pattern `^[a-z0-9][a-z0-9._-]{0,63}$`.
    """
    digest = hashlib.sha256(f"{service}\0{path}".encode("utf-8")).hexdigest()
    return "g-" + digest[:20]


class BrandImageError(ValueError):
    """A brand image can't be read safely from the release bundle."""


def _image_sha256(bundle_dir: Path, rel: str) -> str:
    """The image's sha256, read without following links and capped at 64 KiB."""
    try:
        data = read_bytes_nofollow(bundle_dir / rel, limit=BRAND_IMAGE_MAX_BYTES)
    except OSError as exc:
        raise BrandImageError(
            f"identity.brand image {rel} can't be read from the release ({exc}). It must be a regular "
            f"file inside the bundle, not a link, and at most {BRAND_IMAGE_MAX_BYTES} bytes.") from exc
    if not data:
        raise BrandImageError(f"identity.brand image {rel} is empty. Use a PNG, JPEG, WebP or SVG file.")
    return hashlib.sha256(data).hexdigest()


def block_for(manifest: dict, spec: IdentitySpec, bundle_dir: Path) -> dict:
    """The project's identity block: everything provisioning needs, as JSON.

    Built by root from a root-held release (manifest plus bundle), never from
    deploy-supplied values. Brand images are read here to name them by sha256.
    """
    hosts = list(manifest["hosts"])
    images = {p: _image_sha256(bundle_dir, p) for p in (spec.brand.image_paths() if spec.brand else ())}
    brand = spec.brand.to_contract(images) if spec.brand else None
    return {
        "auth_host": spec.auth_host, "realm": spec.realm, "realm_explicit": spec.realm_explicit,
        "roles": sorted(spec.roles), "hosts": hosts,
        "brand": brand,
        "brand_digest": spec.brand.canonical_digest(images) if spec.brand else None,
        "brand_images": {sha: path for path, sha in images.items()},
        "oidc": None if spec.oidc is None else {
            "service": spec.oidc.service, "callback_paths": list(spec.oidc.callback_paths),
            "post_logout_paths": list(spec.oidc.post_logout_paths)},
        "gated": [{"service": g.service, "path": g.path, "route_id": gate_route_id(g.service, g.path),
                   "roles": sorted(g.roles)} for g in spec.gated],
    }


def block_digest(block: dict | None) -> str | None:
    if block is None:
        return None
    blob = json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def client_label(project: str, staging: bool) -> str:
    return f"{project}-staging" if staging else project


def project_of_label(label: str) -> str:
    return label[: -len("-staging")] if label.endswith("-staging") else label


def site_hosts(block: dict, staging: bool) -> list[str]:
    return [f"staging.{h}" for h in block["hosts"]] if staging else list(block["hosts"])


def client_entry(project: str, block: dict, staging: bool) -> dict:
    """The contract `spec.clients[]` entry for this project (production or staging)."""
    hosts = site_hosts(block, staging)
    oidc = block["oidc"]
    redirect = [f"https://{h}{p}" for h in hosts for p in oidc["callback_paths"]] if oidc else []
    logout = [f"https://{h}{p}" for h in hosts for p in oidc["post_logout_paths"]] if oidc else []
    return {"label": client_label(project, staging), "redirect_uris": redirect,
            "post_logout_redirect_uris": logout, "allowed_roles": list(block["roles"]),
            "gate_routes": [{"host": h, "route_id": g["route_id"], "roles": list(g["roles"])}
                            for g in block["gated"] for h in hosts]}


def host_problem(project: str, block: dict, entry: dict) -> str | None:
    """Root's check: every client host is one of this project's hosts or their staging. forms."""
    allowed = set(block["hosts"]) | {f"staging.{h}" for h in block["hosts"]}
    named = [urlsplit(u).hostname for u in entry["redirect_uris"] + entry["post_logout_redirect_uris"]]
    named += [r["host"] for r in entry["gate_routes"]]
    for host in named:
        if host not in allowed:
            return (f"{project}'s identity client names host {host}, which is not one of its hosts "
                    f"or their staging. forms. Nothing was changed. Add the host to hosts, or remove it.")
    return None


def display_name(brand: dict | None, realm: str) -> str:
    """The realm's contract display_name: the agreed brand's tab_title, else the slug."""
    for slots in ((brand or {}).get("text") or {}).values():
        if slots.get("tab_title"):
            return slots["tab_title"]
    return realm


def committed_blocks(entry: dict) -> dict[str, dict]:
    return {p: m["deployed"] for p, m in entry["members"].items() if m["deployed"] is not None}


def realm_brand(entry: dict, extra: dict | None = None) -> tuple[dict | None, str | None]:
    """(brand, digest) the realm's members agree on; deployed and pending blocks count."""
    blocks = [b for m in entry["members"].values() for b in (m["deployed"], m["pending"]) if b]
    if extra:
        blocks.append(extra)
    for b in blocks:
        if b["brand"] is not None:
            return b["brand"], b["brand_digest"]
    return None, None


def brand_disagreement(entry: dict, project: str, block: dict) -> str | None:
    if block["brand_digest"] is None:
        return None
    for other, m in sorted(entry["members"].items()):
        for b in (m["deployed"], m["pending"]):
            if other != project and b and b["brand_digest"] not in (None, block["brand_digest"]):
                return (f"identity.brand of {project} differs from {other}'s in realm {block['realm']}. "
                        f"A realm has one brand: make both identical (images are compared by content), "
                        f"or omit brand in one of them to keep the realm's current brand.")
    return None
