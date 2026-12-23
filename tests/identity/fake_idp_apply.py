# SPDX-License-Identifier: Apache-2.0
"""`realm.apply` and `asset.put` for the fake identity service (contract v2 §6.5, §6.21-6.22).

Split from fake_idp.py for size. Every refusal raises `Refuse`, which the
dispatcher turns into a contract error envelope; a refused op changes nothing
because the realm is only replaced after every check passed.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field

from boxmunge.identity import contract_schema as cs

RESERVED_REALMS = {"platform", "boxmunge", "admin", "system"}
DEFAULT_SESSION = {"idle_seconds": 864000, "absolute_seconds": 2592000}
CLIENT_CAP, ROUTE_CAP, ROLE_CAP, ARGS_CAP, ASSET_CAP = 32, 256, 64, 262_144, 16
CLIENT_FIELDS = ("redirect_uris", "post_logout_redirect_uris", "allowed_roles", "gate_routes")
_PAIRS = (("text", "background"), ("text", "surface"), ("muted_text", "surface"), ("accent_text", "accent"))

# Brand limits read from the vendored schemas, not from boxmunge's own model (which is checked against them).
_COMMON = cs.load("common.json")["$defs"]
SCHEMA_TEXT_LIMITS = {slot: spec["maxLength"] for slot, spec in _COMMON["brand_text"]["properties"].items()}
SCHEMA_IMAGE_MAX_BYTES = int(re.search(r"At most ([\d,]+) bytes decoded",
                                       cs.load("asset.put.args.json")["properties"]["data"]["description"]
                                       ).group(1).replace(",", ""))


class Refuse(Exception):
    def __init__(self, code: str, field: str | None, message: str, fix: str):
        super().__init__(message)
        self.code, self.field, self.message, self.fix = code, field, message, fix


@dataclass
class Client:
    label: str
    client_id: str
    redirect_uris: list = field(default_factory=list)
    post_logout_redirect_uris: list = field(default_factory=list)
    allowed_roles: list = field(default_factory=list)
    gate_routes: list = field(default_factory=list)
    secret: str | None = None
    previous_secret: str | None = None
    previous_valid_until: str | None = None
    rotated_at: str | None = None


@dataclass
class Realm:
    slug: str
    realm_id: str
    auth_host: str
    display_name: str
    created_at: str
    session: dict = field(default_factory=lambda: dict(DEFAULT_SESSION))
    brand: dict = field(default_factory=dict)
    limits: dict = field(default_factory=dict)     # only the keys the owner gave
    roles: dict = field(default_factory=dict)      # name -> {"state", "disabled_at"}
    clients: dict = field(default_factory=dict)    # label -> Client
    revision: int = 0
    state: str = "ready"
    assets: dict = field(default_factory=dict)     # sha256 -> bytes
    users: list = field(default_factory=list)      # dicts, member.list shape plus "id"
    invites: list = field(default_factory=list)
    keys: dict = field(default_factory=dict)
    journal: list = field(default_factory=list)    # dicts {seq, event, hash, at}
    finalised_at: str | None = None


def slug_rule(value: str, ptr: str, reserved: bool) -> None:
    if "--" in value or value.endswith("-"):
        raise Refuse("invalid_value", ptr, f"{value} has '--' or a trailing '-'.",
                     "Use letters, digits and single hyphens, not ending in a hyphen.")
    if reserved and value in RESERVED_REALMS:
        raise Refuse("invalid_value", ptr, f"{value} is a reserved realm name.", "Choose another realm name.")


# Contract 2.3's list, written out here so it checks the code under test independently.
_REFUSED_TEXT = frozenset("\u061c\u200b\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064"
                          "\u2066\u2067\u2068\u2069\ufeff\ufff9\ufffa\ufffb")


_BLANK_TEXT = frozenset(map(chr, [
    0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810), *range(0x200B, 0x2010),
    *range(0x202A, 0x202F), *range(0x2060, 0x2070), 0x2800, 0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0,
    *range(0xFFF0, 0xFFF9), *range(0x1BCA0, 0x1BCA4), *range(0x1D173, 0x1D17B), *range(0xE0000, 0xE1000)]))


def _text_rule(value: str, limit: int, ptr: str) -> None:
    norm = unicodedata.normalize("NFC", value)
    if not 1 <= len(norm) <= limit or any(
            unicodedata.category(c) == "Cc" or c in _REFUSED_TEXT for c in norm) or all(
            c in _BLANK_TEXT or c.isspace() for c in norm):
        raise Refuse("invalid_value", ptr, f"Text must be 1-{limit} characters with a visible one and no control or invisible ones.",
                     "Shorten the text or remove those characters.")


def _luminance(hex_colour: str) -> float:
    def chan(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5))
    return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b)


def contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def contrast_warnings(brand: dict) -> list[dict]:
    out = []
    for palette in ("colors", "colors_dark"):
        colours = brand.get(palette)
        if not colours:
            continue
        for fg, bg in _PAIRS:
            ratio = contrast(colours[fg], colours[bg])
            if ratio < 4.5:
                out.append({"code": "low_contrast", "field": f"/spec/brand/{palette}/{fg}",
                            "message": f"{fg} on {bg} has a contrast of {ratio:.1f}:1; WCAG AA asks for 4.5:1.",
                            "fix": f"Darken or lighten {fg} or {bg}."})
    return out


def brand_images(brand: dict) -> set[str]:
    return {brand[k]["sha256"] for k in ("logo", "favicon") if k in brand}


def _check_brand(realm: Realm | None, brand: dict) -> None:
    for slot in ("logo", "favicon"):
        if slot in brand and (realm is None or brand[slot]["sha256"] not in realm.assets):
            raise Refuse("conflict", f"/args/spec/brand/{slot}/sha256",
                         f"The {slot} image isn't stored for this realm.", "Store the image with asset.put first.")
    if "logo" in brand and "alt" in brand["logo"]:
        _text_rule(brand["logo"]["alt"], 120, "/args/spec/brand/logo/alt")
    for lang, slots in brand.get("text", {}).items():
        for slot, value in slots.items():
            _text_rule(value, SCHEMA_TEXT_LIMITS[slot], f"/args/spec/brand/text/{lang}/{slot}")


def _brand_changed(old: dict, new: dict) -> list[str]:
    changed = []
    for key in ("colors", "colors_dark", "font", "radius", "logo", "favicon", "text"):
        if key in old and key in new and key.startswith("colors") and old[key] != new[key]:
            changed += [f"{key}.{c}" for c in new[key] if old[key].get(c) != new[key][c]] or [key]
        elif old.get(key) != new.get(key):
            changed.append(key)
    return changed


def apply(fake, args: dict) -> dict:
    """The whole of contract §6.5 against `fake` (a FakeIdp)."""
    slug, spec, expected = args["realm"], args["spec"], args["expected_revision"]
    slug_rule(slug, "/args/realm", reserved=True)
    if len(json.dumps(args, separators=(",", ":")).encode()) > ARGS_CAP:
        raise Refuse("cap_exceeded", "/args", "The args are larger than 262,144 bytes.", "Send a smaller spec.")
    if slug in fake.tombstones:
        raise Refuse("realm_tombstoned", "/args/realm", f"Realm {slug} was retired and its name can't be reused.",
                     "Choose another realm name.")
    current = fake.realms.get(slug)
    if current is None and expected != 0:
        raise Refuse("realm_not_found", "/args/realm", f"Realm {slug} doesn't exist.",
                     "Send expected_revision 0 to create it.")
    if current is not None:
        if current.state != "ready":
            raise Refuse("realm_not_ready", "/args/realm", f"Realm {slug} is {current.state}.",
                         "Finalise the restore first.")
        if expected != current.revision:
            raise Refuse("revision_conflict", "/args/expected_revision",
                         f"Realm {slug} is at revision {current.revision}, not {expected}.",
                         "Read realm.status and apply again.")
        if spec["auth_host"] != current.auth_host:
            raise Refuse("conflict", "/args/spec/auth_host",
                         f"The auth host of realm {slug} is {current.auth_host} and can't change; "
                         "changing it would invalidate every passkey.", "Keep the auth host.")
    _text_rule(spec["display_name"], 64, "/args/spec/display_name")
    session = spec.get("session")
    if session and session["idle_seconds"] > session["absolute_seconds"]:
        raise Refuse("invalid_value", "/args/spec/session/idle_seconds", "idle_seconds is longer than absolute_seconds.",
                     "Make idle_seconds at most absolute_seconds.")
    if "brand" in spec:
        _check_brand(current, spec["brand"])
    new = copy.deepcopy(current) if current else Realm(
        slug=slug, realm_id=fake.new_id("rlm_"), auth_host=spec["auth_host"],
        display_name=spec["display_name"], created_at=fake.now(), keys=fake.new_keys())
    diff = _apply_spec(fake, new, current, spec)
    secret = _mint(fake, new, current, spec, args.get("mint_for"))
    changed = current is None or _spec_changed(diff)
    if changed:
        new.revision = (current.revision if current else 0) + 1
        fake.journal(new, "realm.applied", {"revision": new.revision, "config": fake.config_json(new)})
    removed = brand_images(new.brand)
    assets_removed = len([s for s in new.assets if s not in removed])
    new.assets = {s: b for s, b in new.assets.items() if s in removed}
    fake.realms[slug] = new
    return {"realm_id": new.realm_id, "issuer": f"https://{new.auth_host}/r/{slug}", "created": current is None,
            "revision": new.revision, "diff": diff, "secret": secret, "assets_removed": assets_removed,
            "warnings": contrast_warnings(spec["brand"]) if "brand" in spec else []}


def _spec_changed(diff: dict) -> bool:
    return any(diff[k] for k in diff if k != "roles_existing")


def _apply_spec(fake, new: Realm, current: Realm | None, spec: dict) -> dict:
    diff = {"realm": {}, "roles_created": [], "roles_reenabled": [], "roles_retired": [], "roles_existing": [],
            "clients_created": [], "clients_updated": [], "clients_removed": []}
    if current and spec["display_name"] != current.display_name:
        diff["realm"]["display_name"] = {"from": current.display_name, "to": spec["display_name"]}
    new.display_name = spec["display_name"]
    if "session" in spec:
        if current and spec["session"] != current.session:
            diff["realm"]["session"] = {"from": dict(current.session), "to": dict(spec["session"])}
        new.session = dict(spec["session"])
    if "limits" in spec:
        if current and spec["limits"] != current.limits:
            diff["realm"]["limits"] = {"from": dict(current.limits), "to": dict(spec["limits"])}
        new.limits = dict(spec["limits"])
    if "brand" in spec:
        changed = _brand_changed(new.brand, spec["brand"])
        if changed and current:
            diff["realm"]["brand"] = {"changed": changed}
        new.brand = copy.deepcopy(spec["brand"])
    retire = spec.get("retire_roles", [])
    for i, name in enumerate(retire):
        if name in spec.get("roles", []):
            raise Refuse("invalid_value", f"/args/spec/retire_roles/{i}", f"Role {name} is both declared and retired.",
                         "Remove it from one of roles and retire_roles.")
    for name in spec.get("roles", []):
        role = new.roles.get(name)
        if role is None:
            new.roles[name] = {"state": "active", "disabled_at": None}
            diff["roles_created"].append(name)
        elif role["state"] == "disabled":
            new.roles[name] = {"state": "active", "disabled_at": None}
            diff["roles_reenabled"].append({"name": name, "assigned_users": fake.assigned(new, name)})
        else:
            diff["roles_existing"].append({"name": name, "assigned_users": fake.assigned(new, name)})
    if len(new.roles) > ROLE_CAP:
        raise Refuse("cap_exceeded", "/args/spec/roles", f"Realm would have {len(new.roles)} roles; the cap is 64.",
                     "Retire and prune unused roles.")
    _remove_clients(new, spec, diff)
    _upsert_clients(fake, new, spec, diff)
    for i, name in enumerate(retire):
        users = [c.label for c in new.clients.values() if name in c.allowed_roles]
        if users:
            raise Refuse("conflict", f"/args/spec/retire_roles/{i}",
                         f"Role {name} is still allowed for client {users[0]}.", "Remove it from that client first.")
        if new.roles.get(name, {}).get("state") == "active":
            new.roles[name] = {"state": "disabled", "disabled_at": fake.now()}
            diff["roles_retired"].append({"name": name, "assigned_users": fake.assigned(new, name)})
    _check_hosts(fake, new, spec)
    _check_routes(new)
    return diff


def _remove_clients(new: Realm, spec: dict, diff: dict) -> None:
    listed = {c["label"] for c in spec.get("clients", [])}
    by_id = {c.client_id: c for c in new.clients.values()}
    for i, cid in enumerate(spec.get("remove_clients", [])):
        client = by_id.get(cid)
        if client is None:
            raise Refuse("conflict", f"/args/spec/remove_clients/{i}", f"Client {cid} doesn't exist.",
                         "Read realm.status for the current clients.")
        if client.label in listed:
            raise Refuse("conflict", f"/args/spec/remove_clients/{i}",
                         f"Client {cid} ({client.label}) is also listed in clients.", "List it in only one place.")
        del new.clients[client.label]
        diff["clients_removed"].append({"label": client.label, "client_id": cid})


_BAD_PATH_PARTS = ("//", "/./", "/../", "%2e", "%2f")


def redirect_problem(uri: str) -> str | None:
    """The contract's redirect URI rules the schema pattern can't express (§6.5,
    common.json https_redirect_uri): no `//`, `/./`, `/../` or percent-encoded `.`
    or `/` in the path, and a host that isn't an IP literal."""
    rest = uri[len("https://"):]
    host, _, path = rest.partition("/")
    path = "/" + path
    if host.replace(".", "").isdigit():
        return f"{uri} names an IP literal, not a host"
    lowered = path.lower()
    for part in _BAD_PATH_PARTS:
        if part in lowered or lowered.endswith(("/.", "/..")):
            return f"{uri} has a path with {part if part in lowered else 'a dot segment'}"
    return None


def _check_redirects(i: int, entry: dict) -> None:
    for name in ("redirect_uris", "post_logout_redirect_uris"):
        seen = set()
        for j, uri in enumerate(entry[name]):
            where = f"/args/spec/clients/{i}/{name}/{j}"
            if uri in seen:
                raise Refuse("invalid_value", where, f"{uri} is listed twice.", "List each URI once.")
            seen.add(uri)
            problem = redirect_problem(uri)
            if problem:
                raise Refuse("invalid_value", where, f"Redirect URI {problem}.",
                             "Use an https URL on a host name with a plain path.")


def _upsert_clients(fake, new: Realm, spec: dict, diff: dict) -> None:
    for i, entry in enumerate(spec.get("clients", [])):
        slug_rule(entry["label"], f"/args/spec/clients/{i}/label", reserved=False)
        _check_redirects(i, entry)
        for j, role in enumerate(entry["allowed_roles"]):
            if new.roles.get(role, {}).get("state") != "active":
                raise Refuse("invalid_value", f"/args/spec/clients/{i}/allowed_roles/{j}",
                             f"Role {role} isn't active in this realm.", "Declare it in roles.")
        for j, route in enumerate(entry["gate_routes"]):
            for k, role in enumerate(route["roles"]):
                if role not in entry["allowed_roles"]:
                    raise Refuse("invalid_value", f"/args/spec/clients/{i}/gate_routes/{j}/roles/{k}",
                                 f"Route role {role} isn't in the client's allowed_roles.", "Allow the role first.")
        client = new.clients.get(entry["label"])
        if client is None:
            new.clients[entry["label"]] = Client(entry["label"], fake.new_id("cl_"),
                                                 **{f: copy.deepcopy(entry[f]) for f in CLIENT_FIELDS})
            diff["clients_created"].append({"label": entry["label"], "client_id": new.clients[entry["label"]].client_id})
            continue
        fields = [f for f in CLIENT_FIELDS if getattr(client, f) != entry[f]]
        for f in fields:
            setattr(client, f, copy.deepcopy(entry[f]))
        if not client.redirect_uris:       # gate-only now: it has no use for a secret
            client.secret = client.previous_secret = client.previous_valid_until = client.rotated_at = None
        if fields:
            diff["clients_updated"].append({"label": client.label, "client_id": client.client_id, "fields": fields})
    if len(new.clients) > CLIENT_CAP:
        raise Refuse("cap_exceeded", "/args/spec/clients", f"Realm would have {len(new.clients)} clients; the cap is 32.",
                     "Remove clients you no longer use.")


def _gate_hosts(realm: Realm) -> set[str]:
    return {route["host"] for client in realm.clients.values() for route in client.gate_routes}


def _check_hosts(fake, new: Realm, spec: dict) -> None:
    """A gate host belongs to one realm and is no realm's auth host."""
    others = [r for r in fake.realms.values() if r.slug != new.slug]
    for other in others:
        if new.auth_host in _gate_hosts(other):
            raise Refuse("conflict", "/args/spec/auth_host",
                         f"Host {new.auth_host} already has gate routes in realm {other.slug}.",
                         "Use another auth host.")
    for i, entry in enumerate(spec.get("clients", [])):
        for j, route in enumerate(entry["gate_routes"]):
            host, where = route["host"], f"/args/spec/clients/{i}/gate_routes/{j}/host"
            for realm in (new, *others):
                if host == realm.auth_host:
                    raise Refuse("conflict", where, f"Host {host} is the auth host of realm {realm.slug}.",
                                 "Gate another host.")
            for other in others:
                if host in _gate_hosts(other):
                    raise Refuse("conflict", where, f"Host {host} already has gate routes in realm {other.slug}.",
                                 "A gate host belongs to one realm; use another host.")


def _check_routes(new: Realm) -> None:
    seen = set()
    for client in new.clients.values():
        for route in client.gate_routes:
            key = (route["host"], route["route_id"])
            if key in seen:
                raise Refuse("conflict", "/args/spec/clients", f"Gate route {key[1]} on {key[0]} is declared twice.",
                             "Give each route on a host its own id.")
            seen.add(key)
    if len(seen) > ROUTE_CAP:
        raise Refuse("cap_exceeded", "/args/spec/clients", f"Realm would have {len(seen)} gate routes; the cap is 256.",
                     "Declare fewer gated routes.")


def _mint(fake, new: Realm, current: Realm | None, spec: dict, mint_for: str | None) -> dict | None:
    existing = set(current.clients) if current else set()
    for i, entry in enumerate(spec.get("clients", [])):
        if entry["label"] not in existing and entry["redirect_uris"] and entry["label"] != mint_for:
            raise Refuse("missing_field", "/args/mint_for",
                         f"New client {entry['label']} has redirect URIs but no secret was asked for.",
                         f"Send mint_for: {entry['label']}.")
    if mint_for is None:
        return None
    client = new.clients.get(mint_for)
    if client is None:
        raise Refuse("conflict", "/args/mint_for", f"Client {mint_for} doesn't exist.", "Name a listed client.")
    if not client.redirect_uris:
        raise Refuse("conflict", "/args/mint_for", f"Client {mint_for} is gate-only and has no secret.",
                     "Drop mint_for for a gate-only client.")
    fake.rotate_secret(client, revoke_previous=False)
    return {"label": client.label, "client_id": client.client_id, "client_secret": client.secret}


def asset_put(fake, args: dict) -> dict:
    realm = fake.ready_realm(args["realm"])
    try:
        data = base64.b64decode(args["data"], validate=True)
    except ValueError:
        raise Refuse("invalid_value", "/args/data", "data isn't standard base64.", "Encode the file with padding.") from None
    if len(data) > SCHEMA_IMAGE_MAX_BYTES:
        raise Refuse("invalid_value", "/args/data", f"The image is larger than {SCHEMA_IMAGE_MAX_BYTES:,} bytes.", "Use a smaller image.")
    media = media_type(data)
    if media is None:
        raise Refuse("invalid_value", "/args/data", "This isn't a PNG, JPEG, WebP or SVG file.",
                     "Use a PNG, JPEG, WebP or SVG file.")
    sha = hashlib.sha256(data).hexdigest()
    if sha in realm.assets:
        return {"sha256": sha, "media_type": media, "bytes": len(data), "stored": False}
    if len(realm.assets) >= ASSET_CAP:
        raise Refuse("cap_exceeded", "/args/data", f"Realm {realm.slug} already stores 16 images.",
                     "Run realm.apply; it removes images the brand doesn't name.")
    realm.assets[sha] = data
    return {"sha256": sha, "media_type": media, "bytes": len(data), "stored": True}


def media_type(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    try:
        text = data.decode("utf-8").lstrip("﻿").lstrip()
    except UnicodeDecodeError:
        return None
    while text.startswith(("<?", "<!--", "<!DOCTYPE", "<!doctype")):
        end = {"<?": "?>", "<!--": "-->"}.get(text[:2] if text.startswith("<?") else text[:4], ">")
        cut = text.find(end)
        if cut < 0:
            return None
        text = text[cut + len(end):].lstrip()
    return "image/svg+xml" if text.startswith("<svg") and text[4:5] in (" ", ">", "/", "\n", "\t") else None
