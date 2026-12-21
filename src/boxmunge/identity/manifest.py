# SPDX-License-Identifier: Apache-2.0
"""Parse and validate a project manifest's `identity:` block and route `gate:`.

Pure: no file is read. Every refusal names the field, the reason and the fix.
Gating (schema_version 5, project manifests only) is decided here; plugin
manifests are judged by plugin_manifest.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from boxmunge.identity.brand_manifest import brand_problems, parse_brand
from boxmunge.identity.model import (
    GatedRoute, IdentitySpec, OidcSpec, RESERVED_ROUTE_PREFIX,
)
from boxmunge.manifest_fields import host_problem

IDENTITY_SCHEMA = 5
RESERVED_REALMS = ("platform", "boxmunge", "admin", "system")
_REALM_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_ROLE_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_PLAIN_PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]*")
_IDENTITY_KEYS = ("auth_host", "realm", "brand", "roles", "oidc")
_OIDC_KEYS = ("service", "callback_paths", "post_logout_paths")
_GATE_FIX = ("Write `gate: true` (any realm member) or `gate: {roles: [admin]}`, "
             "or remove `gate` to leave the route public.")


def _schema(manifest: dict[str, Any]) -> Any:
    return manifest.get("schema_version", 1)


def _needs_schema(what: str, version: Any) -> str:
    return (f"{what} requires schema_version: {IDENTITY_SCHEMA}, but this manifest has "
            f"schema_version {version!r}. Set schema_version: {IDENTITY_SCHEMA}.")


def _routes(manifest: dict[str, Any]) -> list[tuple[str, int, dict[str, Any]]]:
    """(service, index, route) for every route mapping on a service."""
    found = []
    services = manifest.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        routes = svc.get("routes") if isinstance(svc, dict) else None
        for i, route in enumerate(routes if isinstance(routes, list) else ()):
            if isinstance(route, dict):
                found.append((str(name), i, route))
    return found


def realm_name_problem(name: object) -> str | None:
    """Why `name` cannot be a realm slug, or None."""
    if not isinstance(name, str) or not _REALM_RE.fullmatch(name):
        return (f"{name!r} is not a valid realm name: use lowercase letters, digits and "
                f"hyphens, starting with a letter or digit, up to 63 characters")
    if "--" in name or name.endswith("-"):
        return f"{name!r} is not a valid realm name: no '--' and no trailing '-'"
    if name in RESERVED_REALMS:
        return f"{name!r} is reserved (reserved names: {', '.join(RESERVED_REALMS)})"
    return None


def auth_host_problem(value: object, manifest: dict[str, Any]) -> str | None:
    problem = host_problem(value)
    if problem == "wildcard":
        problem = "must not be a wildcard"
    elif problem is None and (value == "localhost" or len(str(value)) > 253):
        problem = "must be a public DNS name of at most 253 characters"
    if problem is not None:
        return problem
    hosts = manifest.get("hosts")
    own = {h for h in hosts if isinstance(h, str)} if isinstance(hosts, list) else set()
    if value in own | {f"staging.{h}" for h in own}:
        return ("is one of this project's own hosts (or its staging form); the sign-in "
                "host must be its own name")
    return None


def _plain_path_problem(path: object) -> str | None:
    if not isinstance(path, str) or not _PLAIN_PATH_RE.fullmatch(path) or "//" in path:
        return ("must be a plain path starting with '/', using only letters, digits, "
                "'.', '_', '~', '-' and '/' (no '*')")
    lowered = path.lower()  # Caddy matches paths case-insensitively
    if lowered == RESERVED_ROUTE_PREFIX or lowered.startswith(RESERVED_ROUTE_PREFIX + "/"):
        return f"must not be under {RESERVED_ROUTE_PREFIX}/, which boxmunge owns"
    return None


def _string_list(value: object, field: str, fix: str, *, pattern: re.Pattern[str] | None = None,
                 allow_empty: bool = True) -> tuple[tuple[str, ...], list[str]]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return (), [f"{field} must be a list of strings. {fix}"]
    if not value and not allow_empty:
        return (), [f"{field} must not be empty. {fix}"]
    errs = [f"{field} entry {v!r} is not valid. {fix}" for v in value
            if pattern is not None and not pattern.fullmatch(v)]
    errs += [f"{field} lists {v!r} more than once. Remove the duplicate."
             for v in sorted({v for v in value if value.count(v) > 1})]
    return tuple(value), errs


def _parse_oidc(block: object, services: object) -> tuple[OidcSpec | None, list[str]]:
    if not isinstance(block, dict):
        return None, ["identity.oidc must be a mapping with service and callback_paths. "
                      "Example: oidc: {service: web, callback_paths: [/auth/callback]}"]
    errs = [f"identity.oidc.{k} is not a known field. Known fields: {', '.join(_OIDC_KEYS)}."
            for k in block if k not in _OIDC_KEYS]
    service = block.get("service")
    names = [n for n, s in services.items() if isinstance(s, dict)] if isinstance(services, dict) else []
    if service not in names:
        errs.append(f"identity.oidc.service {service!r} is not a service in this manifest. "
                    f"Name the service that receives the OIDC settings (one of: "
                    f"{', '.join(sorted(map(str, names))) or 'none declared'}).")
    paths: dict[str, tuple[str, ...]] = {}
    for key, empty_ok in (("callback_paths", False), ("post_logout_paths", True)):
        if key not in block and empty_ok:
            paths[key] = ()
            continue
        vals, e = _string_list(block.get(key), f"identity.oidc.{key}",
                               "Example: [/auth/callback]", allow_empty=empty_ok)
        errs += e
        errs += [f"identity.oidc.{key} entry {v!r} {p}." for v in vals
                 if (p := _plain_path_problem(v)) is not None]
        paths[key] = vals
    if errs:
        return None, errs
    return OidcSpec(service, paths["callback_paths"], paths["post_logout_paths"]), []


def _parse_gates(manifest: dict[str, Any], declared: tuple[str, ...]) -> tuple[list[GatedRoute], list[str]]:
    gated, errs = [], []
    for service, i, route in _routes(manifest):
        if "gate" not in route:
            continue
        where = f"Service '{service}' route {i} ({route.get('path')!r}) gate"
        gate = route["gate"]
        roles: tuple[str, ...] = ()
        if gate is True:
            pass
        elif isinstance(gate, dict) and set(gate) <= {"roles"} and gate:
            roles, e = _string_list(gate["roles"], f"{where} roles", _GATE_FIX, pattern=_ROLE_RE,
                                    allow_empty=False)
            errs += e
            errs += [f"{where} names role {r!r}, which identity.roles does not declare. "
                     f"Add it to identity.roles or use a declared role "
                     f"({', '.join(declared) or 'none declared'})."
                     for r in roles if r not in declared and _ROLE_RE.fullmatch(r)]
        else:
            errs.append(f"{where} must be true or a mapping with only `roles`, got "
                        f"{gate!r}. {_GATE_FIX}")
            continue
        gated.append(GatedRoute(str(route.get("path")), service, roles))
    return gated, errs


def parse(manifest: dict[str, Any], *, project_dir: Path | None = None
          ) -> tuple[IdentitySpec | None, list[str]]:
    """(spec, errors) for a project manifest. spec is None when there is no
    `identity:` block or the manifest has errors. Plugin manifests and manifests
    with neither `identity:` nor a route `gate:` give (None, [])."""
    if "plugin" in manifest:
        return None, []
    version = _schema(manifest)
    gate_routes = [(s, i, r) for s, i, r in _routes(manifest) if "gate" in r]
    block = manifest.get("identity")
    if "identity" not in manifest and not gate_routes:
        return None, []
    if isinstance(version, bool) or not isinstance(version, int) or version < IDENTITY_SCHEMA:
        what = "`identity:`" if "identity" in manifest else "A route `gate:`"
        return None, [_needs_schema(what, version)]
    if "identity" not in manifest:
        first = gate_routes[0]
        return None, [f"Service '{first[0]}' route {first[1]} ({first[2].get('path')!r}) is "
                      f"gated but the manifest has no identity block. Add identity.auth_host "
                      f"(for example auth.example.com), or remove gate."]
    if not isinstance(block, dict):
        return None, ["identity must be a mapping with at least auth_host. "
                      "Example: identity: {auth_host: auth.example.com}"]
    errs = [f"identity.{k} is not a known field. Known fields: {', '.join(_IDENTITY_KEYS)}."
            for k in block if k not in _IDENTITY_KEYS]
    host = block.get("auth_host")
    if "auth_host" not in block:
        errs.append("identity.auth_host is required (for example auth.example.com): the host "
                    "that serves sign-in. It cannot change once provisioned.")
    elif (problem := auth_host_problem(host, manifest)) is not None:
        errs.append(f"identity.auth_host {host!r} {problem}. Use a dedicated host such as "
                    f"auth.<your domain>.")
    explicit = "realm" in block
    realm = block["realm"] if explicit else manifest.get("project")
    if (problem := realm_name_problem(realm)) is not None:
        errs.append(f"identity.realm: {problem}. " + (
            "Choose another name." if explicit else
            "The realm defaults to the project name; set identity.realm to a valid name."))
    roles: tuple[str, ...] = ()
    if "roles" in block:
        roles, e = _string_list(block["roles"], "identity.roles",
                                "Roles are lowercase names such as [member, admin].",
                                pattern=_ROLE_RE)
        errs += e
    oidc = None
    if "oidc" in block:
        oidc, e = _parse_oidc(block["oidc"], manifest.get("services"))
        errs += e
    brand = None
    if "brand" in block:
        brand, e = parse_brand(block["brand"])
        errs += e
    gated, e = _parse_gates(manifest, roles)
    errs += e
    if errs:
        return None, errs
    assert isinstance(host, str) and isinstance(realm, str)
    return IdentitySpec(host, realm, explicit, roles, brand, oidc, tuple(gated)), []


def problems(manifest: dict[str, Any]) -> list[str]:
    """Validation errors for the identity parts of a project manifest."""
    return parse(manifest)[1]


def image_problems(spec: IdentitySpec, bundle_dir: Path) -> list[str]:
    """Brand image file checks (in the bundle, not a link, exists, size). Reads
    metadata only; run where the bundle is on disk, never at parse time."""
    return brand_problems(spec.brand, bundle_dir) if spec.brand else []
