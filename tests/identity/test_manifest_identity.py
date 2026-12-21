# SPDX-License-Identifier: Apache-2.0
"""The `identity:` block, route `gate:` and brand: parsing and every refusal."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from boxmunge.identity import model
from boxmunge.identity.brand_manifest import parse_brand
from boxmunge.identity.manifest import image_problems, parse
from boxmunge.manifest import validate_manifest

PALETTE = {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
           "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"}
V5 = {
    "schema_version": 5, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": "shop", "hosts": ["shop.example.com"],
    "identity": {"auth_host": "auth.example.com", "roles": ["member", "admin"]},
    "services": {"web": {"port": 3000, "smoke": "x.sh", "limits": {"memory": "1g"},
                         "routes": [{"path": "/"},
                                    {"path": "/admin*", "gate": {"roles": ["admin"]}}]}},
}


def make(**changes) -> dict:
    m = copy.deepcopy(V5)
    for key, value in changes.items():
        if value is None:
            m.pop(key, None)
        else:
            m[key] = value
    return m


def with_identity(**fields) -> dict:
    return make(identity={**V5["identity"], **fields})


def errors_of(manifest: dict) -> list[str]:
    return validate_manifest(manifest, "shop")[0]


def test_a_valid_schema5_manifest_parses() -> None:
    spec, errs = parse(make())
    assert errs == []
    assert spec == model.IdentitySpec(
        "auth.example.com", "shop", False, ("member", "admin"), None, None,
        (model.GatedRoute("/admin*", "web", ("admin",)),))
    assert validate_manifest(make(), "shop") == ([], [])


def test_gate_true_means_any_member_and_realm_can_be_explicit() -> None:
    m = with_identity(realm="community")
    m["services"]["web"]["routes"][1]["gate"] = True
    spec, errs = parse(m)
    assert errs == [] and spec.realm == "community" and spec.realm_explicit
    assert spec.gated == (model.GatedRoute("/admin*", "web", ()),)


def test_no_identity_and_no_gate_is_none() -> None:
    m = make(identity=None)
    m["services"]["web"]["routes"][1].pop("gate")
    assert parse(m) == (None, [])


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_identity_below_schema5_names_schema5(schema: int) -> None:
    m = make(schema_version=schema)
    m["services"]["web"]["routes"][1].pop("gate")
    errs = errors_of(m)
    assert any("`identity:` requires schema_version: 5" in e for e in errs), errs


@pytest.mark.parametrize("schema", [1, 3])
def test_route_gate_alone_below_schema5_names_schema5(schema: int) -> None:
    errs = errors_of(make(schema_version=schema, identity=None))
    assert any("A route `gate:` requires schema_version: 5" in e for e in errs), errs


def test_gate_without_identity_block_at_schema5() -> None:
    errs = errors_of(make(identity=None))
    assert any("is gated but the manifest has no identity block. Add identity.auth_host "
               "(for example auth.example.com), or remove gate." in e for e in errs), errs


def test_project_schema4_is_refused() -> None:
    errs = errors_of(make(schema_version=4))
    assert "Project manifests skip schema_version 4; use schema_version 5" in errs[0]


def test_schema6_is_unsupported() -> None:
    assert any("supports schema_version up to 5" in e for e in errors_of(make(schema_version=6)))


def test_unknown_top_level_key_is_an_error_at_schema5_and_a_warning_at_3() -> None:
    errs, _ = validate_manifest(make(zeta=1), "shop")
    assert any("Unknown top-level key 'zeta'" in e for e in errs)
    v3 = make(schema_version=3, identity=None, zeta=1)
    v3["services"]["web"]["routes"][1].pop("gate")
    errs, warns = validate_manifest(v3, "shop")
    assert errs == [] and warns == ["this boxmunge ignores zeta"]


@pytest.mark.parametrize("host, why", [
    (None, "identity.auth_host is required"),
    ("*.example.com", "must not be a wildcard"),
    ("Auth.Example.com", "must be lowercase"),
    ("localhost", "public DNS name"),
    ("shop.example.com", "one of this project's own hosts"),
    ("staging.shop.example.com", "one of this project's own hosts"),
    (7, "must be a string"),
])
def test_auth_host_refusals(host, why) -> None:
    ident = {k: v for k, v in V5["identity"].items() if k != "auth_host"}
    if host is not None:
        ident["auth_host"] = host
    errs = errors_of(make(identity=ident))
    assert any(why in e for e in errs), errs


@pytest.mark.parametrize("realm", ["platform", "boxmunge", "admin", "system", "a--b", "x-",
                                   "Upper", "-x", "", 3])
def test_realm_refusals(realm) -> None:
    errs = errors_of(with_identity(realm=realm))
    assert any("identity.realm" in e for e in errs), errs


def test_default_realm_that_is_invalid_says_to_set_one() -> None:
    m = make(project="admin")
    errs = validate_manifest(m, "admin")[0]
    assert any("defaults to the project name" in e for e in errs), errs


def test_unknown_identity_key_and_bad_roles() -> None:
    errs = errors_of(with_identity(colour="x", roles=["Admin", "member", "member"]))
    assert any("identity.colour is not a known field" in e for e in errs)
    assert any("'Admin' is not valid" in e for e in errs)
    assert any("'member' more than once" in e for e in errs)


@pytest.mark.parametrize("gate, why", [
    (False, "must be true or a mapping"),
    ("required", "must be true or a mapping"),
    ({}, "must be true or a mapping"),
    ({"role": ["admin"]}, "must be true or a mapping"),
    ({"roles": []}, "must not be empty"),
    ({"roles": ["root"]}, "does not declare"),
    ({"roles": "admin"}, "must be a list of strings"),
])
def test_gate_refusals(gate, why) -> None:
    m = make()
    m["services"]["web"]["routes"][1]["gate"] = gate
    errs = errors_of(m)
    assert any(why in e for e in errs), errs


def test_oidc_parses_and_is_checked() -> None:
    oidc = {"service": "web", "callback_paths": ["/auth/callback"], "post_logout_paths": ["/"]}
    spec, errs = parse(with_identity(oidc=oidc))
    assert errs == [] and spec.oidc == model.OidcSpec("web", ("/auth/callback",), ("/",))
    for bad, why in [({**oidc, "service": "nope"}, "is not a service"),
                     ({**oidc, "callback_paths": []}, "must not be empty"),
                     ({**oidc, "callback_paths": ["/a*"]}, "plain path"),
                     ({**oidc, "callback_paths": ["/__boxmunge/x"]}, "boxmunge owns"),
                     ({**oidc, "callback_paths": ["/__BoxMunge/gate/callback"]}, "boxmunge owns"),
                     ({**oidc, "extra": 1}, "is not a known field"),
                     ({"service": "web"}, "must be a list of strings")]:
        errs = errors_of(with_identity(oidc=bad))
        assert any(why in e for e in errs), (bad, errs)


@pytest.mark.parametrize("path", ["/__boxmunge/x", "/__boxmunge/*", "/__boxmunge*", "/__boxmunge",
                                  "/__BoxMunge/gate/callback", "/__BOXMUNGE*"])
def test_routes_under_boxmunge_prefix_are_refused(path: str) -> None:
    m = make()
    m["services"]["web"]["routes"].append({"path": path})
    errs = errors_of(m)
    assert any("boxmunge owns" in e for e in errs), errs


def test_a_similar_prefix_is_allowed() -> None:
    m = make()
    m["services"]["web"]["routes"].append({"path": "/__boxmungeish"})
    assert errors_of(m) == []


def test_gate_headers_and_cookie_contract() -> None:
    assert model.GATE_STRIP_HEADERS == ("X-Original-URL", "X-Rewrite-URL",
                                        "X-Forwarded-Host", "X-Forwarded-Uri", "X-Forwarded-Method")
    assert model.GATE_STRIP_HEADER_PREFIXES == ("X-Boxmunge-",)
    assert model.GATE_COOKIE == "__Host-bm-gate"
    assert model.GATE_COOKIES == ("__Host-bm-gate", "__Host-bm-gate-txn")


# --- brand ---------------------------------------------------------------------------

BRAND = {"text": {"en": {"tab_title": "Shop", "sign_in_heading": "Sign in to Shop"}},
         "colors": PALETTE, "colors_dark": PALETTE, "font": "system-serif", "radius": "small",
         "logo": {"path": "identity/logo.svg", "alt": "Shop"}, "favicon": "identity/favicon.png"}


def test_brand_parses_lowercases_hex_and_reads_no_file() -> None:
    upper = {**BRAND, "colors": {k: v.upper().replace("#", "#") for k, v in PALETTE.items()}}
    brand, errs = parse_brand(upper)
    assert errs == [] and brand.colors == PALETTE
    assert brand.image_paths() == ("identity/logo.svg", "identity/favicon.png")  # files absent
    sha = {"identity/logo.svg": "a" * 64, "identity/favicon.png": "b" * 64}
    out = brand.to_contract(sha)
    assert out["logo"] == {"sha256": "a" * 64, "alt": "Shop"}
    assert out["favicon"] == {"sha256": "b" * 64} and out["text"]["en"]["tab_title"] == "Shop"
    assert brand.canonical_digest(sha) == parse_brand(BRAND)[0].canonical_digest(sha)
    assert brand.canonical_digest({**sha, "identity/logo.svg": "c" * 64}) != brand.canonical_digest(sha)


def test_brand_inside_a_manifest() -> None:
    spec, errs = parse(with_identity(brand=BRAND))
    assert errs == [] and spec.brand.font == "system-serif"


@pytest.mark.parametrize("brand, why", [
    ({}, "is empty"),
    ("x", "must be a mapping"),
    ({"display_name": "Shop"}, "identity.brand.display_name is not a known field"),
    ({"colors": {"accent": "#0b6e4f"}}, "identity.brand.colors.accent_text is missing"),
    ({"colors": {**PALETTE, "accent": "red"}}, "is not a colour"),
    ({"colors": {**PALETTE, "glow": "#000000"}}, "not a known colour"),
    ({"font": "comic"}, "Use one of: system-sans"),
    ({"radius": "huge"}, "Use one of: none"),
    ({"logo": "identity/logo.svg"}, "must be a mapping"),
    ({"logo": {"path": "../x.svg"}}, "inside the project bundle"),
    ({"logo": {"path": "/etc/x.svg"}}, "must stay inside the project bundle"),
    ({"favicon": "a//b.png"}, "inside the project bundle"),
    ({"logo": {"path": "a.svg", "alt": ""}}, "alt must be plain text"),
    ({"text": {"en": {"tab_title": "a"}, "fr": {"tab_title": "b"}}}, "one language is supported"),
    ({"text": {"EN": {"tab_title": "a"}}}, "language tag"),
    ({"text": {"en": {"tab_title": "x" * 61}}}, "1 to 60 characters"),
    ({"text": {"en": {"nope": "x"}}}, "not a known slot"),
    ({"text": {"en": {"tab_title": "a\x07b"}}}, "control character"),
    ({"text": {"en": {}}}, "must map slots"),
])
def test_brand_refusals_name_field_and_fix(brand, why) -> None:
    _, errs = parse_brand(brand)
    assert any(why in e for e in errs), errs


def test_brand_text_is_nfc_normalised_and_counted_after() -> None:
    brand, errs = parse_brand({"text": {"en": {"tab_title": "é" * 30}}})
    assert errs == [] and brand.text["en"]["tab_title"] == "é" * 30


def test_image_files_are_checked_where_the_bundle_exists(tmp_path: Path) -> None:
    spec, _ = parse(with_identity(brand={"logo": {"path": "identity/logo.svg"},
                                         "favicon": "identity/fav.png"}))
    assert any("no such file" in e for e in image_problems(spec, tmp_path))
    (tmp_path / "identity").mkdir()
    (tmp_path / "identity" / "logo.svg").write_bytes(b"")
    assert any("is empty" in e for e in image_problems(spec, tmp_path))
    (tmp_path / "identity" / "logo.svg").write_bytes(b"<svg/>")
    (tmp_path / "identity" / "fav.png").write_bytes(b"x" * (64 * 1024 + 1))
    errs = image_problems(spec, tmp_path)
    assert len(errs) == 1 and "limit is 64 KiB" in errs[0]
    (tmp_path / "identity" / "fav.png").write_bytes(b"x" * 100)
    assert image_problems(spec, tmp_path) == []
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "fav.png").write_bytes(b"x")
    (tmp_path / "identity" / "fav.png").unlink()
    (tmp_path / "identity" / "fav.png").symlink_to(tmp_path / "real" / "fav.png")
    assert any("symlink" in e for e in image_problems(spec, tmp_path))
