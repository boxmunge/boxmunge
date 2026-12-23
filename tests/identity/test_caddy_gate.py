"""The generated gate lines (identity.caddy_gate through caddy.py).

The contract §7.1 cookie vectors run against the header rewrites read back
out of the generated site, for the production gated route, the same route on
the `staging.` host and a WebSocket route. The real-Caddy run of the same
vectors is tests/integration/test_identity_gate_caddy.py.
"""
from __future__ import annotations

import itertools
import re
from pathlib import Path

import pytest

from boxmunge import caddy
from boxmunge.identity import auth_sites, caddy_gate
from boxmunge.identity.membership import gate_route_id
from boxmunge.identity.model import GATE_STRIP_HEADERS
from tests.identity import caddy_gate_cases as c

GATE = "__Host-bm-gate"
TXN = "__Host-bm-gate-txn"


def _sites() -> dict[str, str]:
    m = c.manifest()
    return {"production": caddy.generate_caddy_config(m),
            "staging": caddy.generate_staging_caddy_config(m, auth=("u", "$2a$14$hash"))}


# (site, handle path): the gated route on production, on staging., and a WebSocket route.
ROUTES = [("production", "/admin*"), ("staging", "/admin*"), ("production", "/ws*")]


def _ops(gated_site: str, path: str):
    return c.rewrites(c.handle_block(_sites()[gated_site], path))


# --- contract §7.1 vectors, request Cookie then response Set-Cookie ----------

def test_vectors_strip_exactly_the_gate_cookie_names():
    assert c.STRIP_NAMES == [GATE, TXN]


def test_integration_stub_app_sends_the_vendored_response_vectors():
    from tests.integration.identity_stub_front import SET_COOKIES
    assert {str(v["id"]): v["set_cookie"] for v in c.RESPONSE_VECTORS} \
        == {k: v for k, v in SET_COOKIES.items() if k != "nameless"}


def _request_vector_id(v):
    return f"v{v['id']}"


@pytest.mark.parametrize("site,path", ROUTES)
@pytest.mark.parametrize("vector", c.REQUEST_VECTORS, ids=_request_vector_id)
def test_request_cookie_vectors(site, path, vector):
    ops = _ops(site, path)
    sends = [vector["cookie_lines"]]
    if vector.get("lines") == "separate_or_joined":
        sends.append(["; ".join(vector["cookie_lines"])])
    for sent in sends:
        out = c.apply(ops, "up", "Cookie", sent)
        assert c.app_pairs(out) == vector["app_pairs"]
        if "never_parsable" in vector:
            assert all(name != vector["never_parsable"] for name, _ in c.request_cookies(out))


HOSTILE_COOKIES = [
    f"{GATE}", f"a=1; {GATE}", f"{GATE};b=2", f"a=1 {GATE}=x", f"a=1,{GATE}=x",
    f"{GATE}=1;{GATE}=2;{GATE}=3", f"{GATE}=a {GATE}=b", f"\t{GATE}\t=\tx",
    f"{GATE}=;{TXN}=", f"x=1;{GATE}={GATE}=2", f";;{GATE}=1;;",
]


@pytest.mark.parametrize("site,path", ROUTES)
@pytest.mark.parametrize("sent", HOSTILE_COOKIES)
def test_no_gate_cookie_survives_odd_spellings(site, path, sent):
    out = c.apply(_ops(site, path), "up", "Cookie", [sent])
    assert all(name not in (GATE, TXN) for name, _ in c.request_cookies(out))
    # Parsers that also split on whitespace or commas (Python's SimpleCookie).
    for value in out:
        assert not re.search(rf"(^|[\s;,]){re.escape(GATE)}(-txn)?\s*=", value)


# --- the cookies front gets ----------------------------------------------------

def _front_ops() -> dict[str, list]:
    sites = _sites()
    ops = {f"{site} {path}": c.front_rewrites(c.handle_block(sites[site], path))
           for site, path in [*ROUTES, ("production", caddy_gate.GATE_PATH), ("staging", caddy_gate.GATE_PATH)]}
    ops["auth host"] = c.front_rewrites(c.handle_block(auth_sites.generate(["auth.example.com"]), "/r/*"))
    return ops


def test_every_request_to_front_has_the_cookie_lines_in_order():
    want = [("up", "Cookie", caddy_gate.FRONT_COOKIE_DROP, ""), ("up", "Cookie", caddy_gate.COOKIE_TIDY, "")]
    assert all(ops == want for ops in _front_ops().values())
    # Nothing Caddy would read as a placeholder, a quote or a lookahead.
    assert not set('{}"`?') & set(caddy_gate.FRONT_COOKIE_DROP)


@pytest.mark.parametrize("case", c.FRONT_COOKIE_CASES)
def test_front_gets_only_the_cookies_it_reads(case):
    sent, want = c.FRONT_COOKIE_CASES[case]
    for where, ops in _front_ops().items():
        assert c.apply(ops, "up", "Cookie", sent) == want, where


def test_no_allowed_pair_is_lost_in_any_arrangement():
    pieces = ["a=1", "__Host-bm-gate=g", " __Host-nbm-pre=p", "", " ", "__Ho", " _", '"', "=", "__Host-x=1"]
    ops = _front_ops()["auth host"]
    for sent in itertools.product(pieces, repeat=4):
        (out,) = c.apply(ops, "up", "Cookie", [";".join(sent)])
        allowed = [p.strip() for p in sent if p.strip().startswith(caddy_gate.FRONT_COOKIE_PREFIXES)]
        kept = c.app_pairs([out])
        assert [p for p in kept if p.startswith(caddy_gate.FRONT_COOKIE_PREFIXES)] == allowed, sent
        assert set(kept) - set(allowed) <= {"__Ho", "_"}, sent


@pytest.mark.parametrize("prefixes", [("ab", "ac"), ("ab", "abc"), ("x-]", "x^"), ("k",)])
def test_the_pattern_follows_the_prefixes(prefixes):
    pattern = caddy_gate.cookie_drop_pattern(prefixes)
    for chars in itertools.product("abckx-]^", repeat=3):
        name = "".join(chars)
        assert bool(re.search(pattern, f"{name}=1")) is not name.startswith(prefixes), (prefixes, name)


# --- response Set-Cookie: odd spellings ---------------------------------------

@pytest.mark.parametrize("site,path", ROUTES)
@pytest.mark.parametrize("vector", c.RESPONSE_VECTORS, ids=_request_vector_id)
def test_set_cookie_vectors(site, path, vector):
    out = c.apply(_ops(site, path), "down", "Set-Cookie", vector["set_cookie"])
    assert c.browser_receives(out) == vector["browser_receives"]


@pytest.mark.parametrize("site,path", ROUTES)
@pytest.mark.parametrize("sent", [GATE, f"={GATE}=evil", f"=  {TXN}=x", f"{GATE};Path=/",
                                  f"\t{TXN}\t=x", f'"{GATE}"=x'])
def test_no_parsable_gate_set_cookie(site, path, sent):
    (out,) = c.apply(_ops(site, path), "down", "Set-Cookie", [sent])
    name = c.set_cookie_name(out)
    # A nameless cookie is sent back as its bare value; parse it as a request would.
    assert name is None or all(n not in (GATE, TXN) for n, _ in c.request_cookies([name]))


# --- the shape of a gated site ----------------------------------------------

@pytest.mark.parametrize("which", ["production", "staging"])
def test_gated_host_order_and_lines(which):
    site = _sites()[which]
    lines = site.split("\n")
    assert "X-Forwarded-Host" in GATE_STRIP_HEADERS
    strips = [f"    request_header -{h}" for h in GATE_STRIP_HEADERS]
    for line in strips + ["    request_header -X-Boxmunge-*"]:
        assert line in lines
    first_handle = next(i for i, l in enumerate(lines) if l.startswith("    handle"))
    assert max(lines.index(s) for s in strips) < first_handle
    block = c.handle_block(site, "/admin*")
    rid = gate_route_id("web", "/admin*")
    assert rid == c.ADMIN_ROUTE_ID == "g-50593ac22e94aef485e2"
    assert block.index(f"uri /gate/check?route={rid}") < block.index("reverse_proxy shop-")
    assert block.index("vars bm_gate_pending 1") < block.index("forward_auth")
    assert block.index("vars bm_gate_pending 0") < block.index("reverse_proxy shop-")
    gate = c.handle_block(site, caddy_gate.GATE_PATH)
    for b in (block, gate):
        assert f"{caddy_gate.FRONT_UPSTREAM}" in b
        assert "header_up X-Idp-Proxy {file./etc/caddy/idp/proxy-token}" in b
        assert "header_up X-Forwarded-For {client_ip}" in b
        assert "header_up X-Forwarded-Proto https" in b
        assert "header_up X-Forwarded-Host {host}" in b
    assert '@bm_gate_pending vars bm_gate_pending 1' in site
    assert f'respond @bm_gate_pending "{caddy_gate.DOWN_MESSAGE}" 503' in site
    # Every app proxy on the host strips the gate cookies, the ungated / too.
    assert len(c.rewrites(c.handle_block(site, None))) == 3
    if which == "staging":
        assert lines[0] == "staging.shop.example.com, staging.www.shop.example.com {"
        assert "reverse_proxy shop-staging-web:8000 {" in block


def test_token_never_inline():
    for site in _sites().values():
        assert not re.search(r"[0-9a-f]{64}", site)
        assert "X-Idp-Proxy {file./etc/caddy/idp/proxy-token}" in site


def test_app_never_gets_the_token_or_xff_override():
    for site in _sites().values():
        for path in ("/admin*", "/ws*", None):
            proxy = c.handle_block(site, path)
            app = proxy[proxy.rindex("reverse_proxy shop-"):]
            assert "X-Idp-Proxy" not in app and "client_ip" not in app


def test_ungated_manifest_unchanged_by_identity_code():
    m = c.manifest()
    for svc in m["services"].values():
        for route in svc["routes"]:
            route.pop("gate", None)
    del m["identity"]
    site = caddy.generate_caddy_config(m)
    assert "forward_auth" not in site and "__boxmunge" not in site and "Cookie" not in site


def test_override_hiding_a_gate_is_refused(tmp_path):
    from boxmunge.paths import BoxPaths
    paths = BoxPaths(tmp_path)
    override = paths.project_caddy_override(c.PROJECT)
    override.parent.mkdir(parents=True)
    override.write_text("shop.example.com {\n    respond ok\n}\n")
    with pytest.raises(ValueError, match=r"caddy.override.conf replaces the generated site, so "
                                         r"the gate on /admin\*, /ws\* would not apply"):
        caddy.site_config(paths, c.PROJECT, c.manifest())


@pytest.mark.parametrize("path", ["/__BoxMunge/gate/callback", "/__boxmunge/x", "/__BOXMUNGE*"])
def test_route_under_reserved_prefix_refused_in_any_case(path):
    m = c.manifest()
    m["services"]["web"]["routes"].append({"path": path})
    with pytest.raises(ValueError, match="reserves for the sign-in gate"):
        caddy.generate_caddy_config(m)


def test_invalid_identity_block_refused():
    m = c.manifest()
    del m["identity"]["auth_host"]
    with pytest.raises(ValueError, match="identity.auth_host is required"):
        caddy.generate_caddy_config(m)


def test_gate_without_identity_is_refused():
    m = c.manifest()
    del m["identity"]
    with pytest.raises(ValueError, match="gated but the manifest has no identity block"):
        caddy.generate_caddy_config(m)


def test_gate_at_schema_3_is_refused():
    m = c.manifest()
    m["schema_version"] = 3
    with pytest.raises(ValueError, match="schema_version: 5"):
        caddy.generate_caddy_config(m)


# --- fail closed on generation, route order ------------------------------------

def test_a_gated_route_never_left_ungated(monkeypatch):
    real = caddy_gate.gated_routes
    monkeypatch.setattr(caddy_gate, "gated_routes",
                        lambda spec, project: {**real(spec, project), ("/nowhere*", "shop-web"): "g-x"})
    with pytest.raises(ValueError, match="refused rather than served ungated: shop-web /nowhere"):
        caddy.generate_caddy_config(c.manifest())


def test_longer_route_inside_a_gate_warns():
    from boxmunge.manifest import validate_manifest
    m = c.manifest()
    m["services"]["web"]["routes"].append({"path": "/admin/public*"})
    m["services"]["live"]["routes"].append({"path": "/admin/live*", "gate": {"roles": ["admin"]}})
    warnings = caddy_gate.route_order_warnings(m)
    assert len(warnings) == 1 and "Route /admin/public* (service web)" in warnings[0]
    assert "without a gate" in warnings[0] and "/admin*" in warnings[0]
    m["services"]["web"]["routes"].append({"path": "/ADMINISTRATION"})
    assert len(caddy_gate.route_order_warnings(m)) == 2      # Caddy compares without case
    assert any("/admin/public*" in w for w in validate_manifest(m, c.PROJECT)[1])


def test_no_order_warning_without_overlap():
    assert caddy_gate.route_order_warnings(c.manifest()) == []
    m = c.manifest()
    m["services"]["web"]["routes"].append({"path": "/administrators-guide-longer"})
    m["services"]["web"]["routes"][1]["path"] = "/admin/*"
    assert caddy_gate.route_order_warnings(m) == []


def test_front_receives_every_cookie_the_contract_names():
    """A vendored contract that adds a cookie outside the prefixes must fail
    here: Caddy would drop it before front reads it."""
    contract = Path(caddy_gate.__file__).with_name("contract_v2") / "CONTRACT.md"
    names = re.findall(r"^\| `(__Host-[^`]+)` \| (?:auth|protected) host \|", contract.read_text(), re.M)
    assert set(caddy_gate.GATE_COOKIES) < set(names)
    assert [n for n in names if not n.startswith(caddy_gate.FRONT_COOKIE_PREFIXES)] == []
