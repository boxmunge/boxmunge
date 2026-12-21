"""P2 beyond the project site: no change for manifests without identity, the
root-owned auth-host sites, auth hosts reserved, the Caddy-approval probe
hook and the exposure projection."""
from __future__ import annotations

import hashlib
import sys
import types
from pathlib import Path

import pytest
import yaml

from boxmunge import caddy, reserved_hosts
from boxmunge.api import policy
from boxmunge.identity import auth_sites, caddy_gate
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest
from tests.identity import caddy_gate_cases as c

# A manifest without identity: catch-all, prefix, string-form and unrouted
# services. The digests are of the output of the 0.13.5 generator.
PLAIN = {"project": "blog", "hosts": ["blog.example.com", "*.blog.example.org"],
         "services": {"web": {"port": 8080, "routes": [{"path": "/"}, {"path": "/api/*"}, "/static*"]},
                      "worker": {"port": 1}, "admin": {"port": 9000, "routes": [{"path": "/admin*"}]}}}
GOLDEN = {
    ("production", None): "c76a32650cf8ad9130c9f64928e5df7f0f49fa0b0a7fdfd26847224eb46ef36d",
    ("staging", None): "f682b57ea590d658da5ae2a88dac5c4b845f7e455d4c86a2421561c505c4a1e8",
    ("staging", ("u", "$2a$14$h")): "90b421e291381f380aed86ea7139e1c0585a9f615bcaea6f4c4f24b67797a65c",
}


@pytest.mark.parametrize("which,auth", list(GOLDEN))
def test_no_byte_change_without_identity(which, auth):
    text = (caddy.generate_caddy_config(PLAIN) if which == "production"
            else caddy.generate_staging_caddy_config(PLAIN, *((auth,) if auth else ())))
    assert hashlib.sha256(text.encode()).hexdigest() == GOLDEN[(which, auth)]


def test_no_identity_code_runs_without_identity(monkeypatch):
    monkeypatch.setitem(sys.modules, "boxmunge.identity.manifest", None)   # import would fail
    caddy.generate_caddy_config(PLAIN)
    assert caddy_gate.spec_of(PLAIN) is None


# --- auth-host sites ----------------------------------------------------------

def test_auth_site_serves_only_r():
    text = auth_sites.generate(["auth.example.com", "auth.example.org", "auth.example.com"])
    assert text.count("auth.example.com {") == 1 and "auth.example.org {" in text
    site = text[:text.index("auth.example.org {")]
    lines = site.split("\n")
    handles = [l for l in lines if l.startswith("    handle")]
    assert handles == ["    handle /r/* {", "    handle {"]
    assert f'        respond "{auth_sites.NOT_FOUND}" 404' in lines
    assert f"        reverse_proxy {caddy_gate.FRONT_UPSTREAM} {{" in lines
    for header in ("X-Idp-Proxy {file./etc/caddy/idp/proxy-token}", "X-Forwarded-For {client_ip}",
                   "X-Forwarded-Proto https", "Host {host}"):
        assert f"            header_up {header}" in lines
    assert "-Authorization" not in site          # the token endpoint takes client_secret_basic
    assert 'request>uri regexp "^([^?]{0,1000}).*$"' in site


@pytest.mark.parametrize("hosts", [[], ["Auth.Example.com"], ["auth.example.com:443"], ["*.example.com"]])
def test_auth_site_refuses_bad_hosts(hosts):
    with pytest.raises(ValueError):
        auth_sites.generate(hosts)


# --- reserved hosts -----------------------------------------------------------

@pytest.fixture
def box(tmp_path: Path) -> BoxPaths:
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    return paths


def _realms(monkeypatch, result):
    fake = types.ModuleType("boxmunge.identity.realms")
    def auth_hosts(paths):
        if isinstance(result, Exception):
            raise result
        return result
    fake.auth_hosts = auth_hosts
    monkeypatch.setitem(sys.modules, "boxmunge.identity.realms", fake)


def test_auth_hosts_are_reserved(box, monkeypatch):
    (box.config / "identity").mkdir()
    (box.config / "identity" / "realms.json").write_text("{}")
    _realms(monkeypatch, {"auth.example.com": "shop"})
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com", "AUTH.example.com."])
    assert why and "sign-in host of identity realm shop" in why and "identity retire shop" in why


def test_no_realms_file_reads_nothing(box, monkeypatch):
    _realms(monkeypatch, StateError("must not be read"))
    assert reserved_hosts.held(box) == {}


def test_unreadable_realms_refuses(box, monkeypatch):
    (box.config / "identity").mkdir()
    (box.config / "identity" / "realms.json").write_text("{}")
    _realms(monkeypatch, StateError("realms.json is not root's"))
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com"])
    assert why and "realms.json is not root's" in why and "identity auth hosts" in why


# --- the Caddy approval probe hook ---------------------------------------------

def _ledger(monkeypatch, digest: str):
    monkeypatch.setattr(caddy_digest, "read_ledger", lambda paths, target: types.SimpleNamespace(services={}))
    monkeypatch.setattr(caddy_digest, "overlay_images",
                        lambda ledger: {"caddy": f"docker.io/library/caddy@sha256:{digest * 64}"})


@pytest.fixture
def caddy_box(box):
    box.caddy.mkdir()
    return box


def _probe(monkeypatch, failures):
    calls = []
    fake = types.ModuleType("boxmunge.identity.gate_probe")
    fake.probe_caddy_image = lambda paths, image: (calls.append(image), failures)[1]
    monkeypatch.setitem(sys.modules, "boxmunge.identity.gate_probe", fake)
    return calls


def _use_identity(box):
    (box.config / "identity").mkdir(exist_ok=True)
    (box.config / "identity" / "realms.json").write_text("{}")


def test_probe_not_run_without_identity(caddy_box, monkeypatch):
    calls = _probe(monkeypatch, ["must not run"])
    _ledger(monkeypatch, "a")
    caddy_digest.render(caddy_box)
    assert calls == []


def test_probe_runs_before_a_new_digest_and_refuses_on_failure(caddy_box, monkeypatch):
    _use_identity(caddy_box)
    _ledger(monkeypatch, "a")
    _probe(monkeypatch, [])
    path = caddy_digest.render(caddy_box)
    before = path.read_bytes()
    calls = _probe(monkeypatch, ["two X-Forwarded-For entries reached front"])
    _ledger(monkeypatch, "b")
    with pytest.raises(StateError, match="failed the identity gate probe.*two X-Forwarded-For"):
        caddy_digest.render(caddy_box)
    assert calls == [f"docker.io/library/caddy@sha256:{'b' * 64}"]
    assert path.read_bytes() == before                  # Caddy keeps its digest


def test_probe_passes_and_same_digest_is_not_reprobed(caddy_box, monkeypatch):
    _use_identity(caddy_box)
    calls = _probe(monkeypatch, [])
    _ledger(monkeypatch, "b")
    path = caddy_digest.render(caddy_box)
    caddy_digest.render(caddy_box)
    assert len(calls) == 1
    assert yaml.safe_load(path.read_text())["services"]["caddy"]["image"].endswith("b" * 64)


def test_seed_path_does_not_probe_first(caddy_box, monkeypatch):
    _use_identity(caddy_box)
    calls = _probe(monkeypatch, ["must not run"])
    _ledger(monkeypatch, "c")
    caddy_digest.render(caddy_box, probe_first=False)
    assert calls == []


# --- exposure projection ----------------------------------------------------------

def _projection(manifest):
    effective = {"services": {"web": {"image": "x"}}}
    return policy.projection(manifest, effective, [effective], hooks={}, caddy="h")


def test_projection_unchanged_without_identity():
    assert "gates" not in _projection(PLAIN)


def test_projection_names_gates(monkeypatch):
    c.install(monkeypatch, c.spec())
    p = _projection(c.manifest())
    assert p["gates"] == {"web /admin*": {"roles": ["admin"], "route_id": "g-50593ac22e94aef485e2"},
                          "live /ws*": {"roles": [], "route_id": c.pinned_route_id("live", "/ws*")}}
    c.install(monkeypatch, c.spec(ws=False))
    after = _projection(c.manifest(ws=False))
    assert "policy.gates.live /ws*" in policy.differences(p, after)
