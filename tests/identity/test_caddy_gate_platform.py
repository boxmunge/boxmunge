"""P2 beyond the project site: no change for manifests without identity, the
root-owned auth-host sites, auth hosts reserved, the Caddy-approval probe
hook and the exposure projection."""
from __future__ import annotations

import hashlib
import inspect
import os
import sys
import types
from pathlib import Path

import pytest
import yaml

from boxmunge import caddy, reserved_hosts
from boxmunge.api import policy
from boxmunge.identity import auth_host_list, auth_sites, caddy_gate, gate_probe, realms
from boxmunge.identity.membership import gate_route_id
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


def _save_realm(box, auth_host="auth.example.com"):
    data = realms.empty()
    entry = realms.new_entry("rlm_01jf00000000000000000000aa", auth_host, 1)
    entry["members"]["shop"] = realms.new_member("cl_01jf00000000000000000000aa", None)
    data["realms"]["shop"] = entry
    realms.save(box, data)


def test_auth_hosts_are_reserved(box):
    _save_realm(box)
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com", "AUTH.example.com."])
    assert why and "sign-in host of identity realm shop" in why and "identity retire shop" in why


def test_derived_list_is_written_with_realms(box):
    _save_realm(box)
    listed = auth_host_list.path(box)
    assert os.stat(listed).st_mode & 0o777 == 0o640
    assert auth_host_list.read(box) == {"auth.example.com": "shop"}
    before = listed.stat().st_mtime_ns
    _save_realm(box)                                  # same hosts: not rewritten
    assert listed.stat().st_mtime_ns == before
    _save_realm(box, "login.example.com")
    assert auth_host_list.read(box) == {"login.example.com": "shop"}
    realms.save_realm(box, "shop", None)
    assert auth_host_list.read(box) == {}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads through any mode")
def test_held_as_a_non_owner_still_sees_auth_hosts(box):
    """As deploy: realms.json's 0700 directory cannot be entered at all."""
    _save_realm(box)
    os.chmod(realms.identity_dir(box), 0)
    try:
        why = reserved_hosts.refusal(box, "blog", ["auth.example.com"])
    finally:
        os.chmod(realms.identity_dir(box), 0o700)
    assert why and "sign-in host of identity realm shop" in why


def test_no_list_reads_nothing(box):
    assert reserved_hosts.held(box) == {}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads through any mode")
def test_unreadable_list_refuses(box):
    _save_realm(box)
    os.chmod(auth_host_list.path(box), 0)
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com"])
    assert why and "cannot be read" in why and "identity auth hosts" in why


def test_linked_list_refuses(box, tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text('{"schema_version": 1, "auth_hosts": {}}')
    auth_host_list.path(box).symlink_to(target)
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com"])
    assert why and "cannot be read" in why


@pytest.mark.parametrize("body", ['{"schema_version": 1}', "[]", "{", '{"schema_version": 2, "auth_hosts": {}}',
                                  '{"schema_version": 1, "auth_hosts": {"a.example.com": 3}}'])
def test_malformed_list_refuses(box, body):
    auth_host_list.path(box).write_text(body)
    why = reserved_hosts.refusal(box, "blog", ["blog.example.com"])
    assert why and auth_host_list.NAME in why and "identity reconcile" in why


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
    """P4's probe_caddy_image(paths, image) -> list[str], its sandbox replaced."""
    calls = []
    monkeypatch.setattr(gate_probe, "probe_caddy_image",
                        lambda paths, image: (calls.append(image), failures)[1])
    return calls


def _use_identity(box):
    _save_realm(box)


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


def test_http3_off_override_is_read_back_on_every_render(caddy_box, monkeypatch):
    """NO_HTTP3_PORTS writes Compose's `!override` tag: the next render's
    probe check and running_image must read it, not refuse it."""
    _use_identity(caddy_box)
    caddy_box.config_file.parent.mkdir(parents=True, exist_ok=True)
    caddy_box.config_file.write_text("hostname: box.example.com\nhttp3: {enabled: false}\n")
    calls = _probe(monkeypatch, [])
    _ledger(monkeypatch, "a")
    path = caddy_digest.render(caddy_box)
    assert "ports: !override" in path.read_text()
    caddy_digest.render(caddy_box)                       # same digest: read back, no probe
    assert len(calls) == 1
    _ledger(monkeypatch, "b")
    caddy_digest.render(caddy_box)                       # new digest: probed, then written
    assert calls[-1] == f"docker.io/library/caddy@sha256:{'b' * 64}" and len(calls) == 2
    doc = caddy_digest.load_override(path.read_text())
    assert doc["services"]["caddy"]["ports"] == ["80:80", "443:443"]
    assert gate_probe.running_image(caddy_box) == f"docker.io/library/caddy@sha256:{'b' * 64}"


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


def test_projection_names_gates():
    p = _projection(c.manifest())
    assert p["gates"] == {"web /admin*": {"roles": ["admin"], "route_id": "g-50593ac22e94aef485e2"},
                          "live /ws*": {"roles": [], "route_id": gate_route_id("live", "/ws*")}}
    after = _projection(c.manifest(ws=False))
    assert "policy.gates.live /ws*" in policy.differences(p, after)


def test_probe_signature_matches_the_hook():
    """caddy_digest calls probe_caddy_image(paths, image) and joins the result."""
    sig = inspect.signature(gate_probe.probe_caddy_image)
    assert list(sig.parameters)[:2] == ["paths", "image"]
    assert all(p.default is not p.empty for p in list(sig.parameters.values())[2:])
    assert sig.return_annotation in (list[str], "list[str]")
