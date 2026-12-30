"""Hosts behind a CDN: Caddy trusts the CDN's ranges and CrowdSec sees the visitor."""
from __future__ import annotations

import pytest
import yaml

from boxmunge import cdn_trust
from boxmunge.config_values import cdn_problem
from boxmunge.docker import CaddyConfigRejected
from boxmunge.health_checks.cdn_trust import check_cdn_trust
from boxmunge.project_registry import add_project

CADDYFILE = "{\n    email ops@example.com\n    cert_issuer acme\n}\n\nimport /etc/caddy/sites/*.conf\n"
CDN = {"trusted_proxies": ["198.51.100.0/24", "2001:db8::/32"], "client_ip_header": "X-Client-IP"}


def _config(paths, **extra) -> None:
    paths.config_file.write_text(yaml.safe_dump(
        {"hostname": "box.example.com", **extra}))


@pytest.fixture
def box(paths, monkeypatch):
    paths.caddy.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text(CADDYFILE)
    reloads = []
    monkeypatch.setattr(cdn_trust, "caddy_reload_locked", lambda *a: reloads.append(a))
    monkeypatch.setattr(cdn_trust.subprocess, "run", lambda *a, **k: reloads.append(("crowdsec",)))
    paths.reloads = reloads
    paths.allowlist = paths.root / "crowdsec" / "allowlist.yaml"
    paths.allowlist.parent.mkdir()
    return paths


def test_the_cdn_block_goes_into_the_global_options(box) -> None:
    _config(box, cdn=CDN)
    changed = cdn_trust.apply(box, allowlist=box.allowlist)
    text = box.caddyfile.read_text()
    assert changed == ["the Caddyfile's global options", "CrowdSec's CDN allowlist"]
    assert "        trusted_proxies static 198.51.100.0/24 2001:db8::/32\n" in text
    assert "        client_ip_headers X-Client-IP\n    }" in text
    assert text.index("client_ip_headers") < text.index("}\n\nimport")
    assert "cert_issuer acme" in text and text.endswith("import /etc/caddy/sites/*.conf\n")
    assert len(box.reloads) == 2


def _servers_blocks(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip() == "servers {")


def test_applying_twice_changes_nothing_and_removing_the_block_removes_the_cdn_lines(box) -> None:
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    assert cdn_trust.apply(box, allowlist=box.allowlist) == []
    _config(box)
    assert cdn_trust.apply(box, allowlist=box.allowlist) == [
        "the Caddyfile's global options", "CrowdSec's CDN allowlist"]
    text = box.caddyfile.read_text()
    assert "trusted_proxies" not in text and "read_header 10s" in text
    assert _servers_blocks(text) == 1
    assert not box.allowlist.exists()


def test_every_box_gets_the_header_timeout_in_one_servers_block(box) -> None:
    _config(box)
    assert cdn_trust.apply(box, allowlist=box.allowlist) == ["the Caddyfile's global options"]
    text = box.caddyfile.read_text()
    assert "    servers {\n        timeouts {\n            read_header 10s\n        }\n    }\n" in text
    assert "read_body" not in text and "read " not in text.replace("read_header", "")
    assert text.index("read_header") < text.index("}\n\nimport")
    assert len(box.reloads) == 1
    assert cdn_trust.apply(box, allowlist=box.allowlist) == []


def test_http3_off_drops_h3_from_the_advertised_protocols_and_back_on_restores_it(box) -> None:
    _config(box, http3={"enabled": False})
    cdn_trust.apply(box, allowlist=box.allowlist)
    text = box.caddyfile.read_text()
    assert "        protocols h1 h2\n" in text and _servers_blocks(text) == 1
    assert cdn_trust.apply(box, allowlist=box.allowlist) == []
    _config(box, http3={"enabled": True})
    cdn_trust.apply(box, allowlist=box.allowlist)
    assert "protocols" not in box.caddyfile.read_text().replace("protocols only with http3 off", "")


def test_the_timeout_and_the_cdn_lines_share_one_servers_block_in_either_order(box) -> None:
    _config(box)
    cdn_trust.apply(box, allowlist=box.allowlist)      # timeout first, then the cdn lines
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    after_cdn = box.caddyfile.read_text()
    assert _servers_blocks(after_cdn) == 1
    assert "read_header 10s" in after_cdn and "trusted_proxies_strict" in after_cdn
    fresh = CADDYFILE.replace("}\n\nimport", "\n".join(cdn_trust.trust_region(
        cdn_trust.cdn_trust({"cdn": CDN}))) + "\n}\n\nimport", 1)
    box.caddyfile.write_text(fresh)                    # cdn lines first, then re-applied
    assert cdn_trust.apply(box, allowlist=box.allowlist) == []
    assert box.caddyfile.read_text() == after_cdn


def test_a_caddyfile_from_before_the_timeout_is_updated_in_place(box) -> None:
    _config(box, cdn=CDN)
    old = ["{", "    email ops@example.com", cdn_trust.BEGIN, "    servers {",
           "        trusted_proxies static 198.51.100.0/24 2001:db8::/32",
           "        trusted_proxies_strict", "        client_ip_headers X-Client-IP",
           "    }", cdn_trust.END, "}", "", "import /etc/caddy/sites/*.conf", ""]
    box.caddyfile.write_text("\n".join(old))
    cdn_trust.apply(box, allowlist=box.allowlist)
    text = box.caddyfile.read_text()
    assert _servers_blocks(text) == 1 and "read_header 10s" in text
    assert text.count(cdn_trust.BEGIN) == 1


def test_the_allowlist_names_the_cdn_ranges(box) -> None:
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    doc = yaml.safe_load(box.allowlist.read_text())
    assert doc["whitelist"]["cidr"] == ["198.51.100.0/24", "2001:db8::/32"]


def test_a_caddyfile_caddy_refuses_is_put_back(box, monkeypatch) -> None:
    _config(box, cdn=CDN)

    def refuse(*a):
        raise CaddyConfigRejected("bad", [], "")
    monkeypatch.setattr(cdn_trust, "caddy_reload_locked", refuse)
    with pytest.raises(cdn_trust.CdnTrustError, match="left as it was"):
        cdn_trust.apply(box, allowlist=box.allowlist)
    assert box.caddyfile.read_text() == CADDYFILE
    assert not box.allowlist.exists()


def test_a_caddyfile_without_a_global_block_is_left_as_it_is_and_reported(box) -> None:
    box.caddyfile.write_text("example.com {\n}\n")
    _config(box, cdn=CDN)
    with pytest.raises(cdn_trust.CaddyfileShape, match="by hand"):
        cdn_trust.apply(box, allowlist=box.allowlist)
    assert box.caddyfile.read_text() == "example.com {\n}\n"


def test_the_generated_block_ignores_a_client_chosen_entry_of_a_multi_value_header(box) -> None:
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    lines = [line.strip() for line in box.caddyfile.read_text().splitlines()]
    assert lines.index("trusted_proxies_strict") == lines.index(
        "trusted_proxies static 198.51.100.0/24 2001:db8::/32") + 1


def test_the_edit_and_the_reload_happen_under_one_hold_of_the_caddy_lock(box, monkeypatch) -> None:
    from contextlib import contextmanager
    held = []

    @contextmanager
    def lock(_dir):
        held.append("in")
        yield
        held.append("out")
    monkeypatch.setattr(cdn_trust, "caddy_config_lock", lock)
    monkeypatch.setattr(cdn_trust, "caddy_reload_locked", lambda *a: held.append("reload"))
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    assert held == ["in", "reload", "out"]


def test_a_caddyfile_with_the_managed_lines_twice_is_an_error_not_half_edited(box) -> None:
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    twice = box.caddyfile.read_text().replace(
        "}\n\nimport", "\n".join(cdn_trust.trust_region(cdn_trust.cdn_trust({"cdn": CDN}))) +
        "\n}\n\nimport", 1)
    box.caddyfile.write_text(twice)
    with pytest.raises(cdn_trust.CaddyfileShape, match="more than once"):
        cdn_trust.apply(box, allowlist=box.allowlist)
    assert box.caddyfile.read_text() == twice


@pytest.mark.parametrize("rng", ["0.0.0.0/0", "::/0", "1.0.0.0/7", "2001::/15"])
def test_a_range_that_trusts_nearly_everyone_is_refused(rng) -> None:
    problem = cdn_problem({"trusted_proxies": [rng], "client_ip_header": "X-Client-IP"})
    assert problem is not None and "shorter than" in problem


def test_the_shortest_allowed_ranges_are_accepted() -> None:
    assert cdn_problem({"trusted_proxies": ["10.0.0.0/8", "2001::/16"],
                        "client_ip_header": "X-Client-IP"}) is None


def test_health_warns_when_crowdsec_is_installed_but_the_allowlist_is_missing(
        box, monkeypatch) -> None:
    _config(box, cdn=CDN)
    _proxied_project(box)
    cdn_trust.apply(box, allowlist=box.allowlist)
    monkeypatch.setattr(cdn_trust, "ALLOWLIST", box.allowlist)
    assert check_cdn_trust(box).status == "ok"
    box.allowlist.unlink()
    check = check_cdn_trust(box)
    assert check.status == "warn" and "allowlist" in check.detail


@pytest.mark.parametrize("value", [
    {"trusted_proxies": ["198.51.100.0/24"]},
    {"trusted_proxies": [], "client_ip_header": "X-Client-IP"},
    {"trusted_proxies": ["not-a-range"], "client_ip_header": "X-Client-IP"},
    {"trusted_proxies": ["198.51.100.0/24"], "client_ip_header": "X-A\n}"},
    {"trusted_proxies": ["198.51.100.0/24"], "client_ip_header": "X-A X-B"},
    ["198.51.100.0/24"],
])
def test_a_wrong_cdn_block_is_a_config_problem(value) -> None:
    assert cdn_problem(value) is not None
    assert cdn_problem(CDN) is None


def _proxied_project(paths, proxied=True) -> None:
    add_project("myapp", paths)
    paths.project_dir("myapp").mkdir(parents=True)
    manifest = {"schema_version": 2, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "project": "myapp",
                "source": "bundle", "hosts": ["www.example.com"],
                "services": {"web": {"port": 80, "routes": [{"path": "/"}]}}}
    if proxied:
        manifest["proxied_hosts"] = ["www.example.com"]
    paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))


def test_health_warns_of_proxied_hosts_nobody_told_caddy_to_trust(box) -> None:
    _config(box)
    _proxied_project(box)
    check = check_cdn_trust(box)
    assert check.status == "warn"
    assert "www.example.com" in check.detail and "_caddy-trust-apply" in check.detail


def test_health_is_ok_with_no_proxied_host_and_no_block(box) -> None:
    _config(box)
    _proxied_project(box, proxied=False)
    assert check_cdn_trust(box).status == "ok"


def test_health_warns_until_the_block_is_applied_then_is_ok(box) -> None:
    _config(box, cdn=CDN)
    _proxied_project(box)
    assert check_cdn_trust(box).status == "warn"
    cdn_trust.apply(box, allowlist=box.allowlist)
    assert check_cdn_trust(box).status == "ok"


def test_crowdsec_reads_the_client_address_caddy_settled_on() -> None:
    from pathlib import Path
    script = (Path(__file__).resolve().parents[1] / "bootstrap" / "crowdsec-acquis.sh").read_text()
    assert 'meta: source_ip\n    expression: JsonExtract(evt.Line.Raw, "request.client_ip")' in script


@pytest.mark.parametrize("rng", ["::ffff:0:0/96", "::ffff:0:0/95", "::/16", "::/0", "::/8"])
def test_a_v6_range_covering_the_v4_mapped_addresses_is_refused(rng) -> None:
    problem = cdn_problem({"trusted_proxies": [rng], "client_ip_header": "X-Client-IP"})
    assert problem is not None and ("IPv4-mapped" in problem or "shorter than" in problem)


def test_real_cdn_ranges_are_accepted() -> None:
    ranges = ["173.245.48.0/20", "103.21.244.0/22", "104.16.0.0/13", "172.64.0.0/13",
              "2400:cb00::/32", "2606:4700::/32", "2a06:98c0::/29", "2c0f:f248::/32"]
    assert cdn_problem({"trusted_proxies": ranges, "client_ip_header": "CF-Connecting-IP"}) is None


def test_gate_on_a_cdn_trusted_box_forwards_the_resolved_client_address(box):
    from boxmunge.ui_caddy import generate
    _config(box, cdn=CDN)
    cdn_trust.apply(box, allowlist=box.allowlist)
    assert "trusted_proxies_strict" in box.caddyfile.read_text()
    assert "client_ip_headers X-Client-IP" in box.caddyfile.read_text()
    site = generate("auth.example.com", {"ui.example.com": "dashboard"}, "a" * 64, {})
    assert site.count("header_up X-Real-IP {client_ip}") == 3
    assert "header_up X-Real-IP {remote_host}" not in site


def test_a_failed_crowdsec_reload_puts_the_allowlist_back_so_the_next_run_reloads(tmp_path, monkeypatch) -> None:
    import subprocess
    allowlist = tmp_path / "s02-enrich" / "cdn.yaml"
    allowlist.parent.mkdir()
    monkeypatch.setattr(cdn_trust, "load_config", lambda *a, **k: {})
    monkeypatch.setattr(cdn_trust, "cdn_trust", lambda c: object())
    monkeypatch.setattr(cdn_trust, "http3_enabled", lambda c: True)
    monkeypatch.setattr(cdn_trust, "_apply_caddyfile", lambda *a: False)
    monkeypatch.setattr(cdn_trust, "allowlist_text", lambda t: "new\n")

    def fail(argv, **k):
        raise subprocess.CalledProcessError(1, argv)
    monkeypatch.setattr(cdn_trust.subprocess, "run", fail)
    for before in (None, "old\n"):
        if before:
            allowlist.write_text(before)
        for _ in range(2):
            with pytest.raises(cdn_trust.CdnTrustError, match="was not applied"):
                cdn_trust.apply(object(), allowlist=allowlist)
            assert (allowlist.read_text() if allowlist.exists() else None) == before
    monkeypatch.setattr(cdn_trust.subprocess, "run", lambda *a, **k: None)
    assert cdn_trust.apply(object(), allowlist=allowlist) == ["CrowdSec's CDN allowlist"]
    assert allowlist.read_text() == "new\n"
