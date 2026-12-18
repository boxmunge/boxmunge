# SPDX-License-Identifier: Apache-2.0
"""Caddy's traffic metrics: global options plus a unix-socket-only site, applied in place."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from boxmunge import caddy_metrics_config, cdn_trust
from boxmunge.cdn_trust import CaddyfileShape, CdnTrust, with_trust
from boxmunge.caddy_metrics_config import GLOBAL_REGION, SITE_REGION, with_metrics
from boxmunge.docker import CaddyConfigRejected

CADDYFILE = "{\n    cert_issuer acme\n}\n\nimport /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n"
REPO = Path(__file__).resolve().parents[1]


def test_regions_land_inside_and_just_after_the_global_options():
    text = with_metrics(CADDYFILE)
    lines = text.split("\n")
    close = lines.index("}")
    assert lines[close - len(GLOBAL_REGION):close] == GLOBAL_REGION
    assert lines[close + 1:close + 1 + len(SITE_REGION)] == SITE_REGION
    assert "    bind unix//run/boxmunge-metrics/metrics.sock" in lines
    assert text.endswith("import /etc/caddy/sites/*.conf\n")


def test_no_tcp_listener_is_ever_written():
    assert SITE_REGION[1] == "http://boxmunge-metrics {"           # no port in the address
    assert [line.strip() for line in SITE_REGION if line.strip().startswith("bind")] == [
        "bind unix//run/boxmunge-metrics/metrics.sock"]
    assert "admin" not in "\n".join(GLOBAL_REGION + SITE_REGION)


def test_with_metrics_and_the_cdn_region_never_trade_places():
    text = with_metrics(with_trust(CADDYFILE, None))
    assert with_metrics(text) == text and with_trust(text, None) == text
    behind_cdn = with_trust(text, CdnTrust(("198.51.100.0/24",), "X-Client-IP"))
    assert with_metrics(behind_cdn) == behind_cdn
    assert with_trust(with_metrics(with_trust(CADDYFILE, None)), None) == with_metrics(with_trust(CADDYFILE, None))


def test_an_edited_region_is_put_back_where_it_is():
    text = with_metrics(CADDYFILE).replace("        per_host\n", "")
    assert with_metrics(text) == with_metrics(CADDYFILE)


@pytest.mark.parametrize("text, problem", [
    ("example.com {\n}\n", "global options"),
    (with_metrics(CADDYFILE) + "\n" + "\n".join(SITE_REGION) + "\n", "more than once"),
    (CADDYFILE + SITE_REGION[-1] + "\n", "without its start"),
])
def test_a_caddyfile_of_another_shape_is_refused(text, problem):
    with pytest.raises(CaddyfileShape, match=problem):
        with_metrics(text)


@pytest.fixture
def box(paths, monkeypatch):
    paths.caddy.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text(CADDYFILE)
    paths.reloads = []
    monkeypatch.setattr(caddy_metrics_config, "caddy_reload_locked", lambda *a: paths.reloads.append(a))
    return paths


def test_apply_writes_once_and_reloads(box):
    assert caddy_metrics_config.apply(box) is True
    assert box.caddyfile.read_text() == with_metrics(CADDYFILE) and len(box.reloads) == 1
    assert caddy_metrics_config.apply(box) is False and len(box.reloads) == 1


def test_a_caddy_that_refuses_metrics_gets_its_old_caddyfile_back(box, monkeypatch):
    def refuse(*a):
        raise CaddyConfigRejected("unrecognized global option: metrics", [], "")
    monkeypatch.setattr(caddy_metrics_config, "caddy_reload_locked", refuse)
    with pytest.raises(caddy_metrics_config.MetricsConfigError, match="left as it was"):
        caddy_metrics_config.apply(box)
    assert box.caddyfile.read_text() == CADDYFILE


def test_compose_mounts_the_metrics_volume_and_publishes_no_new_port():
    compose = yaml.safe_load((REPO / "caddy" / "compose.yml").read_text())
    caddy = compose["services"]["caddy"]
    assert "caddy_metrics:/run/boxmunge-metrics" in caddy["volumes"]
    assert "caddy_metrics" in compose["volumes"]
    assert caddy["ports"] == ["80:80", "443:443"]


def test_install_applies_metrics_after_caddy_is_recreated():
    install = (REPO / "install.sh").read_text()
    assert install.index("\nrefresh_caddy\n") < install.index("\napply_caddy_metrics\n")
    assert "_caddy-metrics-apply" in install


def test_cdn_apply_keeps_the_metrics_region_where_it_is(box, monkeypatch):
    monkeypatch.setattr(cdn_trust, "caddy_reload_locked", lambda *a: None)
    box.config_file.write_text(yaml.safe_dump({"hostname": "box.example.com"}))
    caddy_metrics_config.apply(box)
    cdn_trust.apply(box, allowlist=box.root / "absent" / "allowlist.yaml")
    after_both = box.caddyfile.read_text()
    assert caddy_metrics_config.apply(box) is False
    cdn_trust.apply(box, allowlist=box.root / "absent" / "allowlist.yaml")
    assert box.caddyfile.read_text() == after_both
