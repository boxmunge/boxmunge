# SPDX-License-Identifier: Apache-2.0
"""Caddy's traffic metrics: global options plus a unix-socket-only site, applied in place."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from boxmunge import caddy_metrics_config, cdn_trust
from boxmunge.cdn_trust import CaddyfileShape, CdnTrust, with_trust
from boxmunge.caddy_metrics_config import GLOBAL_REGION, SITE_REGION, with_metrics
from boxmunge.docker import CaddyConfigRejected, DockerError, ReservedHostSites
from boxmunge.traffic_shield.caddy_metrics import NoCaddy

CADDYFILE = "{\n    cert_issuer acme\n}\n\nimport /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n"
REPO = Path(__file__).resolve().parents[1]


def test_regions_land_inside_and_just_after_the_global_options():
    text = with_metrics(CADDYFILE)
    lines = text.split("\n")
    close = lines.index("}")
    assert lines[close - len(GLOBAL_REGION):close] == GLOBAL_REGION
    assert lines[close + 1:close + 1 + len(SITE_REGION)] == SITE_REGION
    assert "    bind unix//config/boxmunge-metrics.sock" in lines
    assert text.endswith("import /etc/caddy/sites/*.conf\n")


def test_no_tcp_listener_is_ever_written():
    assert SITE_REGION[1] == "http://boxmunge-metrics {"           # no port in the address
    assert [line.strip() for line in SITE_REGION if line.strip().startswith("bind")] == [
        "bind unix//config/boxmunge-metrics.sock"]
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
    """A box whose Caddy runs with /config mounted and reloads fine, unless a test says otherwise."""
    paths.caddy.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text(CADDYFILE)
    paths.reloads = []
    paths.caddy_state = {"mount": True, "running": True}

    def find_socket():
        if paths.caddy_state["mount"] is None:
            raise NoCaddy("there is no boxmunge-caddy container")
        if not paths.caddy_state["mount"]:
            raise LookupError("boxmunge-caddy has nothing mounted at /config")
        return Path("/var/lib/docker/volumes/caddy_caddy_config/_data/boxmunge-metrics.sock")
    monkeypatch.setattr(caddy_metrics_config, "find_socket", find_socket)
    monkeypatch.setattr(caddy_metrics_config, "container_running", lambda name: paths.caddy_state["running"])
    monkeypatch.setattr(caddy_metrics_config, "caddy_reload_locked", lambda *a: paths.reloads.append(a))
    return paths


def failing_reload(box, monkeypatch, error):
    def reload(*a):
        box.reloads.append(a)
        raise error
    monkeypatch.setattr(caddy_metrics_config, "caddy_reload_locked", reload)


def test_an_upgrade_with_caddy_recreated_writes_once_and_reloads(box):
    assert caddy_metrics_config.apply(box) is True
    assert box.caddyfile.read_text() == with_metrics(CADDYFILE) and len(box.reloads) == 1
    assert caddy_metrics_config.apply(box) is False and len(box.reloads) == 1


def test_a_caddy_without_the_config_mount_is_refused_before_any_edit(box):
    """compose up was refused, so the old container still runs: the Caddyfile
    stays as it was, so restarting that container starts every site as before."""
    box.caddy_state["mount"] = False
    with pytest.raises(caddy_metrics_config.MetricsConfigError, match="not changed"):
        caddy_metrics_config.apply(box)
    assert box.caddyfile.read_text() == CADDYFILE and box.reloads == []


@pytest.mark.parametrize("error, says", [
    (CaddyConfigRejected("unrecognized global option: metrics", [], ""), "older than 2.9"),
    (ReservedHostSites("shop.conf names ui.example.com", [], ""), "reserved host"),
    (DockerError("listen unix /config/boxmunge-metrics.sock: bind: read-only file system"), "did not load"),
    (ValueError("/opt/x/caddy is not a box's caddy directory"), "did not load"),
])
def test_any_reload_failure_puts_the_old_caddyfile_back(box, monkeypatch, error, says):
    failing_reload(box, monkeypatch, error)
    with pytest.raises(caddy_metrics_config.MetricsConfigError, match=says) as refused:
        caddy_metrics_config.apply(box)
    assert "put back as it was" in str(refused.value)
    assert box.caddyfile.read_text() == CADDYFILE       # a later restart or reload loads the old file


def test_a_failure_after_caddy_loaded_the_new_file_loads_the_old_one_again(box, monkeypatch):
    """caddy_site_guard.after_reload can fail once the new config is loaded."""
    loaded = []

    def reload(*a):
        loaded.append(box.caddyfile.read_text())
        if len(loaded) == 1:
            raise ReservedHostSites("after reload: shop.conf names ui.example.com", [], "")
    monkeypatch.setattr(caddy_metrics_config, "caddy_reload_locked", reload)
    with pytest.raises(caddy_metrics_config.MetricsConfigError, match="reserved host"):
        caddy_metrics_config.apply(box)
    assert loaded == [with_metrics(CADDYFILE), CADDYFILE]
    assert box.caddyfile.read_text() == loaded[-1]          # running config and file agree


def test_a_second_failed_reload_is_named_in_the_error(box, monkeypatch):
    failing_reload(box, monkeypatch, DockerError("compose exec failed"))
    with pytest.raises(caddy_metrics_config.MetricsConfigError, match="failed too"):
        caddy_metrics_config.apply(box)
    assert box.caddyfile.read_text() == CADDYFILE and len(box.reloads) == 2


def test_an_unexpected_reload_error_still_puts_the_file_back_and_is_raised(box, monkeypatch):
    failing_reload(box, monkeypatch, RuntimeError("bug"))
    with pytest.raises(RuntimeError):
        caddy_metrics_config.apply(box)
    assert box.caddyfile.read_text() == CADDYFILE


def test_a_fresh_install_with_no_caddy_yet_writes_the_file_for_its_start(box):
    box.caddy_state["mount"] = None
    assert caddy_metrics_config.apply(box) is True
    assert box.caddyfile.read_text() == with_metrics(CADDYFILE) and box.reloads == []


def test_a_stopped_caddy_with_the_mount_keeps_the_file_for_its_start(box, monkeypatch, capsys):
    box.caddy_state["running"] = False
    failing_reload(box, monkeypatch, DockerError("Caddy is not running"))
    assert caddy_metrics_config.apply(box) is True
    assert box.caddyfile.read_text() == with_metrics(CADDYFILE)
    assert "loads it when it starts" in capsys.readouterr().out


def test_the_socket_lives_in_the_config_volume_every_release_mounts():
    """An older bundle's compose (a downgrade) recreates Caddy with /config
    still mounted, so the listener region never stops Caddy starting."""
    compose = yaml.safe_load((REPO / "caddy" / "compose.yml").read_text())
    caddy = compose["services"]["caddy"]
    assert "caddy_config:/config" in caddy["volumes"]
    assert "    bind unix//config/boxmunge-metrics.sock" in SITE_REGION
    assert caddy["ports"] == ["80:80", "443:443", "443:443/udp"]


def test_misplaced_regions_are_put_back_in_their_places():
    good = with_metrics(with_trust(CADDYFILE, None))
    lines = good.split("\n")
    options = lines[lines.index(GLOBAL_REGION[0]):lines.index(GLOBAL_REGION[-1]) + 1]
    cdn = lines[lines.index(cdn_trust.BEGIN):lines.index(cdn_trust.END) + 1]
    outside = [line for line in lines if line not in options and line not in cdn] + options + cdn
    text = "\n".join(outside)
    assert with_trust(with_metrics(text), None).count(GLOBAL_REGION[0]) == 1
    repaired = with_trust(with_metrics(text), None)
    close = repaired.split("\n").index("}")
    body = repaired.split("\n")[:close]
    assert GLOBAL_REGION[0] in body and cdn_trust.BEGIN in body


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
