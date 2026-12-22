# SPDX-License-Identifier: Apache-2.0
"""health's caddy-ingress row errors when Caddy lacks the dashboard's networks."""
from boxmunge import plugin_host
from boxmunge.health_checks import caddy_ingress as row
from boxmunge.health_checks import ipv6_edge


def _ui(monkeypatch, wanted):
    monkeypatch.setattr(plugin_host, "desired_networks", lambda paths: wanted)


def test_skipped_until_the_ui_is_set_up(paths, monkeypatch):
    _ui(monkeypatch, [])
    assert row.check_caddy_ingress(paths).status == "skip"


def test_ok_when_caddy_is_on_every_network(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks",
                        lambda: {"boxmunge-gate-ingress": {}, "boxmunge-plugin-d-ingress": {}, "x": {}})
    assert row.check_caddy_ingress(paths).status == "ok"


def test_error_names_the_missing_network(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks", lambda: {"boxmunge-gate-ingress": {}})
    check = row.check_caddy_ingress(paths)
    assert check.status == "error"
    assert "boxmunge-plugin-d-ingress" in check.detail and "boxmunge-gate-ingress" not in check.detail
    assert "needs root" in check.detail and "sudo boxmunge-server plugin heal" in check.detail
    assert "over SSH" not in check.detail


def test_error_when_caddy_cannot_be_inspected(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress"])
    def boom():
        raise ipv6_edge._Unknown("no container")
    monkeypatch.setattr(ipv6_edge, "caddy_networks", boom)
    assert row.check_caddy_ingress(paths).status == "error"


def test_the_restore_command_reports_state_and_yaml_errors_as_one_line(monkeypatch, capsys):
    import pytest
    import yaml
    from boxmunge.commands.caddy_ingress_restore_cmd import cmd_caddy_ingress_restore
    from boxmunge.state import StateError
    for exc in (StateError("bad state"), yaml.YAMLError("bad yaml")):
        def boom(paths, exc=exc):
            raise exc
        monkeypatch.setattr(plugin_host, "restore_ingress_networks", boom)
        with pytest.raises(SystemExit) as e:
            cmd_caddy_ingress_restore([])
        assert e.value.code == 1
        assert capsys.readouterr().err.startswith("ERROR: the UI's networks were not put back")


def test_the_shims_incomplete_step_list_ends_in_a_newline():
    """The next log line must not be glued onto the last step."""
    from pathlib import Path
    shim = (Path(__file__).parent.parent / "scripts" / "boxmunge-upgrade").read_text()
    assert """printf '%s\\n' "$SYSTEM_INCOMPLETE" >&2""" in shim
