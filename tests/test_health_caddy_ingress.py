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
    import os
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks", lambda: {"boxmunge-gate-ingress": {}})
    check = row.check_caddy_ingress(paths)
    assert check.status == "error"
    assert "boxmunge-plugin-d-ingress" in check.detail and "boxmunge-gate-ingress" not in check.detail
    assert "reattaches it every 5 minutes" in check.detail and "sudo" not in check.detail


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


def test_root_row_counts_the_tries_and_gives_up_without_a_sudo_chain(paths, monkeypatch):
    import os
    from boxmunge import caddy_ingress_heal
    _ui(monkeypatch, ["boxmunge-gate-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks", lambda: {})
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(caddy_ingress_heal, "failures", lambda p: 1)
    pending = row.check_caddy_ingress(paths).detail
    assert "1 of 3 tries failed so far" in pending and "sudo" not in pending
    monkeypatch.setattr(caddy_ingress_heal, "failures", lambda p: 3)
    monkeypatch.setattr(caddy_ingress_heal, "gave_up", lambda p: True)
    gave_up = row.check_caddy_ingress(paths).detail
    assert "stopped" in gave_up and "sudo" not in gave_up


def _heal_env(paths, monkeypatch, *, attached, written=True):
    import os
    from boxmunge import caddy_ingress_heal, ui_sites
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid())
    monkeypatch.setattr("boxmunge.heal_tries.get_release_semver", lambda: "0.13.7")
    monkeypatch.setattr("boxmunge.root_record.dir_ok", lambda p, create, what: p.upgrade_root.mkdir(exist_ok=True) or True)
    monkeypatch.setattr(ui_sites, "written", lambda p: written)
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks", lambda: dict.fromkeys(attached, {}))
    calls = []
    monkeypatch.setattr(plugin_host, "_persist_ingress_networks", lambda p, wanted: calls.append("compose"))
    import contextlib
    from boxmunge import docker

    @contextlib.contextmanager
    def lock(_dir):
        calls.append("lock")
        yield
        calls.append("unlock")
    monkeypatch.setattr(docker, "caddy_config_lock", lock)
    monkeypatch.setattr(plugin_host, "docker", lambda *a: calls.append(a))
    return caddy_ingress_heal, calls


def test_heal_reattaches_missing_networks_and_persists_them(paths, monkeypatch):
    heal, calls = _heal_env(paths, monkeypatch, attached=["boxmunge-gate-ingress"])
    heal.heal(paths)
    assert calls == ["lock", "compose", ("network", "connect", "boxmunge-plugin-d-ingress", "boxmunge-caddy"), "unlock"]
    assert heal.failures(paths) == 0


def test_heal_does_nothing_without_written_ui_sites_or_when_attached(paths, monkeypatch):
    heal, calls = _heal_env(paths, monkeypatch, attached=[], written=False)
    heal.heal(paths)
    heal, calls2 = _heal_env(paths, monkeypatch, attached=["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    heal.heal(paths)
    assert not any(isinstance(c, tuple) for c in calls + calls2)


def test_heal_gives_up_after_three_failed_tries(paths, monkeypatch):
    heal, calls = _heal_env(paths, monkeypatch, attached=[])
    def boom(*a):
        raise ValueError("no such network")
    monkeypatch.setattr(plugin_host, "docker", boom)
    for expected in (1, 2, 3):
        heal.heal(paths)
        assert heal.failures(paths) == expected
    calls.clear()
    heal.heal(paths)
    assert not any(isinstance(c, tuple) for c in calls) and heal.gave_up(paths)   # given up: no connect


def test_a_fix_by_hand_after_giving_up_resets_the_tries(paths, monkeypatch):
    """Once the networks are back (say by plugin heal), a later fault in the same
    release gets fresh tries, not a stale give-up."""
    heal, calls = _heal_env(paths, monkeypatch, attached=["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    heal.TRIES.record(paths, 3)
    heal.heal(paths)
    assert heal.failures(paths) == 0 and not heal.gave_up(paths)
