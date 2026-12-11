# SPDX-License-Identifier: Apache-2.0
"""Rollback must survive the old shim removing the gate network."""
import json
import os
import stat

import pytest
import yaml

from boxmunge import plugin_host, ui_rollback


@pytest.mark.parametrize("network_config", ["", "    networks: []\n", "    networks: {}\n",
                                           "    networks: [operator-net]\nnetworks:\n  operator-net: {}\n"])
def test_rollback_without_ui_preserves_compose_bytes_and_mtime(paths, monkeypatch, network_config):
    compose = paths.caddy / "compose.yml"
    compose.parent.mkdir(parents=True, exist_ok=True)
    original = ("# Preserve operator formatting\nservices:\n  caddy:\n    image: 'caddy:2-alpine'\n"
                + network_config).encode()
    compose.write_bytes(original)
    os.utime(compose, ns=(1_000_000_000, 1_000_000_000))
    before = compose.stat()
    read = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda path: read(path, owner=os.getuid()))
    monkeypatch.setattr(plugin_host, "docker", lambda *args: b"")

    plugin_host.remove_ingress(paths)

    assert compose.read_bytes() == original
    assert compose.stat().st_mtime_ns == before.st_mtime_ns


@pytest.mark.parametrize("mapping", [True, False])
@pytest.mark.parametrize("attachments,definitions", [(True, True), (True, False), (False, True)])
def test_rollback_removes_last_ui_network_keys(paths, monkeypatch, mapping, attachments, definitions):
    network = "boxmunge-gate-ingress"
    service = {"image": "caddy:2-alpine"}
    if attachments:
        service["networks"] = {network: {}} if mapping else [network]
    original = {"services": {"caddy": service}}
    if definitions:
        original["networks"] = {network: {"external": True}}
    compose = paths.caddy / "compose.yml"
    compose.parent.mkdir(parents=True, exist_ok=True)
    compose.write_text(yaml.safe_dump(original))
    read = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda path: read(path, owner=os.getuid()))
    monkeypatch.setattr(plugin_host, "docker", lambda *args: b"")

    plugin_host.remove_ingress(paths)

    assert yaml.safe_load(compose.read_text()) == {"services": {"caddy": {"image": "caddy:2-alpine"}}}


@pytest.mark.parametrize("running", [True, False, None])
@pytest.mark.parametrize("mapping", [True, False])
def test_rollback_removes_saved_and_live_ui_networks(paths, monkeypatch, running, mapping):
    networks = {"boxmunge-proxy": {}, "operator-net": {"aliases": ["edge"]},
                "boxmunge-gate-ingress": {}, "boxmunge-plugin-dashboard-ingress": {}}
    original = {"services": {"caddy": {"image": "caddy:2-alpine", "environment": {"TOKEN": "keep"},
                                      "networks": networks if mapping else list(networks)}},
                "networks": {name: {"external": True} for name in networks}, "volumes": {"data": {}}}
    compose = paths.caddy / "compose.yml"
    compose.parent.mkdir(parents=True, exist_ok=True)
    compose.write_text(yaml.safe_dump(original))
    compose.chmod(0o640)
    before = compose.stat()
    read = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda path: read(path, owner=os.getuid()))
    attached, calls = dict(networks), []

    def docker(*args):
        calls.append(args)
        if args[0] == "ps":
            return b"caddy-id\n" if running is not None else b""
        if args[0] == "inspect":
            # NetworkSettings persists even for an exited container.
            return json.dumps(attached).encode()
        assert args[:3] == ("network", "disconnect", "--force")
        # The model must already be fixed before teardown can remove a network.
        assert args[3] not in yaml.safe_load(compose.read_text())["networks"]
        del attached[args[3]]
        return b""

    monkeypatch.setattr(plugin_host, "docker", docker)
    plugin_host.remove_ingress(paths)
    expected = {"boxmunge-proxy": {}, "operator-net": {"aliases": ["edge"]}}
    rendered = yaml.safe_load(compose.read_text())
    assert rendered["services"]["caddy"]["networks"] == (expected if mapping else list(expected))
    assert rendered["networks"] == {name: original["networks"][name] for name in expected}
    assert rendered["services"]["caddy"]["environment"] == {"TOKEN": "keep"}
    assert rendered["volumes"] == original["volumes"]
    after = compose.stat()
    assert (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (before.st_uid, before.st_gid, 0o640)
    if running is not None:
        assert attached == expected  # old gate down may now delete all UI networks
    plugin_host.remove_ingress(paths)  # safe after interruption or repeated teardown
    assert len([call for call in calls if call[0] == "network"]) == (2 if running is not None else 0)


def test_rollback_removes_only_generated_plugin_containers_and_keeps_files(paths, monkeypatch):
    monkeypatch.setattr(ui_rollback.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_rollback, "installed", lambda p: {"dashboard": object(), "badge": object()})
    calls = []
    monkeypatch.setattr(ui_rollback, "remove_ingress", lambda p: calls.append(("detach",)))
    for name in ("ui.json", "plugins.yml"):
        (paths.config / name).write_text("keep")
    sites = paths.caddy_ui_sites
    sites.mkdir(parents=True)
    (sites / "ui.conf").write_text("keep")

    def docker(*args):
        calls.append(args)
        if args[0] == "ps":
            assert "-aq" in args  # stopped plugins must go too
            assert "label=com.docker.compose.service=ui" in args
            name = next(a.split("=", 2)[-1] for a in args if a.startswith("label=com.docker.compose.project="))
            assert f"name=^/boxmunge-plugin-{name}$" in args
            return (name + "-id\n").encode()
        assert args[:2] == ("rm", "--force")
        return b""

    monkeypatch.setattr(ui_rollback, "docker", docker)
    ui_rollback.retire(paths)
    assert calls[0] == ("detach",)
    assert [c for c in calls if c[0] == "rm"] == [("rm", "--force", "dashboard-id"), ("rm", "--force", "badge-id")]
    assert all((paths.config / name).read_text() == "keep" for name in ("ui.json", "plugins.yml"))
    assert (sites / "ui.conf").read_text() == "keep"


def test_rollback_with_no_plugins_or_caddy_is_idempotent(paths, monkeypatch):
    monkeypatch.setattr(ui_rollback.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_host, "docker", lambda *a: b"")
    monkeypatch.setattr(ui_rollback, "docker", lambda *a: pytest.fail("no plugins to remove"))
    ui_rollback.retire(paths)
    ui_rollback.retire(paths)


def test_rollback_is_supervisor_only(paths, monkeypatch):
    monkeypatch.setattr(ui_rollback.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(ui_rollback, "remove_ingress", lambda p: pytest.fail("changed Caddy"))
    with pytest.raises(PermissionError, match="supervisor"):
        ui_rollback.retire(paths)


def test_rollback_propagates_container_cleanup_failure(paths, monkeypatch):
    monkeypatch.setattr(ui_rollback.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_rollback, "remove_ingress", lambda p: None)
    monkeypatch.setattr(ui_rollback, "installed", lambda p: {"dashboard": object()})
    def docker(*args):
        if args[0] == "ps":
            return b"dashboard-id"
        raise ValueError("daemon failed")
    monkeypatch.setattr(ui_rollback, "docker", docker)
    with pytest.raises(ValueError, match="daemon failed"):
        ui_rollback.retire(paths)
