# SPDX-License-Identifier: Apache-2.0
"""The auth host is never a host a project serves or a plugin holds, and
changing it moves the gate's sign-in site."""
import json
import os

import pytest

from boxmunge import ui_config
from boxmunge.commands import ui_cmd
from boxmunge.plugin_store import PluginStore
from boxmunge.state import StateError
from tests.test_plugin_lifecycle import Backend, install
from tests.test_plugin_retry_preflight import ENTRY
from tests.test_ui_enable import box  # noqa: F401 (pytest fixture, requested by name)


def _project(paths, name, hosts):
    (paths.projects / name).mkdir(parents=True)
    (paths.projects / name / "manifest.yml").write_text(f"schema_version: 3\nproject: {name}\nhosts: {json.dumps(hosts)}\n")


@pytest.mark.parametrize("hosts,served", [(["auth.example.com"], "auth.example.com"),
                                          (["*.example.com"], "*.example.com")])
def test_setup_refuses_a_host_a_project_serves_exactly_or_by_wildcard(box, hosts, served):  # noqa: F811
    _project(box, "shop", hosts)
    with pytest.raises(StateError, match=f"served by project shop \\({served.replace('*', '[*]')}\\)"):
        ui_config.setup(box, "auth.example.com")
    assert not (box.config / "ui.json").exists() and not list(box.config.glob("ui-*.key"))


def test_setup_refuses_a_plugin_host_and_unreadable_domains(box):  # noqa: F811
    PluginStore(box, owner=os.getuid()).write({"dashboard": {**ENTRY, "host": "auth.example.com"}})
    with pytest.raises(StateError, match="plugin dashboard's UI host"):
        ui_config.setup(box, "auth.example.com")
    (box.config / "plugins.yml").unlink()
    (box.projects / "garbled").mkdir(parents=True)
    (box.projects / "garbled" / "manifest.yml").write_text("hosts: [unclosed\n")
    with pytest.raises(StateError, match="domain list of garbled cannot be read"):
        ui_config.setup(box, "auth.example.com")
    assert not (box.config / "ui.json").exists()


def test_auth_host_set_refuses_a_served_host_and_rerenders_without_plugins(box, monkeypatch):  # noqa: F811
    ui_config.setup(box, "auth.example.com")
    _project(box, "shop", ["shop.example.com"])
    with pytest.raises(StateError, match="served by project shop"):
        ui_config.set_auth_host(box, "shop.example.com")
    assert ui_config.read(box)["auth_host"] == "auth.example.com"
    rerouted = []
    monkeypatch.setattr("boxmunge.plugin_backend.DockerPluginBackend",
                        lambda p, **kw: type("B", (), {"reroute": lambda self, e: rerouted.append(e)})())
    monkeypatch.setattr("boxmunge.api.passkeys.PasskeyStore.listing", lambda self, principal: [])
    # The running gate reads the host map only at start: it is recreated after the sites are written.
    monkeypatch.setattr("boxmunge.platform_services.restart", lambda p: rerouted.append("gate recreated"))
    ui_cmd.run(["auth-host", "set", "login.example.com"], box)
    assert ui_config.read(box)["auth_host"] == "login.example.com" and rerouted == [{}, "gate recreated"]


def test_heal_with_no_active_plugin_still_writes_held_sites(paths, monkeypatch):
    from boxmunge.plugin_lifecycle import PluginManager
    from tests.userns_helpers import ready_box
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    ready_box(paths, monkeypatch)  # plugins need a box remapped as recorded
    paths.audit_log.touch()
    backend = Backend()
    manager = PluginManager(paths, backend, store=PluginStore(paths, owner=os.getuid()))
    install(manager)
    entries = manager.store.entries()
    entries["dashboard"]["phase"] = "installing"  # interrupted
    manager.store.write(entries)
    seen = []
    backend.reroute = lambda e: seen.append({n: x["phase"] for n, x in e.items()})
    manager.heal()
    assert seen == [{"dashboard": "failed"}]  # held, never routed
