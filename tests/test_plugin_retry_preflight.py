# SPDX-License-Identifier: Apache-2.0
"""A plugin's own project serves no project domain, so a failed install's
leftover project never blocks its retry, or another plugin's install; any
other project whose domains are unknown still does."""
import os

import pytest
import yaml

from boxmunge import plugin_backend, plugin_store
from boxmunge.domain_index import DEPLOYED, UNREADABLE, collect
from boxmunge.plugin_store import PluginStore
from tests.test_plugin_lifecycle import BLOCK, IMAGE, IDENTITY

ENTRY = {"revision": "01M9GB15EZFQAX4DKB6BV88AFT", "grant": {"myapp": "operate"}, "host": "ui.example.com",
         "uid": 62000, "security_view": False, "phase": "failed", "data_limit_bytes": 268435456,
         "release": {"image": IMAGE, "version": "1.2.3", "publisher": IDENTITY.__dict__, "role": "ui"}}


@pytest.fixture
def box(paths, monkeypatch):
    monkeypatch.setattr(plugin_store, "installed", lambda p: PluginStore(p, owner=os.getuid()).read())
    return paths


def _plugin_project(paths, name="dashboard", register=True, **manifest):
    # As plugin install publishes it (plugin_backend._publish_project).
    project = paths.projects / name
    project.mkdir(parents=True)
    doc = {"schema_version": 3, "project": name, "plugin": {**BLOCK, "name": name},
           "services": {"ui": {"port": 8000, "internal": True}}, **manifest}
    (project / "manifest.yml").write_text(yaml.safe_dump(doc))
    if register:
        PluginStore(paths, owner=os.getuid()).write({name: ENTRY})


def _backend(paths):
    backend = plugin_backend.DockerPluginBackend.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host = paths, "auth.example.com"
    paths.caddyfile.parent.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text("{\n    local_certs\n}\n")
    return backend


def test_failed_install_project_lets_the_retry_through_preflight(box, capsys):
    _plugin_project(box)
    entry = {p.project: p for p in collect(box)}["dashboard"]
    assert (entry.state, entry.problem, entry.domains) == (DEPLOYED, None, ())
    _backend(box).preflight("ui.example.com")
    assert "local_certs" in capsys.readouterr().out


@pytest.mark.parametrize("case", ["unregistered", "hosts", "other-name", "registry-unreadable"])
def test_anything_else_without_known_domains_still_blocks(box, monkeypatch, case):
    if case == "unregistered":
        _plugin_project(box, register=False)
    elif case == "hosts":
        _plugin_project(box, hosts="not-a-list")
    elif case == "other-name":
        _plugin_project(box)
        manifest = box.projects / "dashboard" / "manifest.yml"
        doc = yaml.safe_load(manifest.read_text())
        doc["plugin"]["name"] = "other"
        manifest.write_text(yaml.safe_dump(doc))
    else:
        _plugin_project(box)
        monkeypatch.setattr(plugin_store, "installed", lambda p: PluginStore(p).read())  # wrong owner
    assert {p.project: p.state for p in collect(box)}["dashboard"] == UNREADABLE
    with pytest.raises(ValueError, match="A project domain list cannot be read"):
        _backend(box).preflight("ui.example.com")
