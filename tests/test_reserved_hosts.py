# SPDX-License-Identifier: Apache-2.0
"""No project may serve a host the platform holds: the UI sign-in host or a
plugin's UI host. Deploy-type paths refuse; health and the upgrade check
report a project that already does."""
import json
import os
from unittest.mock import patch

import pytest

from tests.userns_helpers import ready_box
from boxmunge import plugin_store, reserved_hosts, ui_config
from boxmunge.commands.deploy import run_deploy
from boxmunge.dns_preflight import dns_pending, release_ready
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_store import PluginStore
from boxmunge.project_registry import add_project
from tests.test_commands.test_deploy import _place_deploy_bundle
from tests.test_plugin_lifecycle import Backend, install

AUTH = "auth.example.com"


@pytest.fixture
def box(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    # Test-owned files stand in for the root-owned ones.
    reader = ui_config.read
    monkeypatch.setattr(ui_config, "read", lambda p, **kw: reader(p, owner=os.getuid()))
    monkeypatch.setattr(plugin_store, "PluginStore", lambda p, **kw: PluginStore(p, owner=os.getuid()))
    ready_box(paths, monkeypatch)  # plugins need a box remapped as recorded
    paths.audit_log.touch()
    return paths


def _auth(paths, host=AUTH):
    (paths.config / "ui.json").write_text(json.dumps({"version": 1, "auth_host": host}))


def _plugin(paths, host):
    backend = Backend()
    backend.default_host = lambda block: host
    install(PluginManager(paths, backend, store=PluginStore(paths, owner=os.getuid())))


@patch("boxmunge.compose_guard.compose_up")
@patch("boxmunge.commands.deploy.caddy_reload")
@pytest.mark.parametrize("holder", ["plugin", "auth"])
def test_install_then_deploy_is_refused(mock_reload, mock_up, box, capsys, holder):
    if holder == "plugin":
        _plugin(box, "testapp.example.com")
    else:
        _auth(box, "testapp.example.com")
    add_project("testapp", box)
    _place_deploy_bundle(box)
    assert run_deploy("testapp", box) == 1
    err = capsys.readouterr().err
    held = ("plugin dashboard's UI host (plugins.yml)" if holder == "plugin"
            else "this box's passkey sign-in host (auth_host in ui.json)")
    assert f"prod-deploy testapp refused: testapp cannot serve testapp.example.com: it is {held}" in err
    assert "Remove testapp.example.com from the manifest's hosts" in err
    assert ("plugin remove dashboard" if holder == "plugin" else "ui auth-host set") in err
    assert not (box.project_dir("testapp") / "manifest.yml").exists()
    mock_up.assert_not_called()


def test_deploy_then_install_is_still_refused(box, monkeypatch):
    from boxmunge import plugin_backend
    project = box.projects / "shop"
    project.mkdir(parents=True)
    (project / "manifest.yml").write_text("schema_version: 3\nproject: shop\nhosts: [ui.example.com]\n")
    backend = plugin_backend.DockerPluginBackend.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host = box, AUTH
    with pytest.raises(ValueError, match="A project already serves this UI or auth host"):
        backend.preflight("ui.example.com")


@pytest.mark.parametrize("staging", [False, True])
def test_dns_waivers_do_not_waive_the_reserved_check(box, capsys, staging):
    _auth(box)
    manifest = {"hosts": ["shop.example.com"], "proxied_hosts": []}
    # A staging name equal to the sign-in host is refused as well.
    _auth(box, "staging.shop.example.com" if staging else "shop.example.com")
    with dns_pending(True):
        assert not release_ready(box, "shop", manifest, command="stage" if staging else "prod-deploy",
                                 staging=staging)
    assert "shop cannot serve" in capsys.readouterr().err


def test_unreadable_registrations_refuse_rather_than_skip(box, capsys):
    (box.config / "plugins.yml").write_text("not: [valid\n")
    assert not release_ready(box, "shop", {"hosts": ["shop.example.com"]}, command="prod-deploy")
    err = capsys.readouterr().err
    assert "Cannot read plugin registrations" in err and "cannot be checked against plugin UI hosts" in err
    (box.config / "plugins.yml").unlink()
    (box.config / "ui.json").write_text("{")
    assert reserved_hosts.refusal(box, "shop", ["shop.example.com"]).startswith("Cannot read UI configuration")


def test_rollback_and_promote_preparation_refuses_too(box):
    from boxmunge.commands.release_config import generate_release_config
    _auth(box)
    with pytest.raises(ValueError, match="shop cannot serve auth.example.com"):
        generate_release_config("shop", box, {"project": "shop", "hosts": [AUTH]}, "rollback", {}, None)


def test_unrelated_hosts_and_wildcards_pass(box):
    # A wildcard is allowed: every reserved host keeps an exact Caddy site
    # (tests/test_ui_held_hosts.py), which Caddy serves before any wildcard.
    _auth(box)
    _plugin(box, "ui.example.com")
    assert reserved_hosts.refusal(box, "shop", ["shop.example.com", "*.example.com"]) is None
    assert reserved_hosts.refusal(box, "shop", []) is None


def test_names_compare_as_the_domain_index_does(box):
    _auth(box)
    assert reserved_hosts.refusal(box, "shop", ["Auth.Example.COM."]) is not None


def test_health_warns_about_a_project_already_serving_a_reserved_host(box):
    from boxmunge.health_checks.reserved_hosts import check_reserved_hosts
    project = box.projects / "shop"
    project.mkdir(parents=True)
    (project / "manifest.yml").write_text("schema_version: 3\nproject: shop\nhosts: [shop.example.com]\n")
    assert check_reserved_hosts(box).status == "ok"
    _auth(box, "shop.example.com")
    check = check_reserved_hosts(box)
    assert check.status == "warn"
    assert "shop cannot serve shop.example.com: it is this box's passkey sign-in host" in check.detail
    assert "next deploy is refused" in check.detail
    # An unreadable manifest is said, not passed over as "no project serves".
    other = box.projects / "garbled"
    other.mkdir()
    (other / "manifest.yml").write_text("hosts: [unclosed\n")
    check = check_reserved_hosts(box)
    assert check.status == "warn" and "the domains of garbled could not all be read" in check.detail
    other.joinpath("manifest.yml").unlink()
    other.rmdir()
    _auth(box, "other.example.com")
    assert check_reserved_hosts(box).status == "ok"
    # Unreadable records warn, never error: an error would roll back a release in probation.
    (box.config / "ui.json").write_text("{")
    check = check_reserved_hosts(box)
    assert check.status == "warn" and "deploys are refused until it can be read" in check.detail


def test_upgrade_check_reports_a_project_already_serving_a_reserved_host(tmp_path, monkeypatch):
    from boxmunge.readiness import evaluate
    from tests.readiness_helpers import Recorder, add_project as ready_project, findings, make_box
    monkeypatch.setattr("boxmunge.docker_run.subprocess.run", Recorder())
    paths = make_box(tmp_path / "bm")
    ready_project(paths, "shop")
    assert not any(f.id == "project.reserved_host" for f in findings(evaluate(paths)))
    monkeypatch.setattr(reserved_hosts, "held", lambda p: {"shop.test": reserved_hosts.Holder(
        "plugin dashboard's UI host (plugins.yml)", "the dashboard plugin's UI", "remove it")})
    [found] = [f for f in findings(evaluate(paths)) if f.id == "project.reserved_host"]
    assert found.severity == "todo" and "Project shop serves shop.test, plugin dashboard's UI host" in found.message
    assert found.remedy.startswith("remove shop.test from its manifest's hosts")
    def unreadable(p):
        raise reserved_hosts.ReservedHostsUnreadable("Cannot read plugin registrations")
    monkeypatch.setattr(reserved_hosts, "held", unreadable)
    result = evaluate(paths)
    assert result.result == "blocked" and any(f.id == "box.reserved_hosts" for f in result.box)


@pytest.mark.parametrize("phase", ["installing", "active", "failed", "removing"])
def test_every_registration_phase_claims_its_host(box, phase):
    # Read from plugins.yml itself: the domain index never lists plugin UI hosts.
    from tests.test_plugin_retry_preflight import ENTRY
    PluginStore(box, owner=os.getuid()).write({"dashboard": {**ENTRY, "phase": phase}})
    why = reserved_hosts.refusal(box, "shop", ["ui.example.com"])
    assert "plugin dashboard's UI host" in why
    assert "could take over the dashboard plugin's UI. Remove" in why and "dashboard dashboard" not in why


def test_health_says_nothing_of_unread_domains_when_nothing_is_reserved(box):
    from boxmunge.health_checks.reserved_hosts import check_reserved_hosts
    (box.projects / "garbled").mkdir(parents=True)
    (box.projects / "garbled" / "manifest.yml").write_text("hosts: [unclosed\n")
    check = check_reserved_hosts(box)
    assert check.status == "ok" and "nothing is reserved" in check.detail
    _auth(box)
    assert check_reserved_hosts(box).status == "warn"
