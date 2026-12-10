# SPDX-License-Identifier: Apache-2.0
"""Setup refusals happen before locks, persistent state or service activation."""
import pytest

from boxmunge import app_keys, fileutil, plugin_backend, ui_config
from boxmunge.commands import plugin_cmd, ui_app_keys, ui_cmd
from boxmunge.userns.offset import RemapError

OFFSET = 16 * 65536
REFUSAL = "This box is not remapped. Run userns-migrate first."


def refuse(paths):
    raise RemapError(REFUSAL)


def unchanged(paths):
    return {str(path.relative_to(paths.root)): path.read_bytes()
            for path in paths.root.rglob("*") if path.is_file()}


@pytest.mark.parametrize("command", [False, True])
def test_ui_setup_refuses_remap_before_locks_files_or_services(paths, monkeypatch, command):
    monkeypatch.setattr(ui_config.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_config, "required_offset", refuse)
    monkeypatch.setattr(ui_config, "exclusive_lock", lambda *a, **kw: pytest.fail("UI lock taken"))
    monkeypatch.setattr(fileutil, "exclusive_lock", lambda *a, **kw: pytest.fail("upgrade lock taken"))
    monkeypatch.setattr("boxmunge.plugin_host.systemctl", lambda *a: pytest.fail("service changed"))
    paths.audit_log.touch()
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        if command:
            ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths)
        else:
            ui_config.setup(paths, "auth.example.com")
    assert unchanged(paths) == before


def test_plugin_backend_refuses_before_reading_ui_configuration(paths, monkeypatch):
    monkeypatch.setattr(plugin_backend.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_backend, "required_offset", refuse)
    monkeypatch.setattr(plugin_backend, "read", lambda *a: pytest.fail("UI configuration read before guard"))
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        plugin_backend.DockerPluginBackend(paths)
    assert unchanged(paths) == before


def test_plugin_install_refuses_before_upgrade_lock_or_inline_ui_setup(paths, monkeypatch):
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "required_offset", refuse, raising=False)
    monkeypatch.setattr(plugin_cmd, "exclusive_lock", lambda *a, **kw: pytest.fail("upgrade lock taken"))
    monkeypatch.setattr(ui_config, "setup", lambda *a: pytest.fail("inline UI setup started"))
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        plugin_cmd.run(["install", "ghcr.io/example/dashboard", "--version", "1.0.0",
                        "--publisher-issuer", "https://issuer.example.com", "--publisher-subject", "publisher",
                        "--auth-host", "auth.example.com"], paths)
    assert unchanged(paths) == before


def test_app_key_command_refuses_before_upgrade_lock_or_project_reads(paths, monkeypatch):
    monkeypatch.setattr(ui_app_keys.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_app_keys, "required_offset", refuse)
    monkeypatch.setattr(ui_app_keys, "exclusive_lock", lambda *a, **kw: pytest.fail("upgrade lock taken"))
    monkeypatch.setattr(ui_app_keys, "load_manifest", lambda *a: pytest.fail("project read before guard"))
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        ui_app_keys.run_app_keys(["provision", "myapp", "--uid", "1000", "--gid", "1000"], paths)
    assert unchanged(paths) == before


@pytest.mark.parametrize("offset", [0, OFFSET])
def test_app_keys_provision_refuses_before_project_lock_or_writes(paths, monkeypatch, offset):
    monkeypatch.setattr(app_keys.os, "geteuid", lambda: 0)
    monkeypatch.setattr(app_keys, "required_offset", refuse)
    monkeypatch.setattr(app_keys, "project_lock", lambda *a: pytest.fail("project lock taken"))
    paths.audit_log.touch()
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        app_keys.AppKeys(paths).provision("myapp", 1000, 1000, offset)
    assert unchanged(paths) == before


@pytest.mark.parametrize("offset", [0, OFFSET + 65536, True])
def test_app_keys_cannot_override_the_required_offset(paths, monkeypatch, offset):
    monkeypatch.setattr(app_keys.os, "geteuid", lambda: 0)
    monkeypatch.setattr(app_keys, "required_offset", lambda paths: OFFSET)
    monkeypatch.setattr(app_keys, "project_lock", lambda *a: pytest.fail("project lock taken"))
    before = unchanged(paths)
    with pytest.raises(RemapError, match="offset does not match"):
        app_keys.AppKeys(paths).provision("myapp", 1000, 1000, offset)
    assert unchanged(paths) == before


def test_ui_command_prints_remap_refusal_without_traceback(paths, monkeypatch, capsys):
    monkeypatch.setattr(ui_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(ui_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_config, "required_offset", refuse)
    with pytest.raises(SystemExit) as exc:
        ui_cmd.cmd_ui(["setup", "--auth-host", "auth.example.com"])
    assert exc.value.code == 1
    assert capsys.readouterr().err == f"ERROR: {REFUSAL}\n"


def test_ui_enable_refuses_before_upgrade_lock_or_setup(paths, monkeypatch):
    from types import SimpleNamespace
    from boxmunge import ui_enable
    monkeypatch.setattr(ui_enable, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", object())
    monkeypatch.setattr(ui_enable, "_auth_host", lambda *a: None)
    monkeypatch.setattr(ui_enable, "_dns", lambda *a: None)
    monkeypatch.setattr(ui_enable, "_existing", lambda *a: None)
    monkeypatch.setattr(ui_enable, "require_stable_platform", lambda *a: None)
    monkeypatch.setattr(ui_enable, "required_offset", refuse, raising=False)
    monkeypatch.setattr(ui_enable, "exclusive_lock", lambda *a: pytest.fail("upgrade lock taken"))
    before = unchanged(paths)
    with pytest.raises(RemapError, match=REFUSAL):
        ui_enable.enable(paths, "auth.example.com")
    assert unchanged(paths) == before
