# SPDX-License-Identifier: Apache-2.0
"""Explicit teardown refuses active grants and stops all UI listeners first."""
from types import SimpleNamespace
import io
import os
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from boxmunge import ui_teardown
from tests.userns_helpers import ready_box


def test_teardown_requires_plugin_and_app_key_removal(paths, monkeypatch):
    monkeypatch.setattr(ui_teardown.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_teardown, "installed", lambda paths: {"dashboard": object()})
    with pytest.raises(ValueError, match="plugin remove"):
        ui_teardown.teardown(paths)
    monkeypatch.setattr(ui_teardown, "installed", lambda paths: {})
    directory = paths.config / "app-keys"
    directory.mkdir()
    (directory / "myapp.key").write_bytes(b"synthetic")
    with pytest.raises(ValueError, match="app-keys remove"):
        ui_teardown.teardown(paths)


def test_teardown_stops_instances_and_clears_keys_and_sessions(paths, monkeypatch, capsys):
    monkeypatch.setattr(ui_teardown.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_teardown, "installed", lambda paths: {})
    paths.audit_log.touch()
    state = paths.config / "ui-state"
    state.mkdir(mode=0o700)
    (state / "ui-sessions.json").write_text("synthetic")
    for name in ("ui.json", "ui-proof.key", "ui-admission.key", "ui-admission.pub", "ui-proxy.key"):
        (paths.config / name).write_text("synthetic")
    staging = paths.projects / ".boxmunge-plugin-provision"
    staging.mkdir()
    (staging / ".project-interrupted").mkdir()
    calls = []
    def systemctl(*args):
        calls.append(args)
        if args[0] == "list-unit-files":
            assert not any("*" in arg for arg in args)
            return SimpleNamespace(returncode=0, stdout=(
                "dbus.service static\nboxmunge-apid@227536.socket enabled\nboxmunge-apid@.socket disabled\n"))
        if args[0] == "list-units" and args[-1].endswith(".service"):
            return SimpleNamespace(returncode=0, stdout=(
                "boxmunge-apid@227537.service loaded active running\nboxmunge-apid@.service loaded inactive dead\n"))
        return SimpleNamespace(returncode=0, stdout="boxmunge-apid@227536.socket enabled\nboxmunge-apid@.socket disabled\n")
    monkeypatch.setattr(ui_teardown, "_systemctl", systemctl)
    ui_teardown.teardown(paths)
    assert any(call[0] == "disable" and "boxmunge-apid@227536.socket" in call for call in calls)
    assert any(call[0] == "stop" and "boxmunge-apid@227536.service" in call for call in calls)
    assert any(call[0] == "stop" and "boxmunge-apid@227537.service" in call for call in calls)
    assert not any(arg in {"boxmunge-apid@.socket", "boxmunge-apid@.service"}
                   for call in calls if call[0] in {"disable", "stop"} for arg in call)
    assert not staging.exists()
    assert not state.exists() and not (paths.config / "ui-proof.key").exists()
    from boxmunge.commands import ui_cmd, ui_walls
    monkeypatch.setattr(ui_cmd, "BoxPaths", lambda: paths)
    class UnavailableOperator:
        def walls(self, *args):
            pytest.fail("screen listing reached the stopped API after teardown")
    monkeypatch.setattr(ui_walls, "Operator", UnavailableOperator)
    with pytest.raises(SystemExit) as exc:
        ui_cmd.cmd_ui(["walls", "list"])
    assert exc.value.code == 1
    assert capsys.readouterr().err == "ERROR: UI is not set up.\n"


@pytest.mark.parametrize("where", ["new", "old", "both"])
def test_teardown_removes_the_ui_sites_from_both_places_and_reloads_caddy(paths, monkeypatch, where):
    from boxmunge import ui_sites
    monkeypatch.setattr(ui_teardown.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ui_teardown, "installed", lambda paths: {})
    monkeypatch.setattr(ui_teardown, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    paths.audit_log.touch()
    paths.caddy_ui_sites.mkdir(parents=True)
    for name, path in (("new", ui_sites.site(paths)), ("old", ui_sites.legacy(paths))):
        if where in (name, "both"):
            path.write_text("auth.example.com {\n}\n")
    reloads = []
    monkeypatch.setattr("boxmunge.docker.caddy_reload_locked", lambda d, **kw: reloads.append((d, kw)))
    ui_teardown.teardown(paths)
    assert not ui_sites.written(paths)
    assert reloads == [(paths.caddy, {"force": True})]


def test_ui_setup_enables_the_local_host_api_before_ssh_enrollment(paths, monkeypatch, capsys):
    ready_box(paths, monkeypatch)
    from boxmunge.commands import ui_cmd
    calls = []
    for module in (ui_cmd, ui_cmd.ui_config):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    monkeypatch.setattr(ui_cmd.ui_config, "setup", lambda *a: calls.append("keys"))
    monkeypatch.setattr("boxmunge.plugin_access.BoxConsent.create_empty", lambda p: calls.append("consent"))
    monkeypatch.setattr("boxmunge.plugin_host.systemctl", lambda *a: calls.append(a))
    ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths)
    assert calls == ["keys", "consent", ("enable", "--now", "boxmunge-apid-worker.socket")]
    assert "Waiting" not in capsys.readouterr().out  # no upgrade held the lock


def test_enroll_wait_shows_the_link_before_it_waits_without_a_terminal(paths, monkeypatch):
    """Standard output to a pipe is buffered: what has reached the pipe at the first poll is what an SSH user sees."""
    from boxmunge.commands import ui_cmd
    pipe, seen = io.BytesIO(), []

    class Service:
        def enrollment(self, principal, label):
            return {"id": "en_1", "token": "tok"}

        def pending(self, id, kind):
            seen.append(pipe.getvalue().decode())
            return {"status": "approved"}

    monkeypatch.setattr(ui_cmd.os, "geteuid", lambda: 1000)   # deploy, through the host API
    monkeypatch.setattr(ui_cmd, "_owner", lambda paths: None)
    monkeypatch.setattr(ui_cmd.ui_config, "read", lambda paths: {"auth_host": "auth.example.com"})
    monkeypatch.setattr("boxmunge.api.local_rpc.Operator", Service)
    monkeypatch.setattr("sys.stdout", io.TextIOWrapper(io.BufferedWriter(pipe), encoding="utf-8"))
    ui_cmd.run(["enroll", "--wait"], paths)
    assert seen == ["Open https://auth.example.com/enroll/en_1#token=tok\n"
                    "This link expires in ten minutes and works once. Keep it private.\n"]


def test_non_root_setup_refuses_before_waiting_on_the_upgrade_lock(paths, monkeypatch):
    from boxmunge.commands import ui_cmd
    from boxmunge import lock_file
    from boxmunge.state import StateError
    monkeypatch.setattr(ui_cmd.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(lock_file, "root_lock", lambda paths, path, **kw: pytest.fail(f"took {path}"))
    with pytest.raises(StateError, match="needs the supervisor account"):
        ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths)


def test_setup_waits_for_upgrade_and_checks_probation_before_changes(paths, monkeypatch, capsys):
    ready_box(paths, monkeypatch)
    from boxmunge.commands import ui_cmd
    from boxmunge import lock_file
    from boxmunge.plugin_store import require_stable_platform
    from boxmunge.upgrade_state import write_probation
    waiting, calls = threading.Event(), []
    real_lock = lock_file.root_lock
    @contextmanager
    def observed_lock(box, path, on_wait=None):
        def observed_wait():
            if on_wait is not None:
                on_wait()
            if path == paths.upgrade_lock:
                waiting.set()
        with real_lock(box, path, on_wait=observed_wait):
            yield
    def setup(*args):
        require_stable_platform(paths)
        calls.append('keys')
    for module in (ui_cmd, ui_cmd.ui_config):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    monkeypatch.setattr(ui_cmd.ui_config, 'setup', setup)
    monkeypatch.setattr('boxmunge.plugin_host.systemctl', lambda *a: calls.append(a))
    with ThreadPoolExecutor(max_workers=1) as pool:
        with real_lock(paths, paths.upgrade_lock):
            monkeypatch.setattr(lock_file, 'root_lock', observed_lock)
            request = pool.submit(ui_cmd.run, ['setup', '--auth-host', 'auth.example.com'], paths)
            try:
                assert waiting.wait(5), 'setup did not wait for upgrade.lock'
                assert not request.done() and calls == []
            finally:
                write_probation(paths, '0.13.0', 'blue')
        with pytest.raises(ValueError, match='probation'):
            request.result(timeout=5)
    assert calls == []
    assert 'Waiting for the running upgrade to finish' in capsys.readouterr().out


@pytest.mark.parametrize("probation", ["active", "unreadable", "empty"])
def test_ui_setup_refuses_probation_before_keys_config_or_socket_changes(paths, monkeypatch, probation):
    ready_box(paths, monkeypatch)
    from boxmunge.commands import ui_cmd
    from boxmunge.upgrade_state import write_probation
    from boxmunge.plugin_store import require_stable_platform
    for module in (ui_cmd, ui_cmd.ui_config):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    paths.audit_log.touch()
    if probation == "active":
        write_probation(paths, "0.13.0", "blue")
    else:
        paths.probation.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        paths.probation.write_text("[" if probation == "unreadable" else "")
    with pytest.raises(ValueError) as existing:
        require_stable_platform(paths)
    calls, writes = [], []
    monkeypatch.setattr(ui_cmd.ui_config, "atomic_write_bytes", lambda *a, **kw: writes.append(a))
    monkeypatch.setattr("boxmunge.plugin_host.systemctl", lambda *a: calls.append(a))
    with pytest.raises(ValueError) as refused:
        ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths)
    assert str(refused.value) == str(existing.value)
    assert calls == [] and writes == []
    assert paths.audit_log.read_bytes() == b""
    assert not (paths.config / "ui-setup.lock").exists()
    for name in ("ui-admission.key", "ui-admission.pub", "ui-proof.key", "ui.json"):
        assert not (paths.config / name).exists()
