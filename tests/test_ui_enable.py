# SPDX-License-Identifier: Apache-2.0
"""First-run UI stays inert without a reviewed published starter pin."""
import os
from types import SimpleNamespace
from contextlib import contextmanager

import pytest

from boxmunge import ui_config, ui_enable
from boxmunge.commands import ui_cmd
from boxmunge.dns_preflight import DnsReport, HostCheck
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_store import PluginStore
from boxmunge.state import StateError
from tests.readiness_helpers import tree_state
from tests.userns_helpers import ready_box
from tests.test_plugin_lifecycle import Backend

HOST = "auth.example.com"
PIN = ui_enable.StarterPin("registry.example.com/plugins/dashboard", "1.2.3",
                          "https://token.actions.githubusercontent.com", "^publisher$", "example/dashboard")


@pytest.fixture
def box(paths, monkeypatch):
    # Keep real setup, root-state, plugin lifecycle and enrollment writes;
    # the test runner owns their temporary tree instead of the real root.
    for module in (ui_enable, ui_config):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    writer, reader = ui_config.atomic_write_bytes, ui_config.read
    monkeypatch.setattr(ui_config, "atomic_write_bytes",
                        lambda *a, **kw: writer(*a, **{**kw, "owner": (os.getuid(), os.getgid())}))
    monkeypatch.setattr(ui_config, "read", lambda p: reader(p, owner=os.getuid()))
    monkeypatch.setattr(ui_enable, "PluginStore", lambda p: PluginStore(p, owner=os.getuid()))
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        ("203.0.113.10", "2001:db8::10"), "fixture", tuple(HostCheck(h) for h in hosts)))
    ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    return paths


@pytest.fixture
def published(box, monkeypatch):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", PIN)
    backend = Backend()
    monkeypatch.setattr(ui_enable, "DockerPluginBackend", lambda p: backend)
    monkeypatch.setattr(ui_enable, "PluginManager", lambda p, b: PluginManager(
        p, b, store=PluginStore(p, owner=os.getuid())))
    monkeypatch.setattr("boxmunge.commands.confirm.confirm", lambda *a: True)
    systemctl = []
    monkeypatch.setattr("boxmunge.plugin_host.systemctl", lambda *a: systemctl.append(a))
    return backend, systemctl


@pytest.mark.parametrize("configured", [False, True])
def test_unset_starter_pin_does_not_create_any_state_or_lock(box, monkeypatch, configured):
    assert ui_enable.DASHBOARD_STARTER_PIN is None
    if configured:
        ui_config.setup(box, HOST)
    seen = []
    real_dns = ui_enable.check_hosts
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: seen.append(hosts) or real_dns(p, hosts))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="no published dashboard-starter is pinned for this release") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert seen == [[HOST]]
    assert tree_state(box.root) == before
    assert not box.upgrade_lock.exists()
    assert "plugin install REVIEWED_REPOSITORY" in str(refused.value)
    for flag in ("--version", "--publisher-issuer", "--publisher-subject"):
        assert flag in str(refused.value)


def test_dns_mismatch_refuses_before_keys_and_prints_records(box, published, monkeypatch):
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        ("203.0.113.10", "2001:db8::10"), "fixture", (HostCheck(HOST, problems=("wrong A address",)),)))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="stopped at DNS") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert f"{HOST} A 203.0.113.10" in str(refused.value)
    assert f"{HOST} AAAA 2001:db8::10" in str(refused.value)
    assert "remove A/AAAA records pointing elsewhere" in str(refused.value)
    assert tree_state(box.root) == before and published[0].calls == []


def test_different_existing_auth_host_is_not_changed(box, published):
    ui_config.setup(box, "previous.example.com")
    before = tree_state(box.root)
    with pytest.raises(StateError, match="previous.example.com is already configured"):
        ui_cmd.run(["enable", HOST], box)
    assert tree_state(box.root) == before and published[0].calls == []


def test_fresh_enable_uses_existing_setup_install_and_one_time_enrollment(box, published, capsys, monkeypatch):
    from boxmunge import fileutil
    real_lock, attempts, held = fileutil.exclusive_lock, [], []
    @contextmanager
    def once(path):
        assert path not in held, 'nested upgrade lock would deadlock'
        if path == box.upgrade_lock:
            attempts.append(path)
        with real_lock(path):
            held.append(path)
            try:
                yield
            finally:
                held.remove(path)
    monkeypatch.setattr(fileutil, 'exclusive_lock', once)
    monkeypatch.setattr(ui_enable, 'exclusive_lock', once)
    backend, services = published
    ui_cmd.run(["enable", HOST], box)
    assert ui_config.read(box)["auth_host"] == HOST
    entry = PluginStore(box, owner=os.getuid()).entries()["dashboard"]
    assert entry["phase"] == "active"
    assert entry["release"]["publisher"] == {
        "issuer": PIN.publisher_issuer, "subject_regexp": PIN.publisher_subject,
        "match_prefix": PIN.image_reference, "source_repository": PIN.publisher_repository}
    assert services == [("enable", "--now", "boxmunge-apid-worker.socket")]
    assert backend.calls == ["artifact", "preflight", "check_provision", "provision", "activate", "refresh"]
    output = capsys.readouterr().out
    assert "Starter dashboard installed at https://ui.example.com" in output
    assert f"Open https://{HOST}/enroll/" in output and "#token=" in output
    assert "expires in ten minutes and works once" in output
    assert (box.config / "ui-state" / "ui-ceremonies.json").is_file()
    assert attempts == [box.upgrade_lock]


def test_successful_rerun_changes_nothing_and_does_not_mint_another_link(box, published, capsys, monkeypatch):
    ui_cmd.run(["enable", HOST], box)
    capsys.readouterr()
    before = tree_state(box.root)
    calls = list(published[0].calls)
    monkeypatch.setattr(ui_enable, "exclusive_lock", lambda *a: pytest.fail("successful rerun opened a write lock"))
    ui_cmd.run(["enable", HOST], box)
    output = capsys.readouterr().out
    assert "already configured" in output and "already installed" in output
    assert "No change was made" in output and "#token=" not in output
    assert tree_state(box.root) == before and published[0].calls == calls


def test_failed_install_names_step_and_pinned_manual_command_then_can_resume(box, published):
    backend, _ = published
    backend.fail = "provision"
    with pytest.raises(StateError, match="stopped at starter install") as refused:
        ui_cmd.run(["enable", HOST], box)
    message = str(refused.value)
    assert "sudo boxmunge-server plugin install " + PIN.image_reference in message
    assert "--version 1.2.3" in message and "--publisher-subject" in message
    assert "--publisher-repository example/dashboard" in message
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "failed"
    key = (box.config / "ui-admission.key").read_bytes()
    backend.fail = None
    ui_cmd.run(["enable", HOST], box)
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "active"
    assert (box.config / "ui-admission.key").read_bytes() == key


def test_failed_setup_names_manual_setup_without_installing(box, published, monkeypatch):
    def fail(*args):
        raise StateError("partial keys need inspection")
    monkeypatch.setattr(ui_config, "setup", fail)
    with pytest.raises(StateError, match="stopped at auth host and keys") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "sudo boxmunge-server ui setup --auth-host " + HOST in str(refused.value)
    assert published[0].calls == []


def test_failed_enrollment_names_existing_manual_command(box, published, monkeypatch):
    def fail(*args):
        raise StateError("enrollment store is full")
    monkeypatch.setattr("boxmunge.api.ceremonies.Ceremonies.enrollment", fail)
    with pytest.raises(StateError, match="stopped at enrollment") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "Finish by hand: `ui enroll`" in str(refused.value)
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "active"


@pytest.mark.parametrize("args", [["enable"], ["enable", HOST, "extra"], ["enable", HOST, "--yes"]])
def test_enable_arguments_are_strict(paths, args):
    with pytest.raises(SystemExit) as exc:
        ui_cmd.run(args, paths)
    assert exc.value.code == 2


def test_a_skipped_dns_address_check_is_not_accepted_as_pointing_here(box, published, monkeypatch):
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        (), "local TLS", (HostCheck(HOST, skipped="local CA; DNS not checked"),)))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="DNS not checked"):
        ui_cmd.run(["enable", HOST], box)
    assert tree_state(box.root) == before and published[0].calls == []


@pytest.mark.parametrize("configured", [False, True])
def test_probation_refuses_before_any_ui_setup_or_write_lock(box, published, configured):
    from boxmunge.upgrade_state import write_probation
    if configured:
        ui_config.setup(box, HOST)
    write_probation(box, "0.13.0", "blue")
    before = tree_state(box.root)
    with pytest.raises(StateError, match="stopped at upgrade readiness") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "upgrade status" in str(refused.value)
    assert tree_state(box.root) == before
    assert not box.upgrade_lock.exists() and published[0].calls == []
