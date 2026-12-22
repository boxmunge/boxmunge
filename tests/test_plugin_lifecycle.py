# SPDX-License-Identifier: Apache-2.0
import copy
import os
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from boxmunge.api.audit import AuditError
from boxmunge.api.result import ActionError
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.plugin_lifecycle import InstallFailed, PluginManager
from boxmunge.plugin_manifest import validate
from boxmunge.plugin_overlay import generate
from boxmunge.plugin_store import PluginStore
from boxmunge.supply_chain.verify import Identity
from tests.userns_helpers import ready_box

IDENTITY = Identity("https://issuer.example.com", "^publisher$", "registry.example.com/plugins/dashboard")
BLOCK = {'name': 'dashboard', 'api': '>=1.0,<2.0', 'role': 'ui', 'routes': {'host': 'ui'}, 'grant': {'operate': ['myapp']}}
IMAGE = "registry.example.com/plugins/dashboard@sha256:" + "a" * 64


class Backend:
    def __init__(self):
        self.calls, self.fail, self.block, self.schema = [], None, copy.deepcopy(BLOCK), 3

    def _call(self, step):
        self.calls.append(step)
        if self.fail == step:
            raise OSError("injected " + step)

    def artifact(self, *args):
        self._call("artifact")
        return {"image": IMAGE, "manifest": {"schema_version": self.schema, "project": "dashboard", "plugin": self.block}}

    def default_host(self, _):
        return "ui.example.com"

    def scan_registry_image(self, name, image):
        # The pre-start scan; not in `calls`, which lists lifecycle steps.
        self.scanned = [*getattr(self, "scanned", []), image]
        if getattr(self, "scan_refusal", None):
            raise self.scan_refusal

    def discard_registry_image(self, image, releases):
        from boxmunge.plugin_registry_update import discard_unless_pinned
        from boxmunge import plugin_images
        removed = []
        real, plugin_images._remove = plugin_images._remove, lambda kind, name: removed.append(name)
        try:
            discard_unless_pinned(image, releases)
        finally:
            plugin_images._remove = real
        self.discarded = [*getattr(self, "discarded", []), *removed]

    def image_present(self, image):
        # Heal's record check; deliberately not in `calls`, which lists lifecycle steps.
        return image not in getattr(self, "missing_images", ())

    def preflight(self, host):
        self._call("preflight")

    def check_provision(self, name, entry, manifest):
        self._call("check_provision")

    def record_ledger(self, name, entry):
        # Not in `calls` either: tested in test_container_update_plugins.
        self.ledger = getattr(self, "ledger", []) + [entry["release"]]
        if self.fail == "record_ledger":
            from boxmunge.supply_chain.plugin_release import PluginLedgerError
            raise PluginLedgerError("injected record_ledger")

    def provision(self, name, entry, manifest):
        self._call("provision")
        assert entry["phase"] == "installing" or entry["phase"] == "active"

    def activate(self, name, entry, entries):
        self._call("activate")

    def refresh(self, name, entry):
        self._call("refresh")

    def reroute(self, entries):
        self._call("reroute")

    def withdraw(self, name, entry, entries):
        assert entry["phase"] == "failed"
        self._call("withdraw")

    def remove(self, name, entry, entries, *, before_retire=None):
        assert entry["phase"] == "removing"
        self._call("remove")
        if before_retire:
            before_retire()


@pytest.fixture
def manager(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    ready_box(paths, monkeypatch)
    monkeypatch.setattr("boxmunge.commands.quarantine_gate.scan_plugin_image", lambda *a: None, raising=False)
    paths.audit_log.touch()
    return PluginManager(paths, Backend(), store=PluginStore(paths, owner=os.getuid()))


def install(manager, **kwargs):
    kwargs.setdefault("confirm_operate", True)
    return manager.install("registry.example.com/plugins/dashboard", "1.2.3", IDENTITY, **kwargs)


def test_schema4_install_update_heal_remove_without_grant(manager, monkeypatch):
    manifest = {"schema_version": 4, "project": "dashboard", "plugin": copy.deepcopy(BLOCK)}
    del manifest["plugin"]["grant"]
    monkeypatch.setattr(manager.backend, "artifact", lambda *a: {"image": IMAGE, "manifest": manifest})
    first = install(manager, confirm_operate=False, confirm=lambda _: pytest.fail("unexpected access prompt"))
    assert first["grant"] == {"dashboard": "observe"} and "all" not in first
    assert manager.store.entries()["dashboard"]["grant"] == {"dashboard": "observe"}
    assert manager.store.entries()["dashboard"]["grant"] == {"dashboard": "observe"}
    assert "all" not in manager.store.entries()["dashboard"]
    second = install(manager, confirm_operate=False)
    assert second["uid"] == first["uid"] and second["grant"] == {"dashboard": "observe"}
    assert "all" not in second
    assert manager.heal() == []
    manager.remove("dashboard")
    assert manager.store.entries() == {}


def test_checked_in_starter_installs_without_access_prompt(manager, monkeypatch):
    path = Path(__file__).resolve().parents[1] / "plugins/dashboard-starter/manifest.yml"
    manifest = yaml.safe_load(path.read_text())
    monkeypatch.setattr(manager.backend, "artifact", lambda *a: {"image": IMAGE, "manifest": manifest})
    result = install(manager, confirm_operate=False, confirm=lambda _: pytest.fail("unexpected access prompt"))
    assert result["grant"] == {result["name"]: "observe"} and result["phase"] == "active"
    assert "all" not in result


def test_schema3_install_prints_access_model_notice_once(manager, capsys):
    installed = install(manager, confirm_operate=False, confirm=lambda *a: pytest.fail("grant prompt"))
    assert installed["grant"] == {"dashboard": "observe"}
    output = capsys.readouterr().out
    assert output.count("plugin.grant is ignored for access") == 1
    assert "Legacy registration" not in output


def test_install_remove_and_heal(manager):
    result = install(manager)
    assert result["uid"] == 62000 and result["phase"] == "active"
    assert manager.store.entries()["dashboard"]["grant"] == {"dashboard": "observe"}
    manager.heal()
    manager.remove("dashboard")
    assert not manager.store.entries()
    assert manager.backend.calls == ["artifact", "preflight", "check_provision", "provision", "activate", "refresh",
        "provision", "activate", "remove"]


def test_fresh_install_stamps_first_deployed_once_and_an_update_leaves_it(manager, paths):
    from boxmunge.commands.health_state import first_deployed
    install(manager)
    stamped = first_deployed("dashboard", paths)
    assert stamped is not None
    install(manager, confirm_operate=False)
    assert first_deployed("dashboard", paths) == stamped


def test_plugin_heal_does_not_make_an_old_plugin_young(manager, paths):
    from boxmunge.commands.health_state import first_deployed
    install(manager)
    paths.project_deploy_state("dashboard").unlink()
    manager.heal()
    assert first_deployed("dashboard", paths) is None


def test_stamp_never_moves_a_project_that_has_deployed(paths):
    from boxmunge.first_deployed import stamp_first_deployed
    from boxmunge.state import read_state, write_state
    path = paths.project_deploy_state("old")
    write_state(path, {"current_ref": "abc"})
    stamp_first_deployed(paths, "old")
    assert "first_deployed_at" not in read_state(path)


def test_update_keeps_legacy_bytes_for_downgrade_without_grant_prompt(manager):
    install(manager)
    entries = manager.store.entries()
    entries["dashboard"].update(grant={"shop": "operate"}, all="observe")
    manager.store.write(entries)
    before = manager.store.entries()["dashboard"]
    manager.backend.block["grant"] = {"observe": ["another"]}
    after = install(manager, confirm_operate=False, confirm=lambda *a: pytest.fail("grant prompt"))
    assert after["grant"] == before["grant"] == {"shop": "operate"}
    assert after["all"] == before["all"] == "observe"


def test_schema4_install_has_empty_request(manager):
    manager.backend.schema = 4
    manager.backend.block.pop("grant")
    installed = install(manager, confirm_operate=False, confirm=lambda *a: pytest.fail("grant prompt"))
    assert installed["grant"] == {"dashboard": "observe"} and "all" not in installed


def test_registered_namespace_project_cannot_be_installed_as_a_plugin(manager, paths, monkeypatch):
    name = "boxmunge-web"
    (paths.state / "projects.txt").write_text(name + "\n")
    validate_project_name(name, paths=paths)
    manager.backend.block["name"] = name
    original = manager.backend.artifact
    def artifact(*args):
        result = original(*args)
        result["manifest"]["project"] = name
        return result
    monkeypatch.setattr(manager.backend, "artifact", artifact)
    with pytest.raises(InvalidProjectName, match="reserved"):
        install(manager)
    assert manager.backend.calls == ["artifact"]
    assert manager.store.entries() == {}


@pytest.mark.parametrize("operation", ["remove", "storage", "network", "overlay"])
def test_plugin_operations_do_not_grandfather_registered_project_names(manager, paths, operation):
    from boxmunge.plugin_overlay import ingress_network
    from boxmunge.plugin_storage import name as volume_name
    name = "boxmunge-web"
    (paths.state / "projects.txt").write_text(name + "\n")
    validate_project_name(name, paths=paths)
    calls = {"remove": lambda: manager.remove(name), "storage": lambda: volume_name(name),
             "network": lambda: ingress_network(name),
             "overlay": lambda: generate(name, IMAGE, 62000, 227536)}
    with pytest.raises(InvalidProjectName, match="reserved"):
        calls[operation]()
    assert manager.backend.calls == []
    assert not manager.store.path.exists()


@pytest.mark.parametrize("step", ["artifact", "preflight", "check_provision", "provision", "activate", "refresh"])
def test_failed_install_never_leaves_an_active_grant(manager, step):
    manager.backend.fail = step
    with pytest.raises((OSError, ValueError), match="injected") as failed:
        install(manager)
    if "dashboard" in manager.store.entries():
        assert manager.store.entries()["dashboard"]["phase"] == "failed"
        # The message says what stays and how to go on.
        assert isinstance(failed.value, InstallFailed) and isinstance(failed.value.__cause__, OSError)
        assert str(failed.value).startswith(f"injected {step}. Plugin dashboard stays registered as failed")
        assert "plugin install again" in str(failed.value) and "plugin remove dashboard" in str(failed.value)
        with pytest.raises(ActionError, match="not active"):
            manager.store.get("dashboard")
    else:
        assert type(failed.value) is OSError
    manager.backend.fail = None
    assert install(manager)["phase"] == "active"


def test_ledger_failure_refuses_an_update_without_touching_the_running_plugin(manager):
    """A ledger that cannot be written stops the update before registration:
    nothing is provisioned or withdrawn, and the registered release stays."""
    from boxmunge.supply_chain.plugin_release import PluginLedgerError
    install(manager)
    before = manager.store.entries()
    manager.backend.calls.clear()
    manager.backend.fail = "record_ledger"
    with pytest.raises(PluginLedgerError):
        install(manager)
    assert "provision" not in manager.backend.calls and "withdraw" not in manager.backend.calls
    assert manager.store.entries() == before


def test_audit_failure_happens_before_config_or_docker_changes(manager):
    def fail(*args):
        raise AuditError("audit disk full")
    manager.audit.append = fail
    with pytest.raises(AuditError):
        install(manager)
    assert not manager.backend.calls and not manager.store.path.exists()


def test_failed_remove_revokes_first_and_can_be_retried(manager):
    install(manager)
    manager.backend.fail = "remove"
    with pytest.raises(OSError):
        manager.remove("dashboard")
    assert manager.store.entries()["dashboard"]["phase"] == "removing"
    with pytest.raises(ActionError):
        manager.store.get("dashboard")
    manager.backend.fail = None
    manager.remove("dashboard")
    assert manager.store.entries() == {}


def test_upgrade_cannot_change_the_publisher_pin(manager):
    install(manager)
    with pytest.raises(ValueError, match="publisher differs"):
        manager.install("registry.example.com/plugins/dashboard", "1.2.4", replace(IDENTITY, subject_regexp="^other$"))
    assert manager.store.get("dashboard").release["version"] == "1.2.3"


@pytest.mark.parametrize("grant", ["govern", "platform", [], None, 1])
def test_no_plugin_grant_value_can_reach_privileged_actions(grant):
    block = copy.deepcopy(BLOCK)
    block["grant"] = grant
    with pytest.raises(ValueError, match="observe or operate"):
        validate(block)


def test_generated_model_has_one_socket_mount_and_no_project_network():
    doc = generate("dashboard", IMAGE, 62000, 165536 + 62000)
    service = doc["services"]["ui"]
    assert len(service["volumes"]) == 1
    assert service["volumes"][0]["source"] == "/run/boxmunge/plugins/227536"
    assert service["user"] == "62000:62000" and service["read_only"]
    assert service["cap_drop"] == ["ALL"] and "ports" not in service
    assert doc["networks"]["ingress"]["internal"]
    assert all("proxy" not in name for name in doc["networks"])


def test_probation_refuses_plugin_activation_before_any_host_or_registry_change(manager, paths):
    from boxmunge.upgrade_state import write_probation
    write_probation(paths, "0.13.0", "blue")
    with pytest.raises(ValueError, match="probation"):
        install(manager)
    assert manager.backend.calls == []
    assert not (paths.config / "plugins.yml").exists()


@pytest.mark.parametrize("text", ["not JSON", "{}"])
def test_unreadable_probation_does_not_allow_plugin_activation(manager, paths, text):
    paths.probation.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    paths.probation.write_text(text)
    with pytest.raises(ValueError, match="Cannot check upgrade probation"):
        install(manager)
    assert manager.backend.calls == []


def test_all_operate_in_legacy_manifest_needs_no_grant_confirmation(manager, capsys):
    manager.backend.block["grant"] = {"operate": "all"}
    result = install(manager, confirm_operate=False, confirm=lambda *a: pytest.fail("grant prompt"))
    assert result["grant"] == {"dashboard": "observe"} and "all" not in result
    assert "all other projects" not in capsys.readouterr().out


def test_preconditions_run_before_a_registration_is_published(manager):
    manager.backend.fail = "check_provision"
    with pytest.raises(OSError):
        install(manager)
    assert not manager.store.entries()


def test_heal_reports_inactive_and_busy_plugins_and_continues(manager, paths, monkeypatch):
    from boxmunge.fileutil import project_lock
    install(manager)
    entries = manager.store.entries()
    entries["inactive"] = {**copy.deepcopy(entries["dashboard"]), "phase": "failed", "host": "inactive.example.com", "uid": 62001}
    entries["other"] = {**copy.deepcopy(entries["dashboard"]), "host": "other.example.com", "uid": 62002}
    manager.store.write(entries)
    calls = []
    monkeypatch.setattr(manager.backend, "provision", lambda name, *args: calls.append(name))
    with project_lock("dashboard", paths):
        problems = manager.heal()
    assert len(problems) == 2 and calls == ["other"]
    assert any("inactive is failed" in problem for problem in problems)
    assert any("dashboard" in problem for problem in problems)


def test_refused_remove_keeps_revoked_registration_and_reports_failure(manager, paths, capsys):
    install(manager)
    manager.backend.fail = "remove"
    with pytest.raises(OSError, match="injected remove"):
        manager.remove("dashboard")
    assert manager.store.entries()["dashboard"]["phase"] == "removing"
    with pytest.raises(ActionError, match="not active"):
        manager.store.get("dashboard")
    assert "running container are gone" not in capsys.readouterr().out


def test_data_limit_defaults_and_survives_update_unless_operator_changes_it(manager):
    assert install(manager)["data_limit_bytes"] == 256 * 1024**2
    assert install(manager, data_limit_bytes=512 * 1024**2)["data_limit_bytes"] == 512 * 1024**2
    assert install(manager)["data_limit_bytes"] == 512 * 1024**2
    with pytest.raises(ValueError, match="data limit"):
        install(manager, data_limit_bytes=1)


def test_remove_retains_data_by_default_and_only_passes_purge_explicitly(manager):
    install(manager)
    observed = []
    manager.backend.remove = lambda name, entry, entries, **kwargs: observed.append(kwargs)
    manager.remove("dashboard")
    install(manager)
    manager.remove("dashboard", purge=True)
    assert observed == [{}, {"purge": True}]


def test_install_does_not_set_or_revoke_root_security_flag(manager):
    from boxmunge.plugin_root_flags import RootFlags
    install(manager)
    assert not RootFlags.load(manager.paths).security
    RootFlags.set_security(manager.paths, "dashboard", True)
    install(manager)
    assert RootFlags.load(manager.paths).security == {"dashboard"}
    manager.remove("dashboard")
    assert not RootFlags.load(manager.paths).security


def test_install_reserves_name_atomically_with_its_provision_check(manager):
    import fcntl
    from boxmunge.lock_file import LockFile
    checks = []
    original_check, original_write = manager.backend.check_provision, manager.store.write
    def assert_locked(stage):
        with LockFile(manager.paths.state / ".registry.lock") as contender:
            assert not contender.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB), stage
        checks.append(stage)
    def check(*args):
        assert_locked("provision check")
        original_check(*args)
    def write(entries):
        if entries.get("dashboard", {}).get("phase") == "installing":
            assert_locked("installing registration")
        original_write(entries)
    manager.backend.check_provision = check
    manager.store.write = write
    assert install(manager)["phase"] == "active"
    assert checks == ["provision check", "installing registration"]


def test_soak_keeps_plugin_heal_and_remove_available(manager):
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    from tests.userns_helpers import S
    install(manager)
    save_journal(manager.paths, Journal(FORWARD, "applied", S,
                                       applied_at="2026-12-10T00:00:00+00:00"))
    assert manager.heal() == []
    manager.remove("dashboard")
    assert not manager.store.entries()


@pytest.mark.parametrize("withdraw_fails", [False, True])
def test_failed_activation_is_stopped_and_unrouted_and_says_so(manager, withdraw_fails):
    manager.backend.fail = "activate"
    if withdraw_fails:
        def withdraw(*args):
            raise ValueError("Docker compose failed.")
        manager.backend.withdraw = withdraw
    with pytest.raises(InstallFailed) as failed:
        install(manager)
    message = str(failed.value)
    assert manager.store.entries()["dashboard"]["phase"] == "failed"
    assert "Its UID, project files and data volume are kept" in message
    if withdraw_fails:
        assert "stopping it failed too (ValueError: Docker compose failed)" in message
        assert "may still reach it" in message
    else:
        assert manager.backend.calls[-1] == "withdraw"
        assert "its container is stopped and its UI host answers 503" in message


def test_failure_messages_end_with_one_full_stop(manager):
    def fail(*args):
        raise OSError("disk full.")
    manager.backend.activate = fail
    with pytest.raises(InstallFailed) as failed:
        install(manager)
    message = str(failed.value)
    assert message.startswith("disk full. Plugin dashboard") and message.endswith(").")
    assert ".." not in message


def test_a_failure_after_auth_setup_says_to_retry_without_auth_host(manager):
    manager.backend.fail = "provision"
    with pytest.raises(InstallFailed) as failed:
        install(manager, before_changes=lambda: None)
    assert str(failed.value).endswith("a retried plugin install must not pass --auth-host.")
    manager.backend.fail = "provision"
    with pytest.raises(InstallFailed) as again:
        install(manager)
    assert "--auth-host" not in str(again.value)


def test_an_interrupted_install_is_still_stopped_and_unrouted(manager):
    def interrupt(*args):
        raise KeyboardInterrupt
    manager.backend.activate = interrupt
    with pytest.raises(KeyboardInterrupt):
        install(manager)
    assert manager.backend.calls[-1] == "withdraw"
    assert manager.store.entries()["dashboard"]["phase"] == "failed"


def test_remove_signs_out_every_session_on_the_plugin_host(manager, paths):
    from boxmunge.api.sessions import Sessions
    install(manager)
    sessions = Sessions(paths, b"k" * 32, credential_active=lambda _: True)
    mine = sessions.exchange(sessions.issue_code("cred", "ui.example.com", "0" * 64), "ui.example.com", "0" * 64)
    other = sessions.exchange(sessions.issue_code("cred", "other.example.com", "0" * 64), "other.example.com", "0" * 64)
    pending = sessions.issue_code("cred", "ui.example.com", "0" * 64)
    manager.remove("dashboard")
    hosts = [record["host"] for record in sessions._read()["sessions"].values()]
    assert hosts == ["other.example.com"]
    with pytest.raises(Exception):
        sessions.touch(mine, "ui.example.com")
    with pytest.raises(Exception):
        sessions.exchange(pending, "ui.example.com", "0" * 64)
    assert sessions.touch(other, "other.example.com")


def test_heal_writes_the_ui_sites_even_when_every_active_plugin_fails(manager):
    install(manager)
    manager.backend.fail = "activate"
    manager.heal()
    assert manager.backend.calls[-2:] == ["activate", "reroute"]


def test_heal_of_an_active_and_a_failed_plugin_keeps_the_held_site(manager, paths):
    install(manager)
    entries = manager.store.entries()
    entries["broken"] = {**entries["dashboard"], "uid": 62001, "host": "broken.example.com", "phase": "failed"}
    manager.store.write(entries)
    seen = []
    manager.backend.activate = lambda name, entry, routing: seen.append(
        {n: e["phase"] for n, e in routing.items()})
    manager.heal()
    # The active plugin's activation writes the sites with the failed one held, not routed.
    assert seen == [{"dashboard": "active", "broken": "failed"}]


def test_an_interrupt_names_why_the_plugin_could_not_be_stopped(manager, capsys):
    def interrupt(*args):
        raise KeyboardInterrupt
    def stuck(*args):
        raise ValueError("docker is down")
    manager.backend.activate, manager.backend.withdraw = interrupt, stuck
    with pytest.raises(KeyboardInterrupt):
        install(manager)
    assert "could not be stopped after the interruption (ValueError: docker is down)" in capsys.readouterr().err


def test_install_creates_empty_consent_file(manager, paths):
    from boxmunge.plugin_access import BoxConsent
    install(manager)
    assert BoxConsent.load(paths).entries == {}
    assert (paths.config / "plugin-access.yml").stat().st_mode & 0o777 == 0o644


def test_install_preserves_existing_consent(manager, paths):
    from boxmunge.plugin_access import BoxConsent
    BoxConsent.add(paths, "shop", "dashboard", "operate", "root consent")
    before = (paths.config / "plugin-access.yml").read_bytes()
    install(manager)
    assert (paths.config / "plugin-access.yml").read_bytes() == before


def test_install_reports_existing_consent_for_name(manager, paths, capsys):
    import json
    from boxmunge.plugin_access import BoxConsent
    BoxConsent.add(paths, "*", "dashboard", "operate", "root wildcard")
    BoxConsent.add(paths, "shop", "dashboard", "observe", "root consent")
    directory = paths.config / "plugin-consent"
    directory.mkdir(mode=0o755)
    (directory / "warehouse.json").write_text(json.dumps({"release_id": "release-1", "consent": {"allow": {"dashboard": "observe"}}}))
    (directory / "warehouse.json").chmod(0o644)
    install(manager)
    output = capsys.readouterr().out
    assert "Existing consent for plugin dashboard" in output
    assert "shop" in output and "warehouse" in output and "all projects (*)" in output


def test_plugin_remove_lists_projects_naming_it(manager, paths, capsys):
    import json
    from boxmunge.plugin_access import BoxConsent
    install(manager)
    BoxConsent.add(paths, "shop", "dashboard", "observe", "root consent")
    BoxConsent.add(paths, "shop", "another", "observe", "other plugin")
    directory = paths.config / "plugin-consent"
    directory.mkdir(mode=0o755)
    file = directory / "warehouse.json"
    file.write_text(json.dumps({"release_id": "release-1", "consent": {"allow": {"dashboard": "observe"}}}))
    file.chmod(0o644)
    capsys.readouterr()
    manager.remove("dashboard")
    output = capsys.readouterr().out
    assert "shop" in output and "warehouse" in output
    assert "still name plugin dashboard" in output
    assert BoxConsent.entries_naming_plugin(paths, "dashboard") == []
    assert BoxConsent.entries_naming_plugin(paths, "another") == ["shop"]
    assert file.exists()


def test_plugin_remove_with_missing_consent_still_removes_registration(manager, paths):
    from boxmunge.plugin_access import BoxConsent
    install(manager)
    (paths.config / "plugin-access.yml").unlink()
    manager.remove("dashboard")
    assert manager.store.entries() == {}
    assert BoxConsent.load(paths).entries == {}


def test_remove_then_reinstall_name_clears_root_flags(manager, paths, capsys):
    from boxmunge.plugin_root_flags import RootFlags
    install(manager)
    RootFlags.set_security(paths, 'dashboard', True)
    RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', 'project.logs')
    capsys.readouterr()
    manager.remove('dashboard')
    text = capsys.readouterr().out
    assert 'myapp' in text and 'security' in text.lower()
    assert RootFlags.entries_naming_plugin(paths, 'dashboard') == {'sensitive': [], 'security': False}
    install(manager)
    assert RootFlags.entries_naming_plugin(paths, 'dashboard') == {'sensitive': [], 'security': False}


def test_install_reports_existing_root_flags(manager, paths, capsys):
    from boxmunge.plugin_root_flags import RootFlags
    RootFlags.set_security(paths, 'dashboard', True)
    RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', 'project.logs')
    install(manager)
    text = capsys.readouterr().out
    assert 'myapp' in text and 'security' in text.lower()


def test_corrupt_snapshot_does_not_block_install_or_remove(manager, paths, capsys):
    directory = paths.config / 'plugin-consent'
    directory.mkdir(mode=0o755)
    (directory / 'myapp.json').write_text('{')
    install(manager)
    manager.remove('dashboard')
    text = capsys.readouterr()
    assert 'myapp.json' in text.err + text.out


@pytest.mark.parametrize('operation', ['install', 'heal'])
@pytest.mark.parametrize('refuse', [False, True])
def test_source_scan_precedes_activation_and_refusal_stops_it(manager, monkeypatch, operation, refuse):
    from boxmunge import plugin_source
    from boxmunge.commands import quarantine_gate
    from tests.test_plugin_source import MANIFEST, IMAGE as SOURCE_IMAGE, stub_source_artifact
    artifact = plugin_source.SourceArtifact(MANIFEST, SOURCE_IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')
    monkeypatch.setattr(plugin_source, 'build_source', stub_source_artifact(artifact))
    scans = []
    def scan(paths, name, image):
        scans.append((name, image))
        manager.backend.calls.append('scan')
        if refuse:
            raise ValueError('scan refused image')
    monkeypatch.setattr(quarantine_gate, 'scan_plugin_image', scan, raising=False)
    if operation == 'heal':
        monkeypatch.setattr(quarantine_gate, 'scan_plugin_image', lambda *a: None)
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
        monkeypatch.setattr(quarantine_gate, 'scan_plugin_image', scan)
        manager.backend.calls.clear()
        problems = manager.heal()
        assert bool(problems) is refuse
    elif refuse:
        with pytest.raises(InstallFailed, match='scan refused image'):
            manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    else:
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert scans == [('dashboard', SOURCE_IMAGE)]
    calls = manager.backend.calls
    if refuse and operation == 'install':
        assert 'activate' not in calls
    else:
        assert calls.index('scan') + 1 == calls.index('activate')
