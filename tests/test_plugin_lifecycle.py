# SPDX-License-Identifier: Apache-2.0
import copy
import os
from dataclasses import replace

import pytest

from boxmunge.api.audit import AuditError
from boxmunge.api.result import ActionError
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_manifest import validate
from boxmunge.plugin_overlay import generate
from boxmunge.plugin_store import PluginStore
from boxmunge.supply_chain.verify import Identity

IDENTITY = Identity("https://issuer.example.com", "^publisher$", "registry.example.com/plugins/dashboard")
BLOCK = {"name": "dashboard", "api": ">=1.0,<2.0", "grant": "operate", "role": "ui",
         "routes": {"host": "ui"}, "projects": ["myapp"]}
IMAGE = "registry.example.com/plugins/dashboard@sha256:" + "a" * 64


class Backend:
    def __init__(self):
        self.calls, self.fail, self.block = [], None, copy.deepcopy(BLOCK)

    def _call(self, step):
        self.calls.append(step)
        if self.fail == step:
            raise OSError("injected " + step)

    def artifact(self, *args):
        self._call("artifact")
        return {"image": IMAGE, "manifest": {"project": "dashboard", "plugin": self.block}}

    def default_host(self, _):
        return "ui.example.com"

    def preflight(self, host):
        self._call("preflight")

    def provision(self, name, entry, manifest):
        self._call("provision")
        assert entry["phase"] == "installing" or entry["phase"] == "active"

    def activate(self, name, entry, entries):
        self._call("activate")

    def refresh(self, name, entry):
        self._call("refresh")

    def remove(self, name, entry, entries):
        assert entry["phase"] == "removing"
        self._call("remove")


@pytest.fixture
def manager(paths):
    paths.audit_log.touch()
    return PluginManager(paths, Backend(), store=PluginStore(paths, owner=os.getuid()))


def install(manager, **kwargs):
    return manager.install("registry.example.com/plugins/dashboard", "1.2.3", IDENTITY, **kwargs)


def test_install_grant_change_remove_and_heal(manager):
    result = install(manager)
    assert result["uid"] == 62000 and result["phase"] == "active"
    assert manager.store.get("dashboard").tier.value == "operate"
    manager.heal()
    manager.grants("dashboard", "observe", ["myapp"])
    assert manager.store.get("dashboard").revision != result["revision"]
    manager.remove("dashboard")
    assert not manager.store.entries()
    assert manager.backend.calls == ["artifact", "preflight", "provision", "activate", "refresh",
        "provision", "activate", "refresh", "remove"]


@pytest.mark.parametrize("step", ["artifact", "preflight", "provision", "activate", "refresh"])
def test_failed_install_never_leaves_an_active_grant(manager, step):
    manager.backend.fail = step
    with pytest.raises(OSError, match="injected"):
        install(manager)
    if "dashboard" in manager.store.entries():
        assert manager.store.entries()["dashboard"]["phase"] == "failed"
        with pytest.raises(ActionError, match="not active"):
            manager.store.get("dashboard")
    manager.backend.fail = None
    assert install(manager)["phase"] == "active"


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


def test_all_projects_requires_explicit_operator_confirmation(manager):
    manager.backend.block["projects"] = "all"
    with pytest.raises(ValueError, match="confirm-all-projects"):
        install(manager)
    assert not manager.store.entries()
    assert install(manager, confirm_all=True)["projects"] == "all"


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


def test_assistant_cannot_be_upgraded_to_operate(manager):
    manager.backend.block.update(role="assistant", grant="observe")
    install(manager)
    with pytest.raises(ValueError, match="observe only"):
        manager.grants("dashboard", "operate", ["myapp"])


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
