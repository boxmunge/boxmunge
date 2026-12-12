# SPDX-License-Identifier: Apache-2.0
"""The box ceiling admits only named reads and tiered actions."""
import os
from dataclasses import replace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.plugin_policy import ACTION_TIERS, DEFAULT_READS, BoxPolicy, Tier


@pytest.fixture(autouse=True)
def policy_owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def write_policy(paths, doc):
    file = paths.config / "plugin-policy.yml"
    file.write_text(yaml.safe_dump(doc))
    file.chmod(0o644)
    return file


def test_app_catalog_is_project_consent_not_a_default_read(paths):
    from boxmunge.plugin_policy import APP_DATA_OPERATIONS
    policy = BoxPolicy.load(paths)
    assert not policy.platform_read("app.catalog")
    assert {"app.catalog", "app.data"} == APP_DATA_OPERATIONS


def test_default_read_set_excludes_logs_env_config(paths):
    policy = BoxPolicy.load(paths)
    assert DEFAULT_READS == {
        "status.get", "health.get", "jobs.list", "job.get", "project.get",
        "backups.list",
    }
    assert all(policy.platform_read(op) for op in DEFAULT_READS)
    for op in ("project.logs", "job.events", "oplog.query", "env", "config", "secrets", "files", "platform.info"):
        assert not policy.platform_read(op)


def test_every_action_has_a_tier(paths):
    from boxmunge.api.actions import build_registry
    from boxmunge.api.principal import Tier as CatalogueTier

    actions = build_registry()._actions
    policy = BoxPolicy.load(paths)
    assert ACTION_TIERS
    for name, tier in ACTION_TIERS.items():
        assert name in actions
        assert name == "project.health" or actions[name].tier is not CatalogueTier.OBSERVE
        assert tier in (Tier.SESSION, Tier.PASSKEY)
        assert policy.platform_action(name) is tier
    assert {name for name, action in actions.items() if action.supervisor_only} <= ACTION_TIERS.keys()
    assert {name for name, tier in ACTION_TIERS.items() if tier is Tier.SESSION} == {"project.backup", "project.health"}
    assert {"project.pause", "project.resume", "project.rollback", "project.restore", "project.deploy"} <= ACTION_TIERS.keys()


def test_unlisted_action_unavailable(paths):
    policy = BoxPolicy.load(paths)
    for op in ("new.action", "project.stage", "job.cancel", "smoke.run", "sessions.end"):
        assert policy.platform_action(op) is None


def test_smoke_run_is_a_session_action_not_a_default_read(paths):
    policy = BoxPolicy.load(paths)
    assert policy.platform_action("project.health") is Tier.SESSION
    assert not policy.platform_read("project.health")


def test_policy_narrows_named_reads_actions_and_app_access(paths):
    write_policy(paths, {"version": 1, "platform_reads": ["status.get"],
                         "platform_actions": ["project.backup"], "app_data": False, "app_action": False})
    policy = BoxPolicy.load(paths)
    assert policy.platform_read("status.get")
    assert not policy.platform_read("project.get")
    assert policy.platform_action("project.backup") is Tier.SESSION
    assert policy.platform_action("project.pause") is None
    assert not policy.app_data and not policy.app_action
    assert BoxPolicy.load(paths) == policy


@pytest.mark.parametrize("field,value", [
    ("platform_reads", ["project.logs"]), ("platform_actions", ["new.action"]),
    ("platform_actions", {"project.backup": "session"}),
    ("platform_reads", "status.get"), ("platform_actions", [False]),
    ("platform_reads", ["status.get", "status.get"]), ("platform_reads", None),
    ("app_data", "yes"), ("app_action", 1), ("unknown", True), ("version", True), ("version", 2),
])
def test_policy_file_cannot_add_reads_or_actions(paths, field, value):
    write_policy(paths, {"version": 1, field: value})
    with pytest.raises(ValueError):
        BoxPolicy.load(paths)


def test_in_memory_policy_cannot_expand_the_ceiling():
    with pytest.raises(ValueError):
        replace(BoxPolicy(), platform_reads=frozenset({"project.logs"}))
    with pytest.raises(ValueError):
        replace(BoxPolicy(), platform_actions=frozenset({"new.action"}))


@pytest.mark.parametrize("problem", ["symlink", "directory", "hardlink", "fifo", "owner", "mode", "oversize", "unknown", "malformed", "empty"])
def test_policy_file_safety(paths, monkeypatch, problem):
    file = write_policy(paths, {"version": 1})
    if problem == "symlink":
        file.rename(file.with_suffix(".real"))
        file.symlink_to(file.with_suffix(".real"))
    elif problem == "directory":
        file.unlink()
        file.mkdir()
    elif problem == "hardlink":
        os.link(file, file.with_suffix(".link"))
    elif problem == "fifo":
        file.unlink()
        os.mkfifo(file)
    elif problem == "owner":
        actual, inode = os.fstat, file.stat().st_ino
        def other_owner(fd):
            st = actual(fd)
            if st.st_ino == inode:
                values = list(st)
                values[4] = os.getuid() + 1
                return os.stat_result(values)
            return st
        monkeypatch.setattr(os, "fstat", other_owner)
    elif problem == "mode":
        file.chmod(0o666)
    elif problem == "oversize":
        file.write_bytes(b" " * (64 * 1024 + 1))
    elif problem == "unknown":
        file.write_text("version: 1\nallow_everything: true\n")
    elif problem == "malformed":
        file.write_text("{broken")
    elif problem == "empty":
        file.write_text("")
    with pytest.raises((ValueError, OSError)):
        BoxPolicy.load(paths)


@pytest.mark.parametrize("problem", ["symlink", "mode", "owner"])
def test_policy_checks_config_directory(paths, monkeypatch, problem):
    if problem == "symlink":
        paths.config.rename(paths.root / "real-config")
        paths.config.symlink_to(paths.root / "real-config", target_is_directory=True)
    elif problem == "mode":
        paths.config.chmod(0o777)
    else:
        monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    with pytest.raises((ValueError, OSError)):
        BoxPolicy.load(paths)


def test_absent_config_defaults_without_creating_it(tmp_path):
    from boxmunge.paths import BoxPaths
    paths = BoxPaths(tmp_path / "absent")
    assert BoxPolicy.load(paths) == BoxPolicy()
    assert not paths.root.exists()
