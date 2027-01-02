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
        "backups.list", "appearance.get", "themes.list", "themes.asset", "metrics.get",
        "traffic.get", "shield.get", "usage.get", "schedule.get",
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
    assert {name for name, tier in ACTION_TIERS.items() if tier is Tier.SESSION} == {"project.backup", "project.health", "project.resume"}
    assert {"project.pause", "project.resume", "project.rollback", "project.restore", "project.deploy"} <= ACTION_TIERS.keys()


@pytest.mark.parametrize("operation", ACTION_TIERS)
def test_action_ceremony_matches_registry_risk(paths, operation):
    from boxmunge.api.actions import build_registry
    from boxmunge.api.risk import Risk
    risk = build_registry().get(operation).risk_level({"project": "shop"}, paths)
    assert ACTION_TIERS[operation] is (Tier.PASSKEY if risk is Risk.HIGH else Tier.SESSION)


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
        file.write_bytes(b" " * (256 * 1024 + 1))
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


def test_action_tiers_require_one_project_in_live_catalogue():
    from boxmunge.api.actions import build_registry
    actions = build_registry()._actions
    assert not [name for name in ACTION_TIERS if "project" not in actions[name].params.get("required", [])]
    for name in ACTION_TIERS:
        action = actions[name]
        assert "project" in action.params.get("required", []), name
        assert "project" in action.params["properties"], name
        assert not action.supervisor_only, name


def test_closed_box_wide_set_matches_live_catalogue():
    from boxmunge.api.actions import build_registry
    expected = frozenset(action.name for action in build_registry().actions()
                         if action.supervisor_only or "project" not in action.params.get("required", []))
    assert plugin_policy.BOX_WIDE_ACTIONS == expected
    assert not plugin_policy.BOX_WIDE_ACTIONS & ACTION_TIERS.keys()


@pytest.mark.parametrize("loader_name", ["policy", "consent", "flags"])
@pytest.mark.parametrize("problem", ["malformed", "schema", "unreadable", "symlink", "dangling", "owner", "oversize", "utf8", "config_mode", "deep_yaml"])
def test_unavailable_files_raise_distinct_error(paths, monkeypatch, loader_name, problem):
    from boxmunge.access import store
    from boxmunge.plugin_access import BoxConsent
    from boxmunge.plugin_root_flags import RootFlags
    name = {"policy": "plugin-policy.yml", "consent": "access.yml", "flags": "access.yml"}[loader_name]
    loader = {"policy": BoxPolicy, "consent": BoxConsent, "flags": RootFlags}[loader_name]
    file = paths.config / name
    if loader_name == "policy":
        file.write_text("version: 1\n")
        file.chmod(0o644)
    else:
        BoxConsent.create_empty(paths)
    reader = plugin_policy if loader_name == "policy" else store
    if problem == "malformed":
        file.write_text("{broken")
    elif problem == "schema":
        file.write_text("version: false\n")
    elif problem == "unreadable":
        original = reader.open_regular_nofollow
        def unreadable(path, *args, **kwargs):
            if path.name == name:
                raise PermissionError("file cannot be read")
            return original(path, *args, **kwargs)
        monkeypatch.setattr(reader, "open_regular_nofollow", unreadable)
    elif problem in ("symlink", "dangling"):
        target = file.with_suffix(".real")
        file.rename(target)
        file.symlink_to(target)
        if problem == "dangling":
            target.unlink()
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
    elif problem == "oversize":
        file.write_bytes(b" " * (256 * 1024 + 1))
    elif problem == "deep_yaml":
        file.write_text("x: " + "[" * 1500 + "0" + "]" * 1500)
    elif problem == "utf8":
        file.write_bytes(b"\xff")
    elif problem == "config_mode":
        paths.config.chmod(0o777)
    with pytest.raises(plugin_policy.AccessUnavailable) as caught:
        loader.load(paths)
    assert name in str(caught.value)
    assert caught.value.__cause__ is not None


def test_only_absent_policy_defaults(paths):
    from boxmunge.plugin_access import BoxConsent
    assert BoxPolicy.load(paths) == BoxPolicy()
    with pytest.raises(plugin_policy.AccessUnavailable) as caught:
        BoxConsent.load(paths)
    assert "config/access.yml" in str(caught.value)


def test_flag_policy_ceiling_names_closed_operations(paths):
    from boxmunge.plugin_policy import SENSITIVE_READS, SECURITY_OPERATIONS
    from boxmunge.api.actions import build_registry
    from boxmunge.api.principal import Tier as CatalogueTier
    assert SENSITIVE_READS == {"project.logs", "security.project"}
    views = {a.name for a in build_registry().actions() if a.tier is CatalogueTier.OBSERVE
             and a.name.startswith(("security.", "supply_chain."))} - SENSITIVE_READS
    assert SECURITY_OPERATIONS == views | {"sessions.end"}
    assert not (SENSITIVE_READS | SECURITY_OPERATIONS) & DEFAULT_READS
    policy = BoxPolicy.load(paths)
    assert policy.sensitive_reads == SENSITIVE_READS
    assert policy.security_views == SECURITY_OPERATIONS
    assert all(policy.security_view(op) is Tier.PASSKEY for op in SECURITY_OPERATIONS)
    assert all(policy.sensitive_read(op) is Tier.PASSKEY for op in SENSITIVE_READS)
    assert policy.sensitive_read('status.get') is None


@pytest.mark.parametrize("field,allowed", [("sensitive_reads", "project.logs"), ("security_views", "sessions.end")])
def test_flag_policy_file_only_narrows(paths, field, allowed):
    write_policy(paths, {"version": 1, field: [allowed]})
    assert getattr(BoxPolicy.load(paths), field) == {allowed}
    write_policy(paths, {"version": 1, field: []})
    assert not getattr(BoxPolicy.load(paths), field)
    for invalid in (["new.operation"], [allowed, allowed], {allowed: True}, [False], None):
        write_policy(paths, {"version": 1, field: invalid})
        with pytest.raises(plugin_policy.AccessUnavailable):
            BoxPolicy.load(paths)
    with pytest.raises(ValueError):
        replace(BoxPolicy(), **{field: frozenset({"new.operation"})})


@pytest.mark.parametrize("op", ["supply_chain.pin", "supply_chain.unpin", "supply_chain.approve"])
def test_project_supply_chain_actions_need_manage_and_passkey(op):
    from boxmunge.api.actions import build_registry
    from boxmunge.api.principal import Principal, refusal, supervisor_refusal
    from boxmunge.api.risk import Risk
    from boxmunge.plugin_access import BoxConsent, Need, resolve
    from boxmunge.plugin_consent_schema import parse_project_consent
    from boxmunge.plugin_root_flags import RootFlags
    action = build_registry().get(op)
    principal = Principal.plugin("optimus")
    assert "project" in action.params["required"]
    assert action.kinds is None or principal.kind in action.kinds
    assert refusal(principal, action.tier) is None
    assert not action.supervisor_only or supervisor_refusal(principal, op, {}) is None
    assert action.risk is Risk.HIGH
    assert BoxPolicy().platform_action(op) is Tier.PASSKEY
    for tier in ("observe", "operate", "manage"):
        consent = parse_project_consent({"allow": {"optimus": tier}})
        result = resolve(BoxPolicy(), BoxConsent(), consent, "optimus", "shop", Need.PLATFORM_ACTION(op), flags=RootFlags())
        assert result.allowed is (tier == "manage")


@pytest.mark.parametrize("op", ["supply_chain.skip_cooldown", "supply_chain.accept_drift"])
def test_supervisor_project_actions_stay_unavailable_to_plugins(op):
    from boxmunge.api.actions import build_registry
    from boxmunge.api.principal import Principal, refusal, supervisor_refusal
    action = build_registry().get(op)
    principal = Principal.plugin("optimus")
    assert "project" in action.params["required"]
    assert action.supervisor_only
    assert refusal(principal, action.tier) is not None
    assert supervisor_refusal(principal, op, {}) is not None
    assert BoxPolicy().platform_action(op) is None
