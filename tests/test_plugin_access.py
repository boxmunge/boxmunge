# SPDX-License-Identifier: Apache-2.0
"""Consent combines at the project boundary and stays below the ceiling."""
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent, Need, resolve
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_policy import DEFAULT_READS, ACTION_TIERS, BoxPolicy


@pytest.fixture(autouse=True)
def consent_owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def manifest(tier=None):
    return parse_project_consent({"allow": {"optimus": tier}} if tier else None)


def decide(policy=BoxPolicy(), box=None, consent=None, need=Need.APP_ACTION, project="shop", plugin="optimus", flags=None):
    from boxmunge.plugin_root_flags import RootFlags
    return resolve(policy, BoxConsent() if box is None else box,
                   manifest() if consent is None else consent, plugin, project, need,
                   flags=RootFlags() if flags is None else flags)


@pytest.mark.parametrize("need", [Need.PLATFORM_READ("project.get"), Need.PLATFORM_ACTION("project.pause"), Need.APP_DATA, Need.APP_ACTION])
@pytest.mark.parametrize("tier", [None, "observe", "operate", "manage"])
@pytest.mark.parametrize("permits", [False, True])
def test_full_decision_table(need, tier, permits):
    policy = BoxPolicy() if permits else BoxPolicy(platform_reads=frozenset(), platform_actions=frozenset(), app_data=False, app_action=False)
    decision = decide(policy=policy, consent=manifest(tier), need=need)
    required = 1 if need == Need.APP_DATA else 2 if need == Need.APP_ACTION else 3
    expected = permits and (need == Need.PLATFORM_READ("project.get") or
                            [None, "observe", "operate", "manage"].index(tier) >= required)
    assert decision.allowed is expected
    if not expected:
        assert decision.reason and decision.remedy


@pytest.mark.parametrize("manifest_tier", [None, "observe", "operate", "manage"])
@pytest.mark.parametrize("box_tier", ["observe", "operate", "manage"])
def test_union_of_manifest_and_box_entries(paths, manifest_tier, box_tier):
    BoxConsent.add(paths, "shop", "optimus", box_tier, "root consent")
    box = BoxConsent.load(paths)
    assert decide(box=box, consent=manifest(manifest_tier), need=Need.APP_DATA).allowed
    assert decide(box=box, consent=manifest(manifest_tier)).allowed is (bool({"operate", "manage"} & {manifest_tier, box_tier}))
    assert not decide(box=box, project="elsewhere").allowed
    assert not decide(box=box, plugin="another").allowed


@pytest.mark.parametrize("tier", ["observe", "operate", "manage"])
def test_root_wildcard_entry_grants_its_level_everywhere(paths, tier):
    BoxConsent.add(paths, "*", "optimus", tier, "root wildcard")
    BoxConsent.add(paths, "shop", "optimus", "observe", "project observation")
    for project in ("shop", "new-project"):
        assert decide(box=BoxConsent.load(paths), project=project).allowed is (tier in {"operate", "manage"})
        assert decide(box=BoxConsent.load(paths), project=project, need=Need.PLATFORM_ACTION("project.pause")).allowed is (tier == "manage")
    assert BoxConsent.entries_naming_plugin(paths, "optimus") == ["*", "shop"]
    assert not decide(box=BoxConsent.load(paths), plugin="another").allowed


def test_manifest_wildcard_observe_applies_to_any_plugin():
    consent = parse_project_consent({"allow": {"*": "observe", "optimus": "operate"}})
    assert decide(consent=consent, plugin="later", need=Need.APP_DATA).allowed
    assert not decide(consent=consent, plugin="later").allowed
    assert decide(consent=consent).allowed


@pytest.mark.parametrize("op", ACTION_TIERS)
def test_platform_actions_require_manage(op):
    need = Need.PLATFORM_ACTION(op)
    assert not decide(need=need).allowed
    assert not decide(need=need, consent=manifest("observe")).allowed
    assert not decide(need=need, consent=manifest("operate")).allowed
    assert decide(need=need, consent=manifest("manage")).allowed


def test_policy_is_a_ceiling_consent_cannot_exceed(paths):
    BoxConsent.add(paths, "*", "optimus", "operate", "root")
    policy = replace(BoxPolicy(), platform_actions=frozenset(), platform_reads=frozenset())
    for need in (Need.PLATFORM_READ("project.get"), Need.PLATFORM_ACTION("project.pause")):
        result = decide(policy=policy, box=BoxConsent.load(paths), consent=manifest("operate"), need=need)
        assert not result.allowed and "policy" in result.reason.lower()


@pytest.mark.parametrize("op", ["security.summary", "security.project", "supply_chain.summary", "supply_chain.project", "sessions.end", "security_view"])
def test_security_view_never_from_consent(paths, op):
    BoxConsent.add(paths, "*", "optimus", "operate", "root")
    for need in (Need.PLATFORM_READ(op), Need.PLATFORM_ACTION(op)):
        result = decide(box=BoxConsent.load(paths), consent=manifest("operate"), need=need)
        assert not result.allowed
        assert "root" in result.remedy.lower()


def test_refusal_remedy_names_manifest_line():
    result = decide()
    assert "Project shop does not allow plugin optimus to operate" in result.reason
    assert "plugins: allow: {optimus: operate}" in result.remedy
    assert "deploy shop" in result.remedy
    assert "sudo boxmunge-server plugin access add optimus --project shop --level operate" in result.remedy
    assert "optimus: observe" in decide(need=Need.APP_DATA).remedy
    managed = decide(need=Need.PLATFORM_ACTION("project.pause"), consent=manifest("operate"))
    assert "optimus: manage" in managed.remedy
    assert "access add optimus --project shop --level manage" in managed.remedy


def test_resolve_reads_no_files(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("resolve must use only supplied values")
    monkeypatch.setattr(os, "open", denied)
    assert decide(consent=manifest("operate")).allowed


def test_need_rejects_unknown_variants():
    with pytest.raises(ValueError):
        Need("unknown")
    with pytest.raises(ValueError):
        Need("platform_read")
    with pytest.raises(ValueError):
        Need("app_data", "security.summary")


def write_consent(paths, doc):
    file = paths.config / "plugin-access.yml"
    file.write_text(yaml.safe_dump(doc))
    file.chmod(0o644)
    return file


def document(tier="observe", origin="root"):
    return {"version": 1, "entries": {"shop": {"optimus": {"tier": tier, "origin": origin}}}}


def test_box_consent_roundtrip_and_modes(paths):
    BoxConsent.add(paths, "shop", "optimus", "observe", "migrated from 0.13.0")
    box = BoxConsent.load(paths)
    assert box.entries["shop"]["optimus"].tier == "observe"
    assert box.entries["shop"]["optimus"].origin == "migrated from 0.13.0"
    file = paths.config / "plugin-access.yml"
    assert file.stat().st_uid == os.getuid()
    assert file.stat().st_mode & 0o777 == 0o644
    lock = paths.config / "ui-state" / "plugin-access.lock"
    assert lock.stat().st_uid == os.getuid() and lock.stat().st_mode & 0o777 == 0o600
    assert lock.parent.stat().st_mode & 0o777 == 0o700
    BoxConsent.add(paths, "shop", "optimus", "operate", "root changed it")
    assert decide(box=BoxConsent.load(paths)).allowed
    with pytest.raises(TypeError):
        box.entries["shop"]["later"] = box.entries["shop"]["optimus"]


def test_clear_project_removes_all_entries_for_project(paths):
    for project, plugin in (("shop", "optimus"), ("shop", "another"), ("blog", "optimus"), ("*", "optimus")):
        BoxConsent.add(paths, project, plugin, "operate", "root")
    BoxConsent.clear_project(paths, "shop")
    BoxConsent.clear_project(paths, "shop")
    assert BoxConsent.entries_naming_plugin(paths, "optimus") == ["*", "blog"]
    assert BoxConsent.entries_naming_plugin(paths, "another") == []
    BoxConsent.remove(paths, "blog", "optimus")
    BoxConsent.remove(paths, "blog", "optimus")
    assert set(BoxConsent.load(paths).entries) == {"*"}
    BoxConsent.clear_project(paths, "*")
    assert BoxConsent.load(paths).entries == {}


@pytest.mark.parametrize("problem", ["symlink", "directory", "hardlink", "fifo", "owner", "mode", "oversize", "unknown", "bad_tier", "malformed", "empty"])
def test_box_consent_file_safety(paths, monkeypatch, problem):
    file = write_consent(paths, document())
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
        file.chmod(0o600)
    elif problem == "oversize":
        file.write_bytes(b" " * (64 * 1024 + 1))
    elif problem == "unknown":
        file.write_text("version: 1\nentries: {}\nallow_all: true\n")
    elif problem == "bad_tier":
        write_consent(paths, document("govern"))
    elif problem == "malformed":
        file.write_text("{broken")
    elif problem == "empty":
        file.write_text("")
    with pytest.raises((ValueError, OSError)):
        BoxConsent.load(paths)
    with pytest.raises((ValueError, OSError)):
        BoxConsent.add(paths, "shop", "optimus", "operate", "root")


@pytest.mark.parametrize("doc", [
    {}, {"version": True, "entries": {}}, {"version": 2, "entries": {}},
    {"version": 1, "entries": []}, {"version": 1, "entries": {"../shop": {}}},
    {"version": 1, "entries": {"shop": {"*": {"tier": "observe", "origin": "root"}}}},
    {"version": 1, "entries": {"shop": {"optimus": "observe"}}},
    {"version": 1, "entries": {"shop": {"optimus": {"tier": "observe", "origin": "root", "extra": True}}}},
    document(origin=""), document(origin=False), document(tier=True),
])
def test_box_consent_rejects_invalid_schema(paths, doc):
    write_consent(paths, doc)
    with pytest.raises(ValueError):
        BoxConsent.load(paths)


@pytest.mark.parametrize("args", [("../shop", "optimus", "operate", "root"), ("shop", "*", "operate", "root"), ("shop", "optimus", "govern", "root"), ("shop", "optimus", "observe", "")])
def test_add_validates_before_writing(paths, args):
    with pytest.raises(ValueError):
        BoxConsent.add(paths, *args)
    assert not (paths.config / "plugin-access.yml").exists()


@pytest.mark.parametrize("problem", ["symlink", "directory_owner", "directory_mode", "lock_symlink", "lock_owner"])
def test_consent_lock_safety(paths, monkeypatch, problem):
    private = paths.config / "ui-state"
    private.mkdir(mode=0o700)
    lock = private / "plugin-access.lock"
    if problem == "symlink":
        private.rename(paths.config / "real-private")
        private.symlink_to(paths.config / "real-private", target_is_directory=True)
    elif problem == "directory_owner":
        monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    elif problem == "directory_mode":
        private.chmod(0o755)
    elif problem == "lock_symlink":
        target = paths.config / "target"
        target.write_text("unchanged")
        lock.symlink_to(target)
    elif problem == "lock_owner":
        lock.touch(mode=0o600)
        actual = os.fstat
        inode = lock.stat().st_ino
        def other_owner(fd):
            st = actual(fd)
            if st.st_ino == inode:
                values = list(st)
                values[4] = os.getuid() + 1
                return os.stat_result(values)
            return st
        monkeypatch.setattr(os, "fstat", other_owner)
    with pytest.raises((ValueError, OSError)):
        BoxConsent.add(paths, "shop", "optimus", "operate", "root")
    assert not (paths.config / "plugin-access.yml").exists()


def test_concurrent_add_remove_under_the_lock(paths):
    for i in range(12):
        BoxConsent.add(paths, "shop", f"old-{i}", "observe", "root")
    def mutate(i):
        BoxConsent.add(paths, "shop", f"new-{i}", "operate", "root")
        BoxConsent.remove(paths, "shop", f"old-{i}")
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(mutate, range(12)))
    assert set(BoxConsent.load(paths).entries["shop"]) == {f"new-{i}" for i in range(12)}


def test_oversize_write_preserves_previous_file(paths):
    BoxConsent.add(paths, "shop", "optimus", "observe", "root")
    before = (paths.config / "plugin-access.yml").read_bytes()
    with pytest.raises(ValueError, match="64 KiB"):
        BoxConsent.add(paths, "shop", "another", "operate", "x" * (64 * 1024))
    assert (paths.config / "plugin-access.yml").read_bytes() == before


def box_wide_catalogue_names():
    from boxmunge.api.actions import build_registry
    return [action.name for action in build_registry().actions()
            if action.supervisor_only or "project" not in action.params.get("required", [])]


@pytest.mark.parametrize("op", box_wide_catalogue_names())
@pytest.mark.parametrize("source", ["manifest", "box_project", "box_wildcard"])
def test_every_box_wide_catalogue_action_denied(op, source):
    from boxmunge.plugin_access import ConsentEntry
    box = BoxConsent.of({("*" if source == "box_wildcard" else "shop"):
                      {"optimus": ConsentEntry("manage", "root")}}) if source != "manifest" else BoxConsent()
    result = decide(box=box, consent=manifest("manage") if source == "manifest" else manifest(),
                    need=Need.PLATFORM_ACTION(op))
    assert not result.allowed
    assert "box-wide" in result.reason.lower()
    assert "root enablement" in result.reason.lower()
    assert "root" in result.remedy.lower()


@pytest.mark.parametrize("op", [op for op in box_wide_catalogue_names() if op not in DEFAULT_READS])
@pytest.mark.parametrize("source", ["manifest", "box_project", "box_wildcard"])
def test_box_wide_reads_outside_the_default_set_are_denied_whatever_the_consent(op, source):
    from boxmunge.plugin_access import ConsentEntry
    box = BoxConsent.of({("*" if source == "box_wildcard" else "shop"):
                      {"optimus": ConsentEntry("manage", "root")}}) if source != "manifest" else BoxConsent()
    result = decide(box=box, consent=manifest("manage") if source == "manifest" else manifest(),
                    need=Need.PLATFORM_READ(op))
    assert not result.allowed


@pytest.mark.parametrize("op", sorted(DEFAULT_READS))
@pytest.mark.parametrize("source", ["no_consent", "manifest", "box_wildcard"])
def test_every_default_read_resolves_allowed(op, source):
    from boxmunge.plugin_access import ConsentEntry
    box = BoxConsent.of({"*": {"optimus": ConsentEntry("manage", "root")}}) if source == "box_wildcard" else BoxConsent()
    result = decide(box=box, consent=manifest("manage") if source == "manifest" else manifest(),
                    need=Need.PLATFORM_READ(op))
    assert result.allowed


def test_new_catalogue_action_stays_unavailable_until_deliberately_listed():
    from dataclasses import replace
    from boxmunge.api.actions import build_registry
    registry = build_registry()
    registry.register(replace(registry.get("project.pause"), name="project.future_action"))
    action = registry.get("project.future_action")
    assert "project" in action.params["required"]
    assert BoxPolicy().platform_action(action.name) is None
    for kind in (Need.PLATFORM_READ, Need.PLATFORM_ACTION):
        result = decide(consent=manifest("operate"), need=kind(action.name))
        assert not result.allowed
        assert "policy" in result.reason.lower()


def test_consent_mutation_preserves_unavailable_document(paths):
    file = write_consent(paths, document())
    file.write_text("{broken")
    before = file.read_bytes()
    for change in (lambda: BoxConsent.add(paths, "shop", "optimus", "operate", "root"),
                   lambda: BoxConsent.remove(paths, "shop", "optimus"),
                   lambda: BoxConsent.clear_project(paths, "shop")):
        with pytest.raises(plugin_policy.AccessUnavailable):
            change()
        assert file.read_bytes() == before


@pytest.mark.parametrize("op", ["project.logs", "security.project"])
@pytest.mark.parametrize("tier", [None, "observe", "operate", "manage"])
@pytest.mark.parametrize("source", ["manifest", "box_project", "box_wildcard"])
def test_sensitive_reads_require_flags_whatever_the_consent(op, tier, source):
    from boxmunge.plugin_access import ConsentEntry
    box = BoxConsent.of({("*" if source == "box_wildcard" else "shop"):
                         {"optimus": ConsentEntry(tier, "root")}}) if tier and source != "manifest" else BoxConsent()
    result = decide(box=box, consent=manifest(tier) if source == "manifest" else manifest(), need=Need.SENSITIVE_READ(op))
    assert not result.allowed
    assert "root" in result.remedy
    assert op in result.reason
    for kind in (Need.PLATFORM_READ, Need.PLATFORM_ACTION):
        assert not decide(box=box, consent=manifest(tier), need=kind(op)).allowed


@pytest.mark.parametrize("op", ["project.logs", "security.project"])
def test_sensitive_flags_are_scoped_and_below_policy(op):
    from boxmunge.plugin_root_flags import RootFlags
    flags = RootFlags.of({"shop": {"optimus": [op]}})
    need = Need.SENSITIVE_READ(op)
    assert decide(flags=flags, need=need).allowed
    assert not decide(flags=flags, need=need, plugin="other").allowed
    assert not decide(flags=flags, need=need, project="other").allowed
    assert not decide(flags=flags, need=Need.SENSITIVE_READ("security.project" if op == "project.logs" else "project.logs")).allowed
    policy = replace(BoxPolicy(), sensitive_reads=frozenset())
    result = decide(policy=policy, flags=flags, need=need)
    assert not result.allowed and "policy" in result.reason.lower()
    assert not decide(flags=flags, need=Need.PLATFORM_READ(op)).allowed


@pytest.mark.parametrize("op", ["security.summary", "supply_chain.summary", "supply_chain.project", "sessions.end"])
@pytest.mark.parametrize("tier", [None, "observe", "operate", "manage"])
def test_security_flag_requires_named_operation_and_policy(op, tier):
    from boxmunge.plugin_access import SECURITY_COMMAND
    from boxmunge.plugin_root_flags import RootFlags
    need = Need.SECURITY_VIEW(op)
    refused = decide(consent=manifest(tier), need=need)
    assert not refused.allowed
    assert SECURITY_COMMAND.format(plugin="optimus") in refused.remedy
    flags = RootFlags.of(security=["optimus"])
    allowed = decide(flags=flags, need=need)
    assert allowed.allowed and "passkey" in allowed.reason
    assert not decide(flags=flags, need=need, plugin="other").allowed
    assert decide(flags=flags, need=need, project="other").allowed
    policy = replace(BoxPolicy(), security_views=frozenset())
    assert not decide(policy=policy, flags=flags, need=need).allowed
    for kind in (Need.PLATFORM_READ, Need.PLATFORM_ACTION):
        assert not decide(flags=flags, consent=manifest("manage"), need=kind(op)).allowed


@pytest.mark.parametrize("op", ["new.action", "security_view", "sessions.signout", "supply_chain.trust_host", "project.get"])
def test_unknown_flag_operations_cannot_gain_access(op):
    from boxmunge.plugin_root_flags import RootFlags
    flags = RootFlags.of({"shop": {"optimus": ["project.logs", "security.project"]}}, ["optimus"])
    for kind in (Need.SENSITIVE_READ, Need.SECURITY_VIEW):
        assert not decide(flags=flags, consent=manifest("manage"), need=kind(op)).allowed


def test_flags_resolution_reads_no_files(monkeypatch):
    from boxmunge.plugin_root_flags import RootFlags
    flags = RootFlags.of({"shop": {"optimus": ["project.logs"]}}, ["optimus"])
    def denied(*args, **kwargs):
        raise AssertionError("resolve must use only supplied values")
    monkeypatch.setattr(os, "open", denied)
    assert decide(flags=flags, need=Need.SENSITIVE_READ("project.logs")).allowed
    assert decide(flags=flags, need=Need.SECURITY_VIEW("sessions.end")).allowed


@pytest.mark.parametrize("kind", ["sensitive_read", "security_view"])
def test_flag_needs_require_an_operation(kind):
    with pytest.raises(ValueError):
        Need(kind)


@pytest.mark.parametrize('operation,read', [('project.logs', 'logs'), ('security.project', 'security')])
def test_sensitive_remedy_uses_cli_read_alias(operation, read):
    decision = decide(need=Need.SENSITIVE_READ(operation))
    assert f'plugin access sensitive add optimus --read {read} --project shop`' in decision.remedy


def test_box_consent_rejects_old_in_file_migration_marker():
    with pytest.raises(ValueError, match="migration_0130"):
        BoxConsent._from_document({"version": 1, "entries": {},
                                   "migration_0130": {"source_revision": "absent", "notices": []}})
