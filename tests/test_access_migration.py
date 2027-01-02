# SPDX-License-Identifier: Apache-2.0
"""Moving a box to the access file: the same access as before, and safe to stop anywhere."""
import random
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.access import edit, migration, store, version1
from boxmunge.access.ids import AccessFileError
from boxmunge.commands.upgrade_steps import UpgradeGateError
from boxmunge.plugin_access import BoxConsent, Need, resolve
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_policy import BoxPolicy
from boxmunge.plugin_root_flags import RootFlags
from tests.access_helpers import make_key
from tests.test_access_version1 import consent_document, flags_document, write
from tests.txn_helpers import crash_at

CONSENT, FLAGS = version1.CONSENT_FILE, version1.FLAGS_FILE
STEPS = ["access-migration-written", "access-migration-rendered", "access-migration-filed",
         "access-migration-marked", f"access-v1-dropped-{CONSENT}", f"access-v1-dropped-{FLAGS}"]


@pytest.fixture
def keys(tmp_path, monkeypatch):
    file = tmp_path / "authorized_keys"
    file.write_text(f"{make_key(1).line} laptop\n")
    monkeypatch.setattr(version1, "authorized_keys", lambda: file)
    return file


@pytest.fixture
def box(paths, keys):
    """A 0.14.0 box: one key, two projects, and a plugin with every kind of access."""
    (paths.state / "projects.txt").write_text("shop\nblog\n")
    write(paths, CONSENT, consent_document("operate"))
    write(paths, FLAGS, flags_document())
    return paths


def access_of(paths):
    return BoxConsent.load(paths), RootFlags.load(paths)


def revoke_key(paths, n, reason="lost"):
    def mutate(work):
        held = work.view.credential_for_key(make_key(n).fingerprint)
        work.revoke(edit.revoke_credential, held, reason=reason, supervisor_allows_no_owner_key=True)
    store.change(paths, mutate)


def test_a_box_is_moved_with_the_same_access(box):
    before = version1.read_consent(box), version1.read_flags(box)
    originals = {name: (box.config / name).read_bytes() for name in store.V1_FILES}
    assert migration.migrate(box) == ["Access: 1 owner key, 2 projects enrolled; plugin access unchanged."]
    assert access_of(box) == before
    view = store.load_view(box)
    (credential,), (grant,) = view.access.credentials.values(), view.access.grants
    assert (credential.principal, credential.label, credential.origin, credential.expires_at) == \
        (view.access.owner, "laptop", migration.KEY_ORIGIN, None)
    assert {name: row.origin for name, row in view.access.projects.items()} == dict.fromkeys(
        ("shop", "blog"), "upgrade 0.14.1")
    assert grant.approvals == "confirm" and grant.origin == "root"
    assert store.migrated(box) and store.v1_files(box) == []
    kept = box.state / "migrations" / "0.14.1"
    assert {file.name: file.read_bytes() for file in kept.iterdir()} == originals


def test_running_it_again_changes_nothing_but_new_projects(box):
    migration.migrate(box)
    before = store.load_view(box).access
    assert migration.migrate(box) == []
    assert store.load_view(box).access == before
    (box.state / "projects.txt").write_text("shop\nblog\nnews\n")
    migration.migrate(box)
    after = store.load_view(box).access
    assert set(after.projects) == {"shop", "blog", "news"} and after.grants == before.grants


def test_a_grant_for_an_unregistered_project_is_kept_and_said(box):
    write(box, CONSENT, {"version": 1, "entries": {"old": {"optimus": {"tier": "manage", "origin": "root"}}}})
    before = version1.read_consent(box)
    migration.migrate(box)
    assert BoxConsent.load(box) == before
    assert store.load_view(box).access.projects["old"].origin == "v1 grant for an unregistered project"


@pytest.mark.parametrize("step", STEPS)
def test_stopped_at_any_step_it_can_be_run_again(box, step):
    before = version1.read_consent(box), version1.read_flags(box)
    assert crash_at(step, lambda: migration.migrate(box)) == 137
    migration.migrate(box)
    assert access_of(box) == before and store.migrated(box) and store.v1_files(box) == []
    view = store.load_view(box)
    assert len(view.access.credentials) == 1 and set(view.access.projects) == {"shop", "blog"}
    assert view.ledger.entries == ()


def test_a_missing_consent_file_stops_the_upgrade_when_plugins_are_installed(box, monkeypatch):
    file = box.config / CONSENT
    file.unlink()
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"dash": object()})
    with pytest.raises(UpgradeGateError, match="not activated") as refusal:
        migration.upgrade_access(box)
    for part in (str(file), "dash", "`version: 1`", "`entries: {}`", "root:deploy", "0644", "plugin access add"):
        assert part in str(refusal.value)
    assert not box.access_file.exists() and not store.migrated(box) and (box.config / FLAGS).exists()
    file.write_text("version: 1\nentries: {}\n")          # as the message says
    file.chmod(0o644)
    migration.upgrade_access(box)
    assert store.migrated(box) and BoxConsent.load(box).entries == {}


def test_a_box_without_plugins_needs_no_consent_file(paths, keys):
    lines = migration.migrate(paths)
    assert lines == ["Access: 1 owner key, 0 projects enrolled; plugin access unchanged."]
    assert store.migrated(paths)


def test_going_forward_after_a_rollback_that_wrote_nothing_needs_no_consent_file(box, monkeypatch):
    from boxmunge.access import downgrade
    migration.migrate(box)
    before = access_of(box)
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"optimus": object()})
    with monkeypatch.context() as patch:
        patch.setattr(version1, "write_plugin_access", lambda *args: (_ for _ in ()).throw(OSError("disk full")))
        with pytest.raises(OSError, match="disk full"):
            downgrade.write_version1(box)
    assert not (box.config / CONSENT).exists()
    assert migration.migrate(box) == [] and access_of(box) == before


@pytest.mark.parametrize("moved", [False, True])
def test_more_projects_than_the_file_holds_do_not_stop_the_upgrade(box, moved):
    """Every grant and key is moved. Projects without one go in up to the limit for new
    projects, which leaves room for keys and grants; the upgrade names the others."""
    if moved:
        before = migration.migrate(box) and access_of(box)
    else:
        before = version1.read_consent(box), version1.read_flags(box)
    names = [f"{n:04d}" for n in range(3000)]     # all digits: quoted, so the longest rows
    (box.state / "projects.txt").write_text("".join(f"{name}\n" for name in [*names, "shop", "blog"]))
    (line, *_) = migration.migrate(box)
    view = store.load_view(box)
    assert line.startswith("WARNING: ") and "not enrolled" in line and "80%" in line and "2999" not in view.access.projects
    assert access_of(box) == before and "shop" in view.access.projects
    assert len(view.access.credentials) == 1 and store.migrated(box)
    size = box.access_file.stat().st_size
    assert 0.75 * store.ACCESS_MAX_BYTES < size <= 0.8 * store.ACCESS_MAX_BYTES
    BoxConsent.remove(box, "shop", "optimus")
    assert box.access_file.stat().st_size < size


@pytest.mark.parametrize("damage", [
    lambda paths, keys: (paths.config / CONSENT).write_text("{broken"),
    lambda paths, keys: (paths.config / FLAGS).write_text("version: 3\n"),
    lambda paths, keys: keys.write_text(f'from="10.0.0.1" {make_key(1).line}\n'),
    lambda paths, keys: (paths.config / CONSENT).chmod(0o666),
])
def test_what_cannot_be_moved_stops_the_upgrade_with_the_old_files_in_place(box, keys, damage):
    damage(box, keys)
    before = {name: (box.config / name).read_bytes() for name in store.V1_FILES}
    with pytest.raises(UpgradeGateError, match="not activated"):
        migration.upgrade_access(box)
    assert {name: (box.config / name).read_bytes() for name in store.V1_FILES} == before
    assert not box.access_file.exists() and not store.migrated(box)


def test_access_that_would_not_fit_the_new_file_stops_the_upgrade(box, monkeypatch):
    monkeypatch.setattr("boxmunge.access.schema.ACCESS_MAX_BYTES", 500)
    monkeypatch.setattr(store, "ACCESS_MAX_BYTES", 500)
    with pytest.raises(UpgradeGateError):
        migration.upgrade_access(box)
    assert not box.access_file.exists() and len(store.v1_files(box)) == 2


@pytest.mark.parametrize("flow", ["_run_apply", "_run_full"])
def test_the_upgrade_moves_the_access_before_it_writes_anything_else(paths, monkeypatch, flow):
    from boxmunge.commands import upgrade_cmd
    seen = []
    monkeypatch.setattr(migration, "migrate", lambda paths: seen.append("access") or [])
    monkeypatch.setattr(upgrade_cmd, "create_stash", lambda paths: SimpleNamespace(path=Path("stash")))
    def regenerate(*args):
        assert seen == ["access"]
        raise upgrade_cmd.UpgradeGateError("far enough")
    monkeypatch.setattr(upgrade_cmd, "_migrate_regenerate_reload", regenerate)
    monkeypatch.setattr(upgrade_cmd, "_gate_failed", lambda *args: 1)
    assert getattr(upgrade_cmd, flow)(paths, "0.14.0", "0.14.1", *([True] if flow == "_run_full" else [])) == 1
    assert seen == ["access"]


# --- going back and forward again -------------------------------------------

def test_a_consent_file_an_older_release_wrote_since_is_the_newer(box):
    migration.migrate(box)
    write(box, CONSENT, consent_document("manage", "granted on the older release"))
    migration.migrate(box)
    consent, flags = access_of(box)
    assert consent.entries["shop"]["optimus"].tier == "manage" and flags == RootFlags()
    assert store.v1_files(box) == []


def test_projects_with_access_are_moved_past_the_limit_for_new_ones(box, monkeypatch):
    """shop has a grant; blog, only registered, has to wait."""
    write(box, CONSENT, {"version": 1, "entries": {"shop": {"optimus": {"tier": "manage", "origin": "root"}}}})
    write(box, FLAGS, {"version": 1, "sensitive": {}, "security": []})
    monkeypatch.setattr("boxmunge.access.enrolment.FULL_PERCENT", 0)
    (line, _) = migration.migrate(box)
    assert "1 project not enrolled: blog" in line
    assert set(store.load_view(box).access.projects) == {"shop"}


REPLACED = "is replaced"


def _agent(work):
    from boxmunge.access.ids import IdKind, format_time, mint
    from boxmunge.access.schema import AgentPrincipal
    work.access = edit.add_principal(work.access, mint(IdKind.PRINCIPAL), AgentPrincipal(
        "ci", format_time(work.now), work.access.owner, None))


@pytest.mark.parametrize("since", [
    lambda paths: BoxConsent.add(paths, "blog", "optimus", "observe", "root"),
    lambda paths: RootFlags.set_security(paths, "other", True),
    lambda paths: store.change(paths, _agent),
    lambda paths: version1.authorized_keys().write_text(f"{make_key(2).line} desk\n"),
], ids=["grant", "flag", "agent", "key"])
def test_replacing_a_file_that_holds_more_is_said(box, capsys, since):
    """The rollback wrote nothing, and the owner gave the plugin its access on the older release."""
    originals = {name: (box.config / name).read_bytes() for name in store.V1_FILES}
    migration.migrate(box)
    since(box)
    for name, body in originals.items():
        (box.config / name).write_bytes(body)
    migration.migrate(box)
    said = capsys.readouterr().out
    assert said.startswith("WARNING: ") and REPLACED in said and str(box.access_file) in said
    assert "not carried over" in said and "plugin access show" in said


@pytest.mark.parametrize("step", STEPS)
def test_finishing_an_interrupted_move_does_not_speak_of_replacing(box, capfd, step):
    assert crash_at(step, lambda: migration.migrate(box)) == 137
    migration.migrate(box)
    assert REPLACED not in capfd.readouterr().out


def test_replacing_is_said_before_the_file_is_written(box, capfd):
    """A stop right after the write leaves nothing to compare with on the next run."""
    migration.migrate(box)
    write(box, CONSENT, consent_document("manage", "granted on the older release"))
    assert crash_at("access-migration-written", lambda: migration.migrate(box)) == 137
    assert REPLACED in capfd.readouterr().out


def test_a_revoked_owner_key_is_not_enrolled_again(box, keys):
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    migration.migrate(box)
    revoke_key(box, 2)
    write(box, CONSENT, consent_document())            # an older release ran in between
    with pytest.raises(AccessFileError, match="line 2 holds a key that was revoked .*lost"):
        migration.migrate(box)
    keys.write_text(f"{make_key(1).line} laptop\n")
    migration.migrate(box)
    assert len(store.load_view(box).access.credentials) == 1


def test_a_reinstated_owner_key_stays_reinstated(box):
    migration.migrate(box)
    revoke_key(box, 1)
    newest = store.load_view(box).ledger.entries[-1].hash
    def add_again(work):
        keys = migration._owner_keys()
        migration._enrol_keys(work, keys, {make_key(1).line: newest})
    store.change(box, add_again)
    write(box, CONSENT, consent_document())
    migration.migrate(box)
    view = store.load_view(box)
    (id, row), = view.access.credentials.items()
    assert row.reinstates == newest and not view.credential_refusal(id, store.now())


# --- the owner's keys alone -------------------------------------------------

def test_owner_keys_can_be_enrolled_alone_before_the_migration(box, keys):
    assert migration.import_owner_keys(box) == ["Access: 1 owner key enrolled."]
    keys.write_text(keys.read_text() + f"{make_key(2).line} desk\n")
    # Each run starts afresh: the older release is still live, and its file is the one that counts.
    assert migration.import_owner_keys(box) == ["Access: 2 owner keys enrolled."]
    assert not store.migrated(box) and len(store.v1_files(box)) == 2
    before = version1.read_consent(box), version1.read_flags(box)
    migration.migrate(box)
    assert access_of(box) == before and len(store.load_view(box).access.credentials) == 2


def test_owner_keys_can_be_enrolled_alone_afterwards(box, keys):
    migration.migrate(box)
    before = store.load_view(box).access
    keys.write_text(f"{make_key(2).line} desk\n")
    migration.import_owner_keys(box)
    after = store.load_view(box).access
    assert after.grants == before.grants and len(after.credentials) == 2


def test_a_key_that_is_not_the_owners_is_not_made_the_owners(box, keys):
    from boxmunge.access.ids import IdKind, format_time, mint
    from boxmunge.access.schema import AgentPrincipal, Credential
    migration.migrate(box)
    key = make_key(3)
    def add(work):
        agent, at = mint(IdKind.PRINCIPAL), format_time(work.now)
        work.access = edit.add_principal(work.access, agent, AgentPrincipal("ci", at, work.access.owner, None))
        work.access = edit.add_credential(work.access, work.ledger, mint(IdKind.CREDENTIAL), Credential(
            agent, key.kind, key.fingerprint, key.line, "ci", at, None, "test", None))
    store.change(box, add)
    keys.write_text(f"{make_key(1).line}\n{key.line}\n")
    with pytest.raises(AccessFileError, match="line 2 .*not the owner's"):
        migration.import_owner_keys(box)


# --- the same decisions -----------------------------------------------------

PROJECTS, PLUGINS = ("shop", "blog", "gone"), ("optimus", "dash", "tools")
TIERS = ("observe", "operate", "manage")
NEEDS = (Need.APP_DATA, Need.APP_ACTION, Need.PLATFORM_READ("metrics.get"), Need.PLATFORM_ACTION("project.pause"),
         Need.PLATFORM_ACTION("project.deploy"), Need.SENSITIVE_READ("project.logs"),
         Need.SENSITIVE_READ("security.project"), Need.SECURITY_VIEW("security.summary"))


def generated(seed):
    pick = random.Random(seed)
    entries = {project: {plugin: {"tier": pick.choice(TIERS), "origin": f"origin {pick.randrange(3)}"}
                         for plugin in PLUGINS if pick.random() < 0.5}
               for project in (*PROJECTS, "*") if pick.random() < 0.7}
    sensitive = {project: {plugin: pick.sample(["project.logs", "security.project"], pick.randrange(3))
                           for plugin in PLUGINS if pick.random() < 0.5}
                 for project in PROJECTS if pick.random() < 0.7}
    security = [plugin for plugin in PLUGINS if pick.random() < 0.4]
    manifests = {project: pick.choice([None, {"allow": {pick.choice(PLUGINS): pick.choice(TIERS)}},
                                       {"allow": {"*": "observe"}}]) for project in PROJECTS}
    return ({"version": 1, "entries": entries}, {"version": 1, "sensitive": sensitive, "security": security},
            manifests)


def granted_by_root(consent, flags, plugin, project, need):
    """What the two old documents say, worked out without any of the code under test."""
    if need.kind == "sensitive_read":
        return need.op in flags["sensitive"].get(project, {}).get(plugin, [])
    if need.kind == "security_view":
        return plugin in flags["security"]
    level = {"app_data": 0, "app_action": 1, "platform_action": 2}[need.kind]
    return any(TIERS.index(consent["entries"].get(scope, {}).get(plugin, {"tier": "none"})["tier"]) >= level
               for scope in (project, "*") if plugin in consent["entries"].get(scope, {}))


@pytest.mark.parametrize("seed", range(60))
def test_every_decision_is_the_same_as_before(box, seed):
    consent, flags, manifests = generated(seed)
    write(box, CONSENT, consent)
    write(box, FLAGS, flags)
    policy = BoxPolicy.load(box)
    old = version1.read_consent(box), version1.read_flags(box)
    migration.migrate(box)
    new = access_of(box)
    for plugin in (*PLUGINS, "stranger"):
        for project in PROJECTS:
            for need in NEEDS:
                for manifest in (parse_project_consent(None), parse_project_consent(manifests[project])):
                    before = resolve(policy, old[0], manifest, plugin, project, need, flags=old[1])
                    after = resolve(policy, new[0], manifest, plugin, project, need, flags=new[1])
                    assert before == after, (plugin, project, need)
                if need.kind != "platform_read" and policy_permits(policy, need):
                    bare = resolve(policy, new[0], parse_project_consent(None), plugin, project, need, flags=new[1])
                    assert bare.allowed == granted_by_root(consent, flags, plugin, project, need), (plugin, project, need)


def policy_permits(policy, need):
    return {"app_data": lambda: policy.app_data, "app_action": lambda: policy.app_action,
            "platform_action": lambda: policy.platform_action(need.op),
            "sensitive_read": lambda: policy.sensitive_read(need.op),
            "security_view": lambda: policy.security_view(need.op)}[need.kind]()


def test_a_name_used_again_starts_with_no_access(paths, monkeypatch):
    from boxmunge.plugin_consent_snapshot import publish, read_snapshot, remove
    from tests.test_plugin_consent_snapshot import active
    active(paths, {"allow": {"dashboard": "manage"}})
    publish(paths, "shop")
    BoxConsent.add(paths, "shop", "dashboard", "manage", "root")
    RootFlags.grant_sensitive(paths, "shop", "dashboard", "project.logs")
    (paths.state / "projects.txt").write_text("")
    remove(paths, "shop")
    assert not (paths.config / "plugin-consent/shop.json").exists()
    active(paths, release="brand-new-project")
    publish(paths, "shop")
    assert not read_snapshot(paths, "shop")[1].allow
    assert "shop" not in BoxConsent.load(paths).entries and "shop" not in RootFlags.load(paths).sensitive
