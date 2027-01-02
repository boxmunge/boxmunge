# SPDX-License-Identifier: Apache-2.0
"""Handing a box to an older release: what is in force, no more, wherever it is stopped."""
import fcntl
import itertools

import pytest

from boxmunge.access import downgrade, edit, migration, store, version1
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint
from boxmunge.access.schema import AgentPrincipal, Credential
from boxmunge.plugin_access import BoxConsent, ConsentEntry
from boxmunge.plugin_root_flags import RootFlags
from tests.access_helpers import make_key
from tests.test_access_migration import CONSENT, FLAGS, STEPS, access_of, box, keys, revoke_key  # noqa: F401
from tests.test_access_version1 import consent_document, write
from tests.txn_helpers import crash_at

WRITE_STEPS = ["access-downgrade-rendered", "access-downgrade-keys", f"access-v1-written-{FLAGS}",
               f"access-v1-written-{CONSENT}", "access-downgrade-put-aside", "access-downgrade-unmarked"]


def older(paths):
    """What the older release reads."""
    return version1.read_consent(paths), version1.read_flags(paths)


def bytes_of(paths, keys):  # noqa: F811
    return [(paths.config / name).read_bytes() for name in store.V1_FILES] + [keys.read_bytes()]


def finished(paths):
    return not store.migrated(paths) and not paths.access_file.exists()


def project_key(paths, n):
    def mutate(work):
        agent, key = mint(IdKind.PRINCIPAL), make_key(n)
        work.access = edit.add_principal(work.access, agent, AgentPrincipal(
            "agent", format_time(work.now), work.access.owner, None))
        work.access = edit.add_credential(work.access, work.ledger, mint(IdKind.CREDENTIAL), Credential(
            agent, key.kind, key.fingerprint, key.line, "agent", format_time(work.now), None, "test", None))
    store.change(paths, mutate)


def test_the_older_release_gets_the_same_access_back(box, keys):  # noqa: F811
    before = older(box)
    migration.migrate(box)
    record = box.access_file.read_bytes()
    assert downgrade.write_version1(box) == [
        "Access: 1 owner key and the plugin access in force were written for the older release."]
    assert older(box) == before and keys.read_text() == f"{make_key(1).line} laptop\n"
    assert finished(box)
    kept = box.state / "migrations" / "0.14.1-downgraded" / "access.yml"
    assert kept.read_bytes() == record and kept.stat().st_mode & 0o777 == 0o640
    assert migration.earlier_copy(box).stat().st_mode & 0o777 == 0o640


def test_what_was_revoked_since_the_upgrade_stays_revoked_there_and_back(box, keys):  # noqa: F811
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    migration.migrate(box)
    BoxConsent.add(box, "blog", "optimus", "observe", "root")
    BoxConsent.remove(box, "shop", "optimus")
    revoke_key(box, 2)
    project_key(box, 3)
    entries = store.load_view(box).ledger.entries
    active = access_of(box)
    lines = downgrade.write_version1(box)
    assert older(box) == active and "shop" not in older(box)[0].entries
    assert keys.read_text() == f"{make_key(1).line} laptop\n"
    assert lines[1:] == ["WARNING: 1 project key was removed by the downgrade; "
                         "re-issue them after upgrading again. A connection one of them has open now can stay open "
                         "until it is closed. To close every connection of deploy: "
                         "sudo loginctl terminate-user deploy"]
    migration.migrate(box)
    view = store.load_view(box)
    assert access_of(box) == active
    assert view.ledger.entries[:len(entries)] == entries and not view.ledger.fault
    assert [row.fingerprint for row in view.access.credentials.values()] == [make_key(1).fingerprint]


def test_a_revocation_whose_row_is_still_in_the_file_counts(box):  # noqa: F811
    migration.migrate(box)
    assert crash_at("access-tombstones-appended", lambda: BoxConsent.remove(box, "shop", "optimus")) == 137
    downgrade.write_version1(box)
    assert "optimus" not in older(box)[0].entries.get("shop", {})


def test_a_reinstated_owner_key_is_kept_and_enrolled_again(box, keys):  # noqa: F811
    migration.migrate(box)
    revoke_key(box, 1)
    newest = store.load_view(box).ledger.entries[-1].hash
    store.change(box, lambda work: migration._enrol_keys(work, migration._owner_keys(), {make_key(1).line: newest}))
    downgrade.write_version1(box)
    assert keys.read_text() == f"{make_key(1).line} laptop\n"
    migration.migrate(box)
    (row,) = store.load_view(box).access.credentials.values()
    assert row.reinstates == newest


@pytest.mark.parametrize("step", WRITE_STEPS)
def test_stopped_anywhere_it_finishes_when_run_again(box, keys, step):  # noqa: F811
    migration.migrate(box)
    BoxConsent.remove(box, "shop", "optimus")
    BoxConsent.add(box, "blog", "optimus", "observe", "root")
    active = access_of(box)
    assert crash_at(step, lambda: downgrade.write_version1(box)) == 137
    if (box.config / CONSENT).exists():
        assert older(box) == active            # never a file that says anything else
    downgrade.write_version1(box)
    assert older(box) == active and finished(box)
    held = bytes_of(box, keys)
    assert downgrade.write_version1(box) == [] and bytes_of(box, keys) == held


@pytest.mark.parametrize("step", WRITE_STEPS)
def test_stopped_anywhere_going_forward_again_revives_nothing(box, step):  # noqa: F811
    migration.migrate(box)
    BoxConsent.remove(box, "shop", "optimus")
    active = access_of(box)
    assert crash_at(step, lambda: downgrade.write_version1(box)) == 137
    migration.migrate(box)
    assert access_of(box) == active and store.v1_files(box) == []


@pytest.mark.parametrize("step", STEPS)
def test_a_migration_stopped_at_any_step_goes_back_whole(box, keys, step):  # noqa: F811
    before = older(box)
    assert crash_at(step, lambda: migration.migrate(box)) == 137
    downgrade.write_version1(box)
    assert older(box) == before and finished(box)
    assert keys.read_text() == f"{make_key(1).line} laptop\n"


@pytest.mark.parametrize("step", STEPS)
def test_a_second_migration_stopped_at_any_step_revives_nothing(box, step):  # noqa: F811
    migration.migrate(box)
    BoxConsent.remove(box, "shop", "optimus")
    active = access_of(box)
    downgrade.write_version1(box)
    assert crash_at(step, lambda: migration.migrate(box)) == 137
    downgrade.write_version1(box)
    assert older(box) == active and finished(box)


def test_nothing_changes_access_between_the_marker_and_the_end_of_the_move(box):  # noqa: F811
    """The older files would still say what such a change had taken away."""
    assert crash_at("access-migration-marked", lambda: migration.migrate(box)) == 137
    with pytest.raises(ValueError, match="sudo boxmunge-server upgrade --apply"):
        BoxConsent.remove(box, "shop", "optimus")
    migration.migrate(box)
    BoxConsent.remove(box, "shop", "optimus")


def test_upgrading_again_rebuilds_the_aide_database_again(box):  # noqa: F811
    """It makes the access files afresh, which AIDE's database then does not hold."""
    migration.migrate(box)
    box.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    box.aide_rules_written.write_text("3\n")
    downgrade.write_version1(box)
    assert finished(box) and not box.aide_rules_written.exists()


def test_a_box_that_was_not_moved_is_left_as_it_is(box, keys):  # noqa: F811
    held = bytes_of(box, keys)
    assert downgrade.write_version1(box) == [] and bytes_of(box, keys) == held


@pytest.mark.parametrize("failing", [CONSENT, FLAGS])
def test_a_failed_write_leaves_plugins_no_access(box, monkeypatch, failing):  # noqa: F811
    migration.migrate(box)
    real = version1.atomic_write_bytes

    def write_bytes(path, *args, **kwargs):
        if path.name == failing:
            raise OSError(28, "No space left on device")
        real(path, *args, **kwargs)
    monkeypatch.setattr(version1, "atomic_write_bytes", write_bytes)
    with pytest.raises(OSError, match="No space"):
        downgrade.write_version1(box)
    assert store.v1_files(box) == [] and store.migrated(box)


def test_behind_damaged_tombstones_only_the_owners_keys_are_written(box, keys):  # noqa: F811
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    migration.migrate(box)
    revoke_key(box, 2)
    BoxConsent.remove(box, "shop", "optimus")
    box.access_tombstones.write_bytes(box.access_tombstones.read_bytes()[:-20])
    assert "access verify" in downgrade.refusal(box, "0.14.0")
    with pytest.raises(AccessFileError):
        downgrade.write_version1(box)
    assert keys.read_text() == f"{make_key(1).line} laptop\n"
    assert store.v1_files(box) == [] and store.migrated(box)


def test_a_rollback_does_not_wait_for_a_change_that_hangs(box, monkeypatch):  # noqa: F811
    migration.migrate(box)
    monkeypatch.setattr(downgrade, "LOCK_SECONDS", 0.2)
    with open(box.config / "ui-state" / "plugin-access.lock") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError, match="another change"):
            downgrade.write_version1(box)
    assert store.migrated(box) and store.v1_files(box) == []


def test_every_combination_of_revocations_projects_to_what_is_in_force(box):  # noqa: F811
    grants = [("shop", "optimus"), ("blog", "optimus"), ("*", "dash")]
    for size in range(len(grants) + 1):
        for gone in itertools.combinations(grants, size):
            write(box, CONSENT, consent_document())
            migration.migrate(box)
            for project, plugin in grants:
                BoxConsent.add(box, project, plugin, "observe", "root")
            for project, plugin in gone:
                BoxConsent.remove(box, project, plugin)
            active = access_of(box)
            downgrade.write_version1(box)
            assert older(box) == active
            assert not any(plugin in older(box)[0].entries.get(project, {}) for project, plugin in gone)


def test_a_force_target_says_what_an_open_connection_gets(box, capsys):  # noqa: F811
    migration.migrate(box)
    project_key(box, 3)
    downgrade.main(["write", str(box.root), "0.14.0"])
    (warning,) = [text for text in capsys.readouterr().out.splitlines() if text.startswith("WARNING: ")]
    assert "gets the ordinary deploy shell of 0.14.0, which has no project limits" in warning
    assert warning.endswith("sudo loginctl terminate-user deploy")


# --- the check, and which release takes over ----------------------------------

def test_the_check_changes_nothing_and_names_what_to_remove(box, keys, monkeypatch):  # noqa: F811
    assert downgrade.refusal(box, "0.14.0") == ""
    migration.migrate(box)
    before = box.access_file.read_bytes(), keys.read_bytes()
    assert downgrade.refusal(box, "0.14.0") == ""
    monkeypatch.setattr("boxmunge.plugin_policy.MAX_BYTES", 40)
    why = downgrade.refusal(box, "0.14.0")
    assert "sudo boxmunge-server plugin access remove" in why and "No downgrade was started" in why
    assert downgrade.refusal(box, "0.14.1") == downgrade.refusal(box, "0.15.0") == ""
    assert (box.access_file.read_bytes(), keys.read_bytes()) == before and store.v1_files(box) == []


@pytest.mark.parametrize("version, reads", [
    ("0.13.4", True), ("0.14.0", True), ("0.14.0-rc.2", True), ("0.14.0+build", True),
    ("0.14.1-rc.1", False), ("0.14.1", False), ("0.14.2", False), ("1.0.0", False)])
def test_which_releases_read_the_older_files(version, reads):
    assert downgrade.reads_version1(version) is reads


@pytest.mark.parametrize("live, installed, reads", [
    ("env-b", ["0.14.0"], True), ("env-b", ["0.14.1"], False), ("env-b", ["0.14.2rc1"], False),
    ("env-b", [], True), ("env-b", ["0.14.1", "0.14.0"], True), ("env-b", ["weird"], True), (None, ["0.14.1"], True)])
def test_the_release_in_the_other_slot_decides(paths, live, installed, reads):
    for name in installed:
        (paths.root / f"env-a/lib/python3.13/site-packages/boxmunge_server-{name}.dist-info").mkdir(parents=True)
    (paths.root / "env-b").mkdir()
    if live:
        (paths.root / "env-active").symlink_to(paths.root / live)
    assert downgrade.rollback_reads_version1(paths) is reads


def test_the_shims_entry_checks_and_writes(box, capsys):  # noqa: F811
    migration.migrate(box)
    assert downgrade.main(["check", str(box.root), "0.14.0"]) == 0 and store.migrated(box)
    assert downgrade.main(["write", str(box.root), "0.14.1"]) == 0 and store.migrated(box)
    assert downgrade.main(["write", str(box.root), "0.14.0"]) == 0 and finished(box)
    assert "owner key" in capsys.readouterr().out
    assert older(box)[0] != BoxConsent() and isinstance(older(box)[1], RootFlags)
    assert isinstance(older(box)[0].entries["shop"]["optimus"], ConsentEntry)
