# SPDX-License-Identifier: Apache-2.0
"""The access file and its tombstones on disk: safe to read, changed whole or not at all."""
import os
import subprocess
import sys

import pytest

from boxmunge import plugin_policy
from boxmunge.access import edit, enrolment, store
from boxmunge.access.ids import AccessFileError
from boxmunge.access.plugin_grants import find
from boxmunge.access.tombstones import GENESIS
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_policy import AccessUnavailable
from boxmunge.plugin_root_flags import RootFlags
from tests.txn_helpers import crash_at


def grant(paths, plugin="optimus", project="shop"):
    BoxConsent.add(paths, project, plugin, "operate", "root")


def tiers(paths):
    return {(project, plugin): entry.tier for project, plugins in BoxConsent.load(paths).entries.items()
            for plugin, entry in plugins.items()}


def test_a_change_makes_both_files_with_their_modes(paths):
    grant(paths)
    BoxConsent.remove(paths, "shop", "optimus")
    for path, mode in ((paths.access_file, 0o644), (paths.access_tombstones, 0o644), (paths.access_marker, 0o644),
                       (paths.access_state, 0o751)):
        st = path.stat()
        assert (st.st_uid, st.st_mode & 0o777) == (os.getuid(), mode), path
    view = store.load_view(paths)
    assert view.ledger.fault is None and view.ledger.pending == 0
    assert view.access.head == view.ledger.head != GENESIS
    assert [entry.kind for entry in view.ledger.entries] == ["grant"]


def test_reading_needs_only_permission_to_pass_through_the_directory(paths):
    """What a plugin's process has: a user id of its own, no groups."""
    grant(paths)
    BoxConsent.remove(paths, "shop", "optimus")
    st = [path.stat().st_mode for path in (paths.access_state, paths.access_file, paths.access_tombstones)]
    assert st[0] & 0o007 == 0o001 and st[1] & 0o007 == st[2] & 0o007 == 0o004
    if not hasattr(os, "O_PATH"):
        pytest.skip("a search-only open of a directory needs Linux")
    paths.access_state.chmod(0o111)            # the owner now has what everyone else has
    try:
        assert store.load_view(paths).ledger.fault is None
        assert store.migrated(paths)
    finally:
        paths.access_state.chmod(0o751)


@pytest.mark.parametrize("which", ["access_file", "access_tombstones"])
@pytest.mark.parametrize("problem", ["symlink", "directory", "hardlink", "fifo", "owner", "group_write",
                                     "other_write", "unreadable", "oversize", "corrupt"])
def test_an_unsafe_file_refuses_plugins_and_is_named(paths, monkeypatch, which, problem):
    if problem == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads every file")
    grant(paths)
    BoxConsent.add(paths, "blog", "optimus", "observe", "root")
    BoxConsent.remove(paths, "blog", "optimus")
    file = getattr(paths, which)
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
        real, inode = os.fstat, file.stat().st_ino
        def other_owner(fd):
            st = real(fd)
            return os.stat_result([*st[:4], os.getuid() + 1, *st[5:]]) if st.st_ino == inode else st
        monkeypatch.setattr(os, "fstat", other_owner)
    elif problem == "group_write":
        file.chmod(0o664)
    elif problem == "other_write":
        file.chmod(0o646)
    elif problem == "unreadable":
        file.chmod(0)
    elif problem == "oversize":
        with file.open("ab") as stream:
            stream.truncate(5 * 1024 * 1024)
    else:
        file.write_bytes(b"{broken\n")
    for operation in (lambda: BoxConsent.load(paths), lambda: RootFlags.load(paths), lambda: grant(paths, "other")):
        with pytest.raises(AccessUnavailable) as refused:
            operation()
        assert file.name in str(refused.value)
    assert file.name in store.problem(paths)


def test_a_missing_tombstone_file_is_refused_once_something_was_revoked(paths):
    grant(paths)
    assert tiers(paths) == {("shop", "optimus"): "operate"}      # none recorded: nothing was revoked
    BoxConsent.remove(paths, "shop", "optimus")
    paths.access_tombstones.unlink()
    with pytest.raises(AccessUnavailable):
        BoxConsent.load(paths)


def test_an_access_file_that_does_not_parse_names_itself_and_the_command(paths):
    grant(paths)
    paths.access_file.write_text("version: 7\n")
    with pytest.raises(AccessFileError) as refused:
        store.load_view(paths)
    assert str(paths.access_file) in str(refused.value) and store.VERIFY_COMMAND in str(refused.value)


@pytest.mark.parametrize("failing", ["write", "fsync"])
def test_a_refused_append_changes_nothing(paths, monkeypatch, failing):
    grant(paths)
    grant(paths, "other")
    BoxConsent.remove(paths, "shop", "other")
    before = paths.access_file.read_bytes(), paths.access_tombstones.read_bytes()
    inode, real = paths.access_tombstones.stat().st_ino, getattr(os, failing)
    failed = []
    def full(fd, *data):
        if os.fstat(fd).st_ino == inode and not failed:
            if failing == "write" and len(data[0]) > 10:
                return real(fd, data[0][:10])
            failed.append(True)
            raise OSError(28, "No space left on device")
        return real(fd, *data)
    monkeypatch.setattr(os, failing, full)
    if failing == "write":
        real_all = store._write_all
        monkeypatch.setattr(store, "_write_all", lambda fd, data: (os.write(fd, data), real_all(fd, data[-5:])))
    with pytest.raises(AccessUnavailable, match="Nothing was revoked"):
        BoxConsent.remove(paths, "shop", "optimus")
    assert (paths.access_file.read_bytes(), paths.access_tombstones.read_bytes()) == before
    assert tiers(paths) == {("shop", "optimus"): "operate"}


def test_a_stop_between_the_two_writes_revokes_and_the_next_change_finishes(paths):
    grant(paths)
    grant(paths, "other")
    gone = find(store.load_view(paths).access, "shop", "optimus")
    assert crash_at("access-tombstones-appended", lambda: BoxConsent.remove(paths, "shop", "optimus")) == 137
    view = store.load_view(paths)
    assert view.ledger.pending == 1 and gone in view.access.grants
    assert tiers(paths) == {("shop", "other"): "operate"}
    BoxConsent.create_empty(paths)
    view = store.load_view(paths)
    assert view.ledger.pending == 0 and gone not in view.access.grants
    assert [entry.id for entry in view.ledger.entries] == [gone.id]


def test_a_mutation_that_fails_changes_nothing(paths):
    grant(paths)
    before = paths.access_file.read_bytes()
    def fail(work):
        held = find(work.access, "shop", "optimus")
        work.revoke(edit.revoke_grant, held.id, reason="ended")
        raise ValueError("stop")
    with pytest.raises(ValueError, match="stop"):
        store.change(paths, fail)
    assert paths.access_file.read_bytes() == before and not paths.access_tombstones.exists()


def test_a_box_that_was_not_migrated_refuses_changes_and_names_the_command(paths):
    (paths.config / "plugin-access.yml").write_text("version: 1\nentries: {}\n")
    with pytest.raises(AccessUnavailable, match="upgrade --apply"):
        grant(paths)
    assert not paths.access_file.exists() and not paths.access_marker.exists()


def test_a_lost_access_file_is_not_replaced_by_an_empty_one(paths):
    grant(paths)
    paths.access_file.unlink()
    with pytest.raises((AccessUnavailable, FileNotFoundError), match="Put back a copy"):
        grant(paths)
    assert not paths.access_file.exists()


def test_changing_a_grant_ends_its_id_and_an_equal_one_writes_nothing(paths):
    grant(paths)
    first = find(store.load_view(paths).access, "shop", "optimus")
    before = paths.access_file.stat().st_ino
    grant(paths)
    assert paths.access_file.stat().st_ino == before
    RootFlags.grant_sensitive(paths, "shop", "optimus", "project.logs")
    second = find(store.load_view(paths).access, "shop", "optimus")
    assert second.id != first.id and (second.tier, second.reads) == ("operate", ("logs",))
    BoxConsent.remove(paths, "shop", "optimus")
    assert tiers(paths) == {}
    assert RootFlags.load(paths).permits_sensitive("shop", "optimus", "project.logs")
    assert [entry.id for entry in store.load_view(paths).ledger.entries] == [first.id, second.id]


def test_ending_a_project_ends_what_was_granted_on_it_and_a_new_one_has_a_new_id(paths):
    grant(paths)
    RootFlags.grant_sensitive(paths, "shop", "optimus", "project.logs")
    old = store.load_view(paths).access.projects["shop"].id
    enrolment.end(paths, "shop")
    assert BoxConsent.load(paths).entries == {} and RootFlags.load(paths) == RootFlags()
    grant(paths, "other")
    assert store.load_view(paths).access.projects["shop"].id != old


@pytest.mark.skipif(os.geteuid() != 0 or sys.platform != "linux", reason="changing user id needs Linux and root")
def test_a_process_with_another_user_id_and_no_groups_can_decide(paths):
    """Run it in a container: tests run as an ordinary user elsewhere."""
    grant(paths)
    BoxConsent.add(paths, "blog", "optimus", "observe", "root")
    BoxConsent.remove(paths, "blog", "optimus")
    code = ("import os, sys; os.setgroups([]); os.setresgid(54321, 54321, 54321); os.setresuid(54321, 54321, 54321)\n"
            "from pathlib import Path\nfrom boxmunge.paths import BoxPaths\n"
            "from boxmunge.plugin_access import BoxConsent\n"
            "print(sorted(BoxConsent.load(BoxPaths(Path(sys.argv[1])), owner=0).entries))")
    for parent in paths.root.parents:
        if parent.stat().st_uid == 0 and parent != parent.parent:
            parent.chmod(parent.stat().st_mode | 0o055)
    run = lambda: subprocess.run([sys.executable, "-c", code, str(paths.root)], capture_output=True, text=True)
    done = run()
    assert (done.stdout.strip(), done.returncode) == ("['shop']", 0), done.stderr
    paths.access_tombstones.chmod(0o640)
    done = run()
    assert done.returncode != 0 and "AccessUnavailable" in done.stderr


def test_the_marked_owner_is_needed_only_for_changes(paths, monkeypatch):
    grant(paths)
    monkeypatch.setattr(os, "geteuid", lambda: plugin_policy.OWNER + 1)
    assert tiers(paths)
    with pytest.raises(PermissionError, match="need root"):
        grant(paths, "other")
