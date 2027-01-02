# SPDX-License-Identifier: Apache-2.0
"""The key files sshd reads, and what is left of them when an older release takes over."""
import os
from datetime import timedelta

import pytest

from boxmunge.access import downgrade, edit, keys_file, migration, repair, store
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint
from boxmunge.access.schema import Credential
from boxmunge.commands import staging_teardown_cmd
from tests.access_helpers import make_key
from tests.test_access_downgrade import project_key
from tests.test_access_migration import box, keys, revoke_key  # noqa: F401
from tests.txn_helpers import crash_at


@pytest.fixture
def live(box, monkeypatch):  # noqa: F811
    """Release 0.14.1 in env-b, live, with 0.14.0 in env-a."""
    for slot in keys_file.SLOTS:
        (box.root / slot).mkdir()
    monkeypatch.setattr(keys_file.sys, "prefix", str(box.root / "env-b"))
    (box.root / "env-active").symlink_to("env-b")
    migration.migrate(box)
    project_key(box, 2)
    keys_file.refresh(box)
    return box


def switch(paths, slot):
    """What a rollback does first, and all it does when nothing else runs."""
    link = paths.root / "env-active.new"
    link.symlink_to(slot)
    os.replace(link, paths.root / "env-active")


def accepted(paths):
    """The keys sshd takes for deploy with 0.14.1's drop-in: it skips a file that is not there."""
    files = paths.deploy_keys, paths.root / "env-active" / keys_file.PROJECT_KEYS
    return {n for n in range(1, 6) for file in files if file.exists() and make_key(n).line in file.read_text()}


def expire(paths, n, at):
    def mutate(work):
        held = work.view.credential_for_key(make_key(n).fingerprint)
        rows = dict(work.access.credentials)
        rows[held] = edit.replace(rows[held], expires_at=format_time(at))
        work.access = edit.replace(work.access, credentials=rows)
    store.change(paths, mutate)


def test_each_key_goes_to_its_file(live):
    (owner,) = keys_file.parse(live.deploy_keys.read_bytes(), "x")
    (project,) = keys_file.parse((live.root / "env-b" / "project.keys").read_bytes(), "x")
    assert owner.startswith(f"restrict,pty {make_key(1).line} cr_")
    assert project.startswith(f"restrict,pty {make_key(2).line} cr_")
    assert live.deploy_keys.stat().st_mode & 0o777 == 0o644
    assert live.deploy_keys.parent.stat().st_mode & 0o777 == 0o755
    assert accepted(live) == {1, 2}


# --- the routes to an older release -----------------------------------------

def test_the_switch_alone_takes_project_keys_away(live):
    """A probation rollback whose hook failed or was killed, or one run by the old shim."""
    switch(live, "env-a")
    assert accepted(live) == {1}
    switch(live, "env-b")
    assert accepted(live) == {1, 2}


def test_a_rollback_with_its_hook_leaves_the_owners_keys(live, keys):  # noqa: F811
    downgrade.write_version1(live)
    assert accepted(live) == {1}
    switch(live, "env-a")
    assert accepted(live) == {1} and keys.read_text().split()[:2] == make_key(1).line.split()


def test_a_rollback_leaves_exactly_the_keys_in_force_for_the_older_installer(live, keys, monkeypatch):  # noqa: F811
    """What the shim runs before every rollback. A later installer of the older release makes
    sshd read authorized_keys again, so a key revoked here must be out of it."""
    def add(work):
        key = make_key(4)
        work.access = edit.add_credential(work.access, work.ledger, mint(IdKind.CREDENTIAL), Credential(
            work.access.owner, key.kind, key.fingerprint, key.line, "new", format_time(work.now), None, "test", None))
    store.change(live, add)
    revoke_key(live, 1)
    assert make_key(1).line in keys.read_text()       # nothing has touched it since the upgrade
    installed = live.root / "env-a/lib/python3.13/site-packages/boxmunge_server-0.14.0.dist-info"
    installed.mkdir(parents=True)
    sent = []
    monkeypatch.setattr(staging_teardown_cmd, "notify", lambda paths, title, body, **_: sent.append(title))
    assert staging_teardown_cmd.run_staging_teardown_all(live, "platform-rollback") == 0
    assert keys.read_text() == f"{make_key(4).line} new\n"
    assert sent == ["boxmunge rollback: project keys removed"]


@pytest.mark.parametrize("step", ["access-downgrade-rendered", "access-downgrade-keys", "access-downgrade-put-aside"])
def test_a_hook_killed_part_way_leaves_the_owner_in(live, keys, step):  # noqa: F811
    assert crash_at(step, lambda: downgrade.write_version1(live)) == 137
    switch(live, "env-a")
    assert accepted(live) == {1}
    # force-target goes on to 0.14.0's own drop-in, which reads the old file.
    assert make_key(1).line in keys.read_text() and make_key(2).line not in keys.read_text()


def test_a_revoked_owner_key_does_not_come_back(live, keys):  # noqa: F811
    revoke_key(live, 1)
    downgrade.write_version1(live)
    assert accepted(live) == set() and make_key(1).line not in keys.read_text()


# --- the owner stays in -----------------------------------------------------

def test_no_file_is_written_without_an_owner_key(live):
    before = live.deploy_keys.read_bytes()
    revoke_key(live, 1)
    with pytest.raises(AccessFileError, match="no owner key in force.*access import-keys"):
        keys_file.refresh(live)
    assert live.deploy_keys.read_bytes() == before


def test_what_does_not_read_back_is_not_written(live, monkeypatch):
    before = live.deploy_keys.read_bytes()
    monkeypatch.setattr(keys_file, "_line", lambda key, row: f"restrict {row.public_key} {key}")
    with pytest.raises(AccessFileError, match="not in the form"):
        keys_file.refresh(live)
    assert live.deploy_keys.read_bytes() == before


def test_it_must_run_from_a_release(live, monkeypatch):
    monkeypatch.setattr(keys_file, "DEFAULT_ROOT", live.root)
    monkeypatch.setattr(keys_file.sys, "prefix", "/usr")
    with pytest.raises(AccessFileError, match="sudo boxmunge-server access render"):
        keys_file.running_slot(live)


def test_a_box_without_a_deploy_user_gets_no_files(paths, monkeypatch):
    monkeypatch.setattr(keys_file.version1, "authorized_keys", lambda: None)
    keys_file.render(paths, None)
    assert not paths.deploy_keys.exists()


def test_a_link_in_the_way_is_refused(live, tmp_path):
    live.deploy_keys.unlink()
    live.deploy_keys.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError):
        keys_file.refresh(live)
    assert not (tmp_path / "elsewhere").exists()


def _files(paths):
    return paths.deploy_keys, paths.root / "env-b" / keys_file.PROJECT_KEYS


def _seen(file):
    st = file.lstat()
    return st.st_ino, st.st_mtime_ns, st.st_ctime_ns


def test_a_file_that_is_already_right_is_left_alone(live):
    owner, project = _files(live)
    before = _seen(owner), _seen(project)
    keys_file.refresh(live)
    assert (_seen(owner), _seen(project)) == before
    revoke_key(live, 2)                                   # a project key: only its own file changes
    keys_file.refresh(live)
    assert _seen(owner) == before[0] and _seen(project) != before[1] and accepted(live) == {1}


@pytest.mark.parametrize("harm", ["content", "same length", "mode", "hard link"])
def test_anything_else_is_written_again(live, tmp_path, harm):
    file, body = live.deploy_keys, live.deploy_keys.read_bytes()
    if harm == "content":
        file.write_bytes(body + b"#\n")
    elif harm == "same length":
        file.write_bytes(body[:-2] + b"x\n")
    elif harm == "mode":
        file.chmod(0o600)
    else:
        os.link(file, tmp_path / "other")
    before = file.stat().st_ino
    keys_file.refresh(live)
    st = file.stat()
    assert st.st_ino != before and st.st_mode & 0o777 == 0o644 and st.st_nlink == 1 and file.read_bytes() == body


@pytest.mark.parametrize("which", [0, 1])
def test_another_owner_or_group_is_not_right(live, which):
    owner = [os.geteuid(), live.deploy_keys.stat().st_gid]
    body = live.deploy_keys.read_bytes()
    assert keys_file._is_right(live.deploy_keys, body, tuple(owner))
    owner[which] += 1
    assert not keys_file._is_right(live.deploy_keys, body, tuple(owner))


# --- expiry, and what health asks -------------------------------------------

def test_sshd_ends_an_expiring_key_itself(live, monkeypatch):
    at = store.now() + timedelta(days=1)
    expire(live, 2, at)
    assert "lacks 1 of the keys" in keys_file.out_of_date(live, store.load_view(live))
    keys_file.refresh(live)
    assert f'restrict,pty,expiry-time="{at:%Y%m%d%H%M%SZ}" ' in (live.root / "env-b" / "project.keys").read_text()
    assert keys_file.out_of_date(live, store.load_view(live)) is None
    view = store.load_view(live)
    monkeypatch.setattr(store, "now", lambda: at + timedelta(seconds=1))
    assert keys_file.out_of_date(live, view) is None                 # still in the file, and of no use


def test_a_change_in_the_store_shows_until_it_is_rendered(live):
    revoke_key(live, 2)
    assert "still has 1 that is not in force" in keys_file.out_of_date(live, store.load_view(live))
    keys_file.refresh(live)
    assert keys_file.out_of_date(live, store.load_view(live)) is None and accepted(live) == {1}
    live.deploy_keys.write_text(f'command="sh" {make_key(1).line} x\n')
    assert "line 1 cannot be used" in keys_file.out_of_date(live, store.load_view(live))
    live.deploy_keys.unlink()
    assert "cannot be used" in keys_file.out_of_date(live, store.load_view(live))


# --- what renders -----------------------------------------------------------

def test_every_upgrade_step_and_import_renders(live, keys):  # noqa: F811
    live.deploy_keys.unlink()
    assert migration.migrate(live) == [] and accepted(live) == {1, 2}
    keys.write_text(f"{make_key(3).line} desk\n")
    migration.migrate(live)
    assert accepted(live) == {1, 2}                                   # the old file is not read again
    migration.import_owner_keys(live)
    assert accepted(live) == {1, 2, 3}


def test_a_failed_render_does_not_stop_a_later_upgrade(live):
    revoke_key(live, 1)
    (line,) = migration.migrate(live)
    assert line.startswith("WARNING: ") and "no owner key in force" in line and store.migrated(live)


def test_a_first_move_stops_when_nobody_could_sign_in(box, keys):  # noqa: F811
    keys.write_text("")
    with pytest.raises((AccessFileError, RuntimeError), match="no owner key"):
        migration.migrate(box)
    assert not store.migrated(box) and not box.deploy_keys.exists() and len(store.v1_files(box)) == 2


def test_a_repair_that_cannot_render_does_not_say_repaired(live, monkeypatch):
    revoke_key(live, 2)
    live.access_tombstones.write_bytes(b"damaged\n")
    live.audit_log.parent.mkdir(parents=True, exist_ok=True)
    live.audit_log.write_text("")
    said = []

    def render(*_args):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(keys_file, "render", render)
    with pytest.raises(OSError, match="No space"):
        repair.run(live, confirm=lambda: True, show=said.append)
    assert said and not any(line.startswith("Repaired") for line in said)


def test_a_repair_renders(live):
    revoke_key(live, 2)
    live.access_tombstones.write_bytes(b"damaged\n")
    live.audit_log.parent.mkdir(parents=True, exist_ok=True)
    live.audit_log.write_text("")
    before = accepted(live)
    assert before == {1, 2} and repair.run(live, confirm=lambda: True, show=lambda line: None)
    assert keys_file.out_of_date(live, store.load_view(live)) is None
