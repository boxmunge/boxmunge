"""Off-site expiry (backup_remote_max_age): what backup-sync deletes, and
what it never does: a signature while its snapshot stays, a kept project's
newest or newest signed snapshot, one the box still holds, a project's
newest when this box did not record deleting it, anything outside the
copy's pattern, or anything at all on a listing it cannot trust."""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

import boxmunge.system_container as sc
from boxmunge import offsite_expiry
from boxmunge.backup_evidence import sync_evidence
from boxmunge.commands import backup_sync_cmd
from boxmunge.commands.backup_sync_cmd import run_backup_sync
from boxmunge.lock_file import LockFile
from boxmunge.offsite_deleted import record_deleted, recorded_deleted
from boxmunge.offsite_expiry import (
    ExpiryError, Listing, RemoteSnapshot, parse_listing, plan, remote_join, remote_max_age,
)
from boxmunge.holds import offsite_mirror
from boxmunge.holds.offsite_mirror import OffsiteHolds, write_mirror
from tests.fake_system_container import host_path

NOW = datetime.now(timezone.utc).replace(microsecond=0)
AGE = timedelta(days=35)


def name(project: str, days_ago: float, unique: str = "0123abcd") -> str:
    at = NOW - timedelta(days=days_ago)
    return f"{project}-{at.strftime('%Y-%m-%dT%H%M%S')}-{unique}-nightly.tar.gz.age"


def listing(*paths: str) -> str:
    return json.dumps([{"Path": p, "Name": p.rsplit("/", 1)[-1], "IsDir": False, "Size": 1}
                       for p in paths])


def signed(project: str, *names: str) -> list[str]:
    return [p for n in names for p in (f"{project}/backups/{n}", f"{project}/backups/{n}.sig")]


class TestParseListing:
    def test_a_snapshot_is_signed_only_when_its_sig_is_listed(self) -> None:
        a, b = name("app", 50), name("app", 40, "11112222")
        found = parse_listing(listing(*signed("app", a), f"app/backups/{b}"))
        assert [(s.name, s.signed) for s in found.snapshots["app"]] == [(a, True), (b, False)]

    def test_a_signature_without_its_snapshot_is_lone(self) -> None:
        a = name("app", 50)
        found = parse_listing(listing(f"app/backups/{a}.sig"))
        assert found.snapshots == {} and [s.name for s in found.lone_sigs] == [a]

    @pytest.mark.parametrize("path", [
        "app/backups/notes.txt",
        "app/backups/other-2026-01-01T000000-nightly.tar.gz.age",
        "app/backups/other-2026-01-01T000000-nightly.tar.gz.age.sig",
        "app/other/" + name("app", 50),
        "app/backups/deep/" + name("app", 50),
        "App_X/backups/" + name("App_X", 50),
    ], ids=["not-a-snapshot", "another-name", "another-name-sig", "not-backups", "nested",
            "bad-project"])
    def test_anything_but_a_snapshot_is_ignored(self, path) -> None:
        found = parse_listing(listing(path))
        assert found.snapshots == {} and found.lone_sigs == []

    @pytest.mark.parametrize("stdout", ["", "not json", "{}", json.dumps([{"Path": 1}]),
                                        json.dumps([{"Path": "a", "IsDir": True}]),
                                        json.dumps([{"Path": "a"}])])
    def test_output_that_is_not_a_listing_of_files_is_refused(self, stdout) -> None:
        with pytest.raises(ExpiryError):
            parse_listing(stdout)


def snap(project: str, days_ago: float, signed: bool = True, unique: str = "0123abcd"):
    return RemoteSnapshot(project, name(project, days_ago, unique), NOW - timedelta(days=days_ago),
                          signed)


NO_HOLDS = OffsiteHolds(False, frozenset())


def run_plan(snapshots, on_box=frozenset(), present=frozenset({"app", "web"}),
             deleted=frozenset(), lone=(), now=NOW, holds=NO_HOLDS):
    found = Listing()
    for s in snapshots:
        found.snapshots.setdefault(s.project, []).append(s)
    found.lone_sigs = list(lone)
    return plan(found, AGE, now, set(on_box), set(present), set(deleted), holds)


class TestPlan:
    def test_expires_what_is_older_than_the_limit(self) -> None:
        old, older, recent = snap("app", 40), snap("app", 60, unique="22223333"), snap("app", 1)
        assert run_plan([old, older, recent]).delete == [older, old]

    def test_a_kept_project_with_only_old_snapshots_keeps_its_newest(self) -> None:
        old, newest = snap("app", 90, unique="22223333"), snap("app", 60)
        assert run_plan([old, newest]).delete == []   # measured back from its newest

    def test_a_clock_jump_never_shrinks_a_kept_projects_history(self) -> None:
        a, b, c = snap("app", 30, unique="22223333"), snap("app", 10, unique="44445555"), snap("app", 0)
        assert run_plan([a, b, c], now=NOW + timedelta(days=400)).delete == []

    def test_the_newest_signed_snapshot_is_kept_behind_an_unsigned_newest(self) -> None:
        oldest, newest_signed = snap("app", 200, unique="22223333"), snap("app", 150)
        unsigned = snap("app", 1, signed=False, unique="44445555")
        assert run_plan([oldest, newest_signed, unsigned]).delete == [oldest]

    def test_a_snapshot_still_on_the_box_is_not_expired(self) -> None:
        old, newest = snap("app", 60), snap("app", 1, unique="22223333")
        assert run_plan([old, newest], on_box={("app", old.name)}).delete == []

    def test_a_project_this_box_deleted_expires_fully(self) -> None:
        old, newest = snap("gone", 90, unique="22223333"), snap("gone", 60)
        recent = snap("gone", 3, unique="44445555")
        result = run_plan([old, newest, recent], deleted={"gone"})
        assert result.delete == [old, newest] and result.gone == 2

    def test_a_missing_project_without_a_record_is_kept_and_named(self) -> None:
        old, newest = snap("gone", 90, unique="22223333"), snap("gone", 60)
        result = run_plan([old, newest])
        assert result.delete == [] and result.unrecorded == ["gone"] and result.gone == 0

    def test_a_record_for_a_project_back_on_the_box_does_not_expire_it(self) -> None:
        old, newest = snap("app", 90, unique="22223333"), snap("app", 60)
        assert run_plan([old, newest], deleted={"app"}).delete == []

    def test_a_project_with_a_snapshot_ahead_of_the_clock_is_left_alone(self) -> None:
        old, ahead = snap("app", 60), snap("app", -2, unique="22223333")
        result = run_plan([old, ahead], lone=[snap("app", 90, unique="55556666")])
        assert result.delete == [] and result.ahead == ["app"] and result.lone_sigs == []

    def test_a_project_hold_keeps_that_project_only(self) -> None:
        old, newest = snap("app", 60), snap("app", 1, unique="22223333")
        other_old, other_new = snap("web", 60), snap("web", 1, unique="22223333")
        lone = snap("app", 90, unique="55556666")
        result = run_plan([old, newest, other_old, other_new], lone=[lone],
                          holds=OffsiteHolds(False, frozenset({"app"})))
        assert result.delete == [other_old] and result.held == ["app"]
        assert result.held_kept == 2 and result.lone_sigs == []

    def test_a_box_hold_keeps_every_project(self) -> None:
        old, newest = snap("app", 60), snap("app", 1, unique="22223333")
        gone = snap("gone", 90)
        result = run_plan([old, newest, gone], deleted={"gone"},
                          holds=OffsiteHolds(True, frozenset()))
        assert result.delete == [] and result.held == ["app", "gone"]

    def test_old_lone_signatures_go_last(self) -> None:
        old, newest = snap("app", 60), snap("app", 1, unique="22223333")
        lone_old, lone_new = snap("app", 90, unique="55556666"), snap("app", 2, unique="77778888")
        result = run_plan([old, newest], lone=[lone_old, lone_new])
        assert result.passes() == ([old.path], [old.path + ".sig", lone_old.path + ".sig"])


@pytest.mark.parametrize("remote, joined", [("offsite:", "offsite:p/backups"),
                                            ("offsite:bucket", "offsite:bucket/p/backups"),
                                            ("offsite:bucket/", "offsite:bucket/p/backups")])
def test_remote_paths_never_double_a_slash(remote, joined) -> None:
    assert remote_join(remote, "p", "backups") == joined


class TestRemoteMaxAge:
    def test_unset_is_none(self) -> None:
        assert remote_max_age({"backup_remote": "r:b"}) is None

    def test_weeks(self) -> None:
        assert remote_max_age({"backup_remote": "r:b", "backup_remote_max_age": "5w"}) == AGE

    @pytest.mark.parametrize("config", [
        {"backup_remote": "r:b", "backup_remote_max_age": "35"},
        {"backup_remote": "r:b", "backup_remote_max_age": "35d",
         "backup_remote_lifecycle": "external"},
    ])
    def test_a_wrong_setting_is_refused_never_read_as_unset(self, config) -> None:
        with pytest.raises(ExpiryError):
            remote_max_age(config)


def test_deletion_records_ignore_anything_but_valid_names(paths) -> None:
    record_deleted(paths, "gone")
    directory = paths.backup_state / "offsite-deleted"
    (directory / "Bad_Name.json").write_text("{}")
    (directory / "notes.txt").write_text("")
    os.symlink("/etc/passwd", directory / "linked.json")
    assert recorded_deleted(paths) == {"gone"}


# --- through backup-sync -----------------------------------------------------

class FakeRemote:
    """rclone in the fake system container: copy succeeds, lsjson returns
    `files`, delete removes the --files-from-raw list; each can fail."""

    def __init__(self, paths, files: list[str]) -> None:
        self.paths = paths
        self.files = list(files)
        self.fail: set[str] = set()
        self.passes: list[list[str]] = []
        self.stdout: str | None = None

    @property
    def deleted(self) -> list[str]:
        return [p for batch in self.passes for p in batch]

    def __call__(self, cmd: list[str]) -> subprocess.CompletedProcess:
        verb = cmd[1]
        if verb in self.fail:
            raise sc.SystemContainerError(f"Command failed in system container: rclone {verb}")
        stdout = ""
        if verb == "lsjson":
            stdout = self.stdout if self.stdout is not None else listing(*self.files)
        elif verb == "delete":
            assert cmd[2] == "offsite:bucket"
            listed = host_path(self.paths, cmd[cmd.index("--files-from-raw") + 1])
            batch = listed.read_text().splitlines()
            self.passes.append(batch)
            for path in batch:
                if path in self.files:
                    self.files.remove(path)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")


@pytest.fixture
def configured(paths, monkeypatch):
    monkeypatch.setattr(offsite_mirror, "ROOT_UID", os.geteuid())   # "root" is the test's user
    paths.config.chmod(0o750)   # as on a box: root:deploy, nobody else writes it
    write_mirror(paths)   # as retention-apply leaves it: nothing held

    def write(extra: str = "backup_remote_max_age: 35d\n"):
        paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n"
                                     "backup_remote: offsite:bucket\n" + extra)
        (paths.projects / "app").mkdir(parents=True, exist_ok=True)
        return paths
    return write


def _includes(cmd: list[str]) -> list[str]:
    return [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--include"]


OLD, OLDER, NEWEST = name("app", 40), name("app", 60, "22223333"), name("app", 1, "44445555")
GONE_OLD, GONE_NEWEST = name("gone", 90), name("gone", 60, "22223333")


def _remote(paths, *extra: str) -> FakeRemote:
    return FakeRemote(paths, [*signed("app", OLDER, OLD, NEWEST),
                              *signed("gone", GONE_OLD, GONE_NEWEST),
                              "app/backups/README", "elsewhere/data.bin", *extra])


def test_expires_after_a_good_copy_and_never_a_kept_newest(configured, system_container,
                                                           capsys) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0
    copy, lsjson = system_container.calls[:2]
    assert (copy[1], lsjson[1]) == ("copy", "lsjson")
    assert _includes(lsjson) == _includes(copy)   # nothing outside the copy's pattern
    assert remote.passes == [[f"app/backups/{OLDER}", f"app/backups/{OLD}"],
                             [f"app/backups/{OLDER}.sig", f"app/backups/{OLD}.sig"]]
    out, err = capsys.readouterr()
    assert ("Expired 2 off-site snapshot(s) older than 35 days (deleted projects: 0 "
            "snapshots).") in out
    assert "Off-site project gone has no local project and no recorded deletion" in err
    assert sync_evidence(paths).failing_since is None
    assert not list(paths.projects.glob(".offsite-expiry-*"))   # the lists are removed


def test_a_project_this_box_deleted_expires_fully_then_its_record_goes(
        configured, system_container, capsys) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    remote = system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0
    assert set(signed("gone", GONE_OLD, GONE_NEWEST)) <= set(remote.deleted)
    assert set(signed("app", NEWEST)) <= set(remote.files)
    assert "(deleted projects: 2 snapshots)" in capsys.readouterr().out
    assert recorded_deleted(paths) == set()


def test_a_deleted_projects_record_stays_while_recent_snapshots_remain(
        configured, system_container) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    system_container.handler = _remote(paths, *signed("gone", name("gone", 2, "99998888")))
    assert run_backup_sync(paths) == 0
    assert recorded_deleted(paths) == {"gone"}


def test_a_snapshot_still_on_the_box_is_kept_off_site(configured, system_container) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    bdir = paths.project_backups("app")
    bdir.mkdir(parents=True)
    (bdir / OLD).write_text("x")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(backup_sync_cmd, "project_dir_names", lambda p: ["app"])
        assert run_backup_sync(paths) == 0
    assert f"app/backups/{OLD}" not in remote.deleted
    assert f"app/backups/{OLDER}" in remote.deleted


@pytest.mark.parametrize("broken", ["lsjson fails", "not json", "partial"])
def test_an_untrusted_listing_deletes_nothing_and_fails_the_run(
        configured, system_container, broken, capsys) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    remote = system_container.handler = _remote(paths)
    if broken == "lsjson fails":
        remote.fail.add("lsjson")
    elif broken == "not json":
        remote.stdout = "ERROR: something"
    else:   # the box holds a snapshot the listing lacks: rclone returned short
        remote.stdout = listing(*signed("gone", GONE_OLD, GONE_NEWEST))
        bdir = paths.project_backups("app")
        bdir.mkdir(parents=True)
        (bdir / NEWEST).write_text("x")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(backup_sync_cmd, "project_dir_names", lambda p: ["app"])
        assert run_backup_sync(paths) == 1
    assert remote.deleted == []
    assert "The copy completed, but expiring old off-site snapshots failed" in (
        sync_evidence(paths).failure)
    assert "expiring old off-site snapshots failed" in capsys.readouterr().err


def _alerted(monkeypatch) -> list:
    sent = []
    monkeypatch.setattr(backup_sync_cmd, "deliver", lambda paths, send: sent.append(paths))
    return sent


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads through chmod 000")
def test_an_unreadable_backups_dir_still_copies_and_is_reported(
        configured, system_container, monkeypatch) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    bdir = paths.project_backups("app")
    bdir.mkdir(parents=True)
    sent = _alerted(monkeypatch)
    monkeypatch.setattr(backup_sync_cmd, "project_dir_names", lambda p: ["app"])
    bdir.chmod(0)
    try:
        assert run_backup_sync(paths) == 1
    finally:
        bdir.chmod(0o755)
    assert [cmd[1] for cmd in system_container.calls] == ["copy"]
    assert remote.deleted == []
    assert "snapshots cannot be listed" in sync_evidence(paths).failure
    assert sent == [paths]


def test_an_unreadable_projects_dir_deletes_nothing(configured, system_container,
                                                    monkeypatch) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    remote = system_container.handler = _remote(paths)
    sent = _alerted(monkeypatch)

    def unreadable(projects_dir):
        raise ExpiryError(f"{projects_dir} cannot be listed (Permission denied)")
    monkeypatch.setattr(backup_sync_cmd, "present_projects", unreadable)
    assert run_backup_sync(paths) == 1
    assert system_container.calls[0][1] == "copy"
    assert remote.deleted == []
    assert "cannot be listed" in sync_evidence(paths).failure
    assert sent == [paths]


def test_a_failed_snapshot_pass_keeps_every_signature(configured, system_container) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    remote.fail.add("delete")
    assert run_backup_sync(paths) == 1
    assert "deleting 2 expired snapshots failed" in sync_evidence(paths).failure
    assert set(signed("app", OLDER, OLD)) <= set(remote.files)
    assert len([c for c in system_container.calls if c[1] == "delete"]) == 1


def test_without_the_setting_nothing_is_listed(configured, system_container) -> None:
    paths = configured("")
    system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0
    assert [cmd[1] for cmd in system_container.calls] == ["copy"]


def test_a_one_project_sync_only_copies(configured, system_container) -> None:
    paths = configured()
    paths.project_backups("app").mkdir(parents=True)
    system_container.handler = _remote(paths)
    assert run_backup_sync(paths, "app") == 0
    assert [cmd[1] for cmd in system_container.calls] == ["copy"]


def test_a_failed_copy_expires_nothing(configured, system_container) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    remote.fail.add("copy")
    assert run_backup_sync(paths) == 1
    assert [cmd[1] for cmd in system_container.calls] == ["copy"]


def test_a_wrong_setting_still_copies_and_fails_the_run(configured, system_container) -> None:
    paths = configured("backup_remote_max_age: 35d\nbackup_remote_lifecycle: external\n")
    system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 1
    assert [cmd[1] for cmd in system_container.calls] == ["copy"]
    assert "off-site snapshots were not expired" in sync_evidence(paths).failure


def test_a_run_finding_another_expiring_skips_quietly(configured, system_container,
                                                      capsys) -> None:
    paths = configured()
    remote = system_container.handler = _remote(paths)
    with LockFile(paths.backup_state / offsite_expiry.LOCK_NAME) as lock:
        assert lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert run_backup_sync(paths) == 0
    assert remote.deleted == []
    assert sync_evidence(paths).failing_since is None
    assert "another backup-sync is expiring now" in capsys.readouterr().out


# --- preservation holds, through root's mirror ---------------------------------

def test_a_held_project_is_not_expired_and_the_log_says_so(configured, system_container,
                                                          capsys) -> None:
    paths = configured()
    write_mirror(paths, box=False)
    import json as _json
    doc = _json.loads(offsite_mirror.mirror_path(paths).read_text())
    doc["projects"] = ["app"]
    offsite_mirror.mirror_path(paths).write_text(_json.dumps(doc))
    remote = system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0
    assert not [p for p in remote.deleted if p.startswith("app/")]
    assert "held: 3 snapshots kept (app)" in capsys.readouterr().out


def test_a_box_hold_deletes_nothing(configured, system_container) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    write_mirror(paths, box=True)
    remote = system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0
    assert remote.deleted == []
    assert recorded_deleted(paths) == {"gone"}   # kept until it can expire


def test_an_ended_hold_resumes_expiry_at_the_next_run(configured, system_container) -> None:
    paths = configured()
    write_mirror(paths, box=True)
    remote = system_container.handler = _remote(paths)
    assert run_backup_sync(paths) == 0 and remote.deleted == []
    write_mirror(paths)   # the hold ended: root rewrote the mirror
    assert run_backup_sync(paths) == 0
    assert f"app/backups/{OLDER}" in remote.deleted


def _missing(paths):
    offsite_mirror.mirror_path(paths).unlink()


def _corrupt(paths):
    offsite_mirror.mirror_path(paths).write_text("{not json")


def _wrong_schema(paths):
    offsite_mirror.mirror_path(paths).write_text(json.dumps(
        {"version": 2, "box": False, "projects": [], "written_at": NOW.isoformat()}))


def _stale(paths):
    write_mirror(paths, now=datetime.now(timezone.utc) - timedelta(days=4))


def _symlink(paths):
    real = paths.config / "elsewhere.json"
    offsite_mirror.mirror_path(paths).rename(real)
    os.symlink(real, offsite_mirror.mirror_path(paths))


def _group_writable(paths):
    offsite_mirror.mirror_path(paths).chmod(0o660)


@pytest.mark.parametrize("spoil", [_missing, _corrupt, _wrong_schema, _stale, _symlink,
                                   _group_writable, "not root's"])
def test_a_mirror_that_cannot_be_trusted_fails_closed(configured, system_container,
                                                      monkeypatch, spoil) -> None:
    paths = configured()
    record_deleted(paths, "gone")
    if spoil == "not root's":   # deploy's own file, say
        monkeypatch.setattr(offsite_mirror, "ROOT_UID", os.geteuid() + 1)
    else:
        spoil(paths)
    remote = system_container.handler = _remote(paths)
    sent = _alerted(monkeypatch)
    assert run_backup_sync(paths) == 1
    assert remote.deleted == []
    assert "preservation hold keeps cannot be told" in sync_evidence(paths).failure
    assert sent == [paths]


def test_a_new_project_of_a_deleted_name_clears_its_deletion_record(paths) -> None:
    from boxmunge.project_registry import add_project
    record_deleted(paths, "gone")
    add_project("gone", paths)
    assert recorded_deleted(paths) == set()
