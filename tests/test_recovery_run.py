# SPDX-License-Identifier: Apache-2.0
"""What a rehearsal does in order, and the outcome it records for each way it
can end (boxmunge.recovery.run)."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
import traceback
from datetime import timedelta

import pytest

from boxmunge.commands import rehearse_cmd
from boxmunge.commands.smoke_result import SmokeResult, cannot_run
from boxmunge.compose_resolve import ComposeResolveError
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import LockError, project_lock
from boxmunge.recovery import (
    COULD_NOT_RUN, DEFERRED, FAILED, MISSING, PASSED, SKIPPED, Crashed, budget, cleanup, evidence,
    isolate, not_copied, run, select,
)
from boxmunge.restore_safety import RestoreError
from boxmunge.staging_isolation import StagingIsolationError
from boxmunge.system_container import SystemContainerError
from boxmunge.termination import Terminated
from tests.recovery_helpers import IMAGES, NOW, World, fails, model, world  # noqa: F401


def ends(world: World, outcome: str, cause: str | None, project: str = "shop") -> dict:  # noqa: F811
    last = world.run(project)["last"]
    assert (last["outcome"], last["cause"]) == (outcome, cause), last["reason"]
    assert not list(world.paths.rehearsal_runs.glob("*/*")), "the run's directory is still there"
    return last


def test_a_pass_restores_the_remote_copy_and_runs_the_checks(world: World) -> None:  # noqa: F811
    name = world.add()
    last = ends(world, PASSED, None)
    steps = [e for e in world.events if e not in ("docker", "image")]
    assert steps == ["lsjson", "cat", "cat", "create", "start db", "ready",
                     "restore shop-rehearsal db load", "recreate", "smoke", "look"]
    assert last["snapshot"]["name"] == name and len(last["snapshot"]["sha256"]) == 64
    assert [(c["name"], c["result"]) for c in last["checks"]] == [
        ("snapshot", "pass"), ("restore", "pass"), ("web smoke test", "pass"),
        ("db container", "pass"), ("web container", "pass")]
    assert last["coverage"] == evidence.WITH_CHECKS
    assert run.NO_WAY_OUT in last["limitations"] and "no smoke test for: db" in last["limitations"]
    assert last["budget"]["memory_free_mb"] == 8192
    record = evidence.load(world.paths, "shop")
    assert record["last_pass"]["at"] == last["at"] and "running" not in record


def test_the_remote_and_the_live_project_are_only_read(world: World) -> None:  # noqa: F811
    world.add()
    before = {p: p.read_bytes() for p in world.paths.project_dir("shop").rglob("*") if p.is_file()}
    remote = dict(world.remote["shop"])
    ends(world, PASSED, None)
    after = {p: p.read_bytes() for p in world.paths.project_dir("shop").rglob("*") if p.is_file()}
    assert before == after and world.remote["shop"] == remote
    assert {c[1] for c in world.system.calls if c[0] == "rclone"} == {"lsjson", "cat"}


def test_without_a_smoke_test_a_pass_says_only_the_restore_was_shown(world: World) -> None:  # noqa: F811
    world.add(smoke=False)
    last = ends(world, PASSED, None)
    assert last["coverage"] == evidence.RESTORE_ONLY
    assert run.NO_CHECKS in last["reason"] and run.NO_CHECKS in last["limitations"]
    assert "nothing more was shown" in evidence.passed_line(evidence.load(world.paths, "shop"))


def test_a_version_deployed_after_the_backup_is_noted(world: World) -> None:  # noqa: F811
    world.add(at=NOW - timedelta(days=30))
    assert any("deployed after this backup" in x for x in ends(world, PASSED, None)["limitations"])


# -- the backup did not restore, or is not there ----------------------------------

def test_a_failing_restore_command_fails(world: World) -> None:  # noqa: F811
    world.add()
    world.on["restore shop-rehearsal db load"] = fails(RestoreError("restore_command failed: no"))
    last = ends(world, FAILED, "restore")
    assert last["checks"][-1] == {"name": "restore", "result": "fail",
                                  "detail": "restore_command failed: no"}
    assert "recreate" not in world.events


def test_a_failing_smoke_test_fails_and_is_named(world: World) -> None:  # noqa: F811
    world.add()
    world.smoke = SmokeResult("critical", "no orders table")
    last = ends(world, FAILED, "checks")
    assert "web smoke test failed: no orders table" in last["reason"]


def test_what_the_copy_prints_is_kept_without_its_values(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    shop = world.paths.project_dir("shop")
    world.paths.project_secrets("shop").parent.mkdir(parents=True, exist_ok=True)
    world.paths.project_secrets("shop").write_text("API_TOKEN=from-secrets-env\n")
    os.chmod(world.paths.project_secrets("shop"), 0o600)
    (shop / "app.env").write_text("export SALT='from env file' # note\n")
    (shop / "key").write_text("first line\nsecond line\n")
    given = model("shop")
    given["services"]["web"] |= {
        "environment": {"DSN": "postgres://shop:pa55word@db/shop", "OWNER": "shop", "UNSET": None},
        "env_file": [{"path": str(shop / "app.env"), "required": True}],
        "secrets": [{"source": "key", "target": "key"}]}
    given["secrets"] = {"key": {"file": str(shop / "key")}}
    monkeypatch.setattr(run, "production_model", lambda _paths, _project: given)
    said = ("from-secrets-env", "from env file", "second line", "pa55word",
            "postgres%3A%2F%2Fshop%3Apa55word%40db%2Fshop")

    world.smoke = SmokeResult("critical", f"shop says {' | '.join(said)} | no orders table")
    record = world.run(trigger=evidence.SCHEDULED)
    kept = json.dumps(record) + json.dumps(world.alerts)
    assert world.last()["outcome"] == FAILED and world.alerts
    assert "shop says [redacted] |" in kept and "no orders table" in kept
    assert not [value for value in said if value in kept]

    world.on["restore shop-rehearsal db load"] = fails(
        RestoreError(f"restore_command failed: {' | '.join(said)}"))
    kept = json.dumps(ends(world, FAILED, "restore"))
    assert "restore_command failed: [redacted] |" in kept
    assert not [value for value in said if value in kept]


def test_a_short_value_goes_as_a_whole_word_when_its_name_says_secret(
        world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    world.paths.project_secrets("shop").parent.mkdir(parents=True, exist_ok=True)
    world.paths.project_secrets("shop").write_text("ADMIN_PASS=cat7\nMODE=prod\n")
    os.chmod(world.paths.project_secrets("shop"), 0o600)
    (world.paths.project_dir("shop") / "app.env").write_text("api_token=x-9 # note\n")
    given = model("shop")
    given["services"]["web"] |= {
        "environment": {"DSN": "postgres://u:pw1@db/shop", "LEVEL": "warn", "KEY": "ab",
                        "DB_SECRET": "shop", "SESSION_KEY": "cat7-and-more"},
        "env_file": [{"path": str(world.paths.project_dir("shop") / "app.env")}],
        "secrets": [{"source": "pin", "target": "pin"}]}
    given["secrets"] = {"pin": {"content": "4711\n"}}
    monkeypatch.setattr(run, "production_model", lambda _paths, _project: given)
    world.smoke = SmokeResult("critical", "cat7, (x-9) pw1 '4711' cat7-and-more; "
                                          "concat77 147110 prod warn ab shop")
    reason = ends(world, FAILED, "checks")["reason"]
    assert reason.endswith("[redacted], ([redacted]) [redacted] '[redacted]' [redacted]; "
                           "concat77 147110 prod warn ab shop")


def test_a_linked_env_file_is_not_read(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    shop = world.paths.project_dir("shop")
    (shop / "elsewhere").write_text("KEY=of-another\n")
    (shop / "app.env").symlink_to(shop / "elsewhere")
    given = model("shop")
    given["services"]["web"]["env_file"] = [{"path": str(shop / "app.env"), "required": True}]
    monkeypatch.setattr(run, "production_model", lambda _paths, _project: given)
    assert str(shop / "app.env") in ends(world, COULD_NOT_RUN, "isolation")["reason"]
    assert "create" not in world.events


@pytest.mark.parametrize("fields, state", [
    ({"health": "unhealthy"}, "unhealthy"),
    ({"running": False, "exit_code": 3}, "exited with code 3"),
    ({"running": False, "exit_code": 0}, "exited with code 0"),   # production keeps it up
])
def test_a_container_that_is_down_on_the_restored_data_fails(world: World, fields, state) -> None:  # noqa: F811
    world.add()
    world.health["db"] = fields
    assert f"db container failed: {state}" in ends(world, FAILED, "checks")["reason"]


def test_a_service_that_dies_as_the_copy_starts_fails(world: World) -> None:  # noqa: F811
    world.add()
    world.on["recreate"] = fails(DockerError("dependency failed to start"))
    world.health["db"] = {"running": False, "exit_code": 1}
    assert ends(world, FAILED, "container")["reason"].endswith("db: exited with code 1")


@pytest.mark.parametrize("damage", ["changed", "unsigned"])
def test_a_snapshot_that_is_not_the_one_signed_fails(world: World, damage) -> None:  # noqa: F811
    name = world.add(at=NOW - timedelta(hours=12))
    if damage == "changed":
        world.remote["shop"][name] = b"x" * len(world.remote["shop"][name])
    else:
        del world.remote["shop"][f"{name}.sig"]
    last = ends(world, FAILED, "snapshot")
    assert last["checks"][-1]["result"] == "fail" and "create" not in world.events


@pytest.mark.parametrize("hours, syncing, outcome, cause", [
    (5, False, COULD_NOT_RUN, "remote"),    # as a hand-made backup being copied looks
    (30, True, COULD_NOT_RUN, "remote"),
    (12, False, FAILED, "snapshot"),        # last night's, at the weekly rehearsal
])
def test_an_unsigned_newest_snapshot_waits_only_for_an_upload(
        world: World, hours, syncing, outcome, cause) -> None:  # noqa: F811
    world.add(at=NOW - timedelta(days=3))
    newest = world.back_up("shop", NOW - timedelta(hours=hours))
    del world.remote["shop"][f"{newest}.sig"]
    world.syncing = syncing
    last = ends(world, outcome, cause)
    assert newest in last["reason"], "an older one is not used in its place"
    assert "restore shop-rehearsal db load" not in world.events


@pytest.mark.parametrize("state, running", [
    ("active", True), ("activating", True), ("inactive", False), ("failed", False)])
def test_a_sync_is_seen_by_its_unit(monkeypatch, state, running) -> None:
    said = subprocess.CompletedProcess([], 3, f"{state}\n", "")
    monkeypatch.setattr(select.subprocess, "run", lambda *_a, **_k: said)
    assert select._sync_running() is running
    said.stdout, said.stderr = "", "no bus"
    with pytest.raises(budget.Ended, match="no bus"):
        select._sync_running()


def test_a_snapshot_that_does_not_decrypt_fails(world: World) -> None:  # noqa: F811
    world.add()
    world.sealed = lambda *_a, **_k: fails(SystemContainerError("age: no identity matched"))()
    ends(world, FAILED, "snapshot")


def test_an_empty_remote_is_missing(world: World) -> None:  # noqa: F811
    world.add()
    world.remote.clear()
    ends(world, MISSING, "missing")


def test_a_copied_snapshot_gone_from_the_remote_is_missing(world: World) -> None:  # noqa: F811
    world.add(at=NOW - timedelta(days=2))
    newest = world.back_up("shop", NOW - timedelta(days=1))
    del world.remote["shop"][newest]
    assert newest in ends(world, MISSING, "missing")["reason"]


def test_a_snapshot_asked_for_by_name(world: World) -> None:  # noqa: F811
    old = world.add(at=NOW - timedelta(days=2))
    world.back_up("shop", NOW - timedelta(days=1))
    assert world.run(snapshot=old)["last"]["snapshot"]["name"] == old
    assert world.run(snapshot="shop-2020-01-01T000000.tar.gz.age")["last"]["outcome"] == MISSING


def test_the_newest_on_the_remote_is_used_while_a_newer_one_waits(world: World) -> None:  # noqa: F811
    copied = world.add(at=NOW - timedelta(days=2))
    waiting = world.back_up("shop", NOW, sync=False)
    del world.remote["shop"][waiting]
    assert ends(world, PASSED, None)["snapshot"]["name"] == copied


# -- nothing was shown ------------------------------------------------------------

def test_never_copied_off_site_is_skipped(world: World) -> None:  # noqa: F811
    world.add()
    world.paths.project_backup_state("shop").unlink()
    ends(world, SKIPPED, "never-synced")


def test_without_a_remote_it_is_skipped(world: World) -> None:  # noqa: F811
    world.add()
    world.paths.config_file.write_text("hostname: box.example.com\n")
    ends(world, SKIPPED, "no-remote")


@pytest.mark.parametrize("step", ["lsjson", "cat"])
def test_a_remote_that_does_not_answer_could_not_run(world: World, step) -> None:  # noqa: F811
    world.add()
    world.on[step] = fails(SystemContainerError("dial tcp: no route to host"))
    assert "no route to host" in ends(world, COULD_NOT_RUN, "remote")["reason"]


def test_a_short_read_from_the_remote_could_not_run(world: World) -> None:  # noqa: F811
    name = world.add()

    def shorten() -> None:
        world.remote["shop"][name] = b"s"
    world.on["cat"] = shorten
    ends(world, COULD_NOT_RUN, "remote")


@pytest.mark.parametrize("error, cause", [
    ("No such image: postgres:16-alpine", "image"), ("no space left on device", "start")])
def test_a_copy_that_does_not_start_could_not_run(world: World, error, cause) -> None:  # noqa: F811
    world.add()
    world.on["create"] = fails(DockerError(error))
    ends(world, COULD_NOT_RUN, cause)


@pytest.mark.parametrize("error", [
    "all predefined address pools have been fully subnetted",
    "could not find an available, non-overlapping IPv4 address pool among the defaults"])
def test_no_free_address_range_names_the_setting(world: World, error) -> None:  # noqa: F811
    world.add()
    world.on["create"] = fails(DockerError(f"Error response from daemon: {error}"))
    reason = ends(world, COULD_NOT_RUN, "network")["reason"]
    assert "default-address-pools" in reason and error in reason


def test_the_copy_runs_the_images_production_had_when_it_was_made(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    asked_under_lock = []

    def held() -> None:
        with pytest.raises(LockError), project_lock("shop", world.paths):
            pass
        asked_under_lock.append(True)
    world.on["image"] = held
    written = []
    build = isolate.build
    monkeypatch.setattr(isolate, "build", lambda *a: written.append(build(*a)) or written[-1])
    last = ends(world, PASSED, None)
    assert last["images"] == IMAGES and asked_under_lock == [True, True]
    assert {n: s["image"] for n, s in written[0].model["services"].items()} == IMAGES


def test_an_image_that_is_gone_could_not_run(world: World) -> None:  # noqa: F811
    world.add()
    del world.images["db"]
    assert "postgres:16-alpine" in ends(world, COULD_NOT_RUN, "image")["reason"]
    assert "create" not in world.events


def test_a_smoke_test_that_never_started_could_not_run(world: World) -> None:  # noqa: F811
    world.add()
    world.smoke = cannot_run("the script is missing")
    last = ends(world, COULD_NOT_RUN, "checks")
    assert "web smoke test could not run" in last["reason"]


@pytest.mark.parametrize("change", ["lock", "restore", "model", "name"])
def test_a_project_that_cannot_be_copied_could_not_run(world: World, monkeypatch, change) -> None:  # noqa: F811
    world.add(restore=change != "restore")
    monkeypatch.setattr(run, "LOCK_WAIT", 0)
    monkeypatch.setattr("boxmunge.fileutil.lock_holder", lambda _path: None)
    expected = {"lock": "busy", "restore": "set-up", "model": "isolation", "name": "name"}[change]
    if change == "model":
        monkeypatch.setattr(run, "production_model",
                            lambda *_a: fails(StagingIsolationError("no overlay"))())
    if change == "name":
        world.paths.project_dir("shop-rehearsal").mkdir()
    if change == "lock":
        with project_lock("shop", world.paths):
            ends(world, COULD_NOT_RUN, expected)
    else:
        ends(world, COULD_NOT_RUN, expected)
    assert "create" not in world.events


def test_a_copy_not_proven_separate_never_starts(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    shared = model("shop")
    shared["services"]["db"]["privileged"] = True
    monkeypatch.setattr(run, "production_model", lambda *_a: shared)
    reason = ends(world, COULD_NOT_RUN, "isolation")["reason"]
    assert "privileged" in reason and "`boxmunge rehearse schedule off shop`" in reason
    assert "create" not in world.events


@pytest.mark.parametrize("where", ["production", "copy", "file"])
def test_a_cause_that_may_pass_is_not_called_lasting(world: World, monkeypatch, where) -> None:  # noqa: F811
    world.add()
    error = ComposeResolveError("Compose timed out")
    if where == "production":
        monkeypatch.setattr(run, "production_model", fails(error))
    elif where == "copy":
        monkeypatch.setattr(isolate, "resolve_deployed_config", fails(error))
    else:
        monkeypatch.setattr(isolate, "build", fails(not_copied("key", OSError(5, "I/O error"))))
    reason = ends(world, COULD_NOT_RUN, "isolation")["reason"]
    assert ("I/O error" if where == "file" else "timed out") in reason
    assert "schedule off" not in reason
    assert "create" not in world.events


# -- the budget, and making way ---------------------------------------------------

def test_short_of_memory_is_deferred_with_the_numbers(world: World) -> None:  # noqa: F811
    world.add()
    world.memory(100 * 1024)
    assert ends(world, DEFERRED, "headroom")["reason"] == "memory: 100 MB free, 768 MB needed"
    assert "cat" not in world.events


def test_short_of_disk_is_deferred(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    monkeypatch.setattr(budget.shutil, "disk_usage",
                        lambda _p: disk_usage(500))
    assert ends(world, DEFERRED, "headroom")["reason"].startswith("disk: 500 MB free, 3072 MB")


def disk_usage(free_mb: int):
    return shutil._ntuple_diskusage(10 ** 12, 10 ** 12, free_mb * 1024 ** 2)


@pytest.mark.parametrize("short, said", [
    ("state", "the disk with boxmunge's state had 900 MB free"),
    ("docker", "Docker's data disk had 900 MB free")])
def test_a_disk_that_fills_during_the_restore_ends_the_run(
        world: World, monkeypatch, short, said) -> None:  # noqa: F811
    """A restored database can be many times the size of its snapshot."""
    world.add()
    docker = world.paths.root / "docker"
    docker.mkdir()
    free = {world.paths.state: 9000, docker: 9000}
    monkeypatch.setattr(budget, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(budget, "docker_root", lambda: str(docker))
    monkeypatch.setattr(budget.shutil, "disk_usage", lambda where: disk_usage(free[where]))

    def fill() -> None:
        free[world.paths.state if short == "state" else docker] = 900
        _linger()
    world.on["restore shop-rehearsal db load"] = fill
    last = ends(world, COULD_NOT_RUN, "headroom")
    assert last["reason"].startswith(said) and "2048 MB" in last["reason"]
    assert "failure" not in evidence.load(world.paths, "shop")


def _linger() -> None:
    time.sleep(5)
    pytest.fail("the run was not cut")


def test_the_time_limit_ends_the_run_and_clears_up(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    monkeypatch.setattr(budget, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(budget, "TIME_LIMIT", 0.2)
    world.on["ready"] = _linger
    ends(world, COULD_NOT_RUN, "time-limit")
    assert signal.getsignal(signal.SIGALRM) == signal.SIG_DFL


@pytest.mark.parametrize("where", ["mkdir", "end"])
def test_a_cut_at_the_edge_of_a_run_is_cleared_up_too(world: World, monkeypatch, where) -> None:  # noqa: F811
    """The timer can fire between any two steps: just after the directory is
    made, or after the last check."""
    world.add()
    cut = budget.Cut(budget.Ended(COULD_NOT_RUN, "time-limit", "late"))
    real = cleanup.new_run if where == "mkdir" else run._Run._judge

    def then_cut(*args):
        real(*args)
        raise cut
    if where == "mkdir":
        monkeypatch.setattr(cleanup, "new_run", then_cut)
    else:
        monkeypatch.setattr(run._Run, "_judge", then_cut)
    ends(world, COULD_NOT_RUN, "time-limit")
    assert signal.getitimer(signal.ITIMER_REAL)[0] == 0


def test_the_limits_end_even_when_the_last_look_lands_in_their_own_end(world: World) -> None:  # noqa: F811
    look = None
    with pytest.raises(budget.Cut):
        with budget.limits(world.paths, 0):
            look = signal.getsignal(signal.SIGALRM)
            look(signal.SIGALRM, None)
    assert signal.getitimer(signal.ITIMER_REAL)[0] == 0
    assert signal.getsignal(signal.SIGALRM) == signal.SIG_DFL
    look(signal.SIGALRM, None)   # one still pending does nothing


def test_it_makes_way_for_an_upgrade(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    monkeypatch.setattr(budget, "POLL_SECONDS", 0.05)

    def upgrade() -> None:
        world.waiting = True
        _linger()
    world.on["ready"] = upgrade
    ends(world, SKIPPED, "upgrade")


def test_it_does_not_start_during_an_upgrade_or_its_trial(world: World) -> None:  # noqa: F811
    import fcntl
    from boxmunge.lock_file import LockFile
    world.add()
    with LockFile(world.paths.jobs_gate) as gate:
        assert gate.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB)
        ends(world, SKIPPED, "upgrade")
    world.paths.probation.parent.mkdir(parents=True, exist_ok=True)
    world.paths.probation.write_text("{}")
    ends(world, SKIPPED, "upgrade")
    assert world.events.count("lsjson") == 0
    assert "tried_at" not in evidence.load(world.paths, "shop"), "its turn is not used up"


def test_an_open_migration_is_skipped(world: World, monkeypatch) -> None:  # noqa: F811
    world.add()
    monkeypatch.setattr(run, "migration_in_progress", lambda _paths: "open")
    ends(world, SKIPPED, "upgrade")


# -- stopped ----------------------------------------------------------------------

def test_sigterm_is_recorded_and_the_copy_cleared(world: World) -> None:  # noqa: F811
    world.add()
    world.on["ready"] = fails(Terminated(signal.SIGTERM))
    with pytest.raises(Terminated):
        world.run()
    last = world.last()
    assert (last["outcome"], last["cause"]) == (COULD_NOT_RUN, "interrupted")
    assert not list(world.paths.rehearsal_runs.glob("*/*"))
    assert "running" not in evidence.load(world.paths, "shop")


def test_sigterm_waits_for_the_clean_up(world: World) -> None:  # noqa: F811
    world.add()
    sent = []

    def term() -> None:
        if not sent and "look" in world.events:
            sent.append(os.kill(os.getpid(), signal.SIGTERM))
    world.on["docker"] = term
    with pytest.raises(Terminated):
        world.run()
    assert sent and not list(world.paths.rehearsal_runs.glob("*/*"))


def test_a_crash_is_recorded_and_still_a_crash(world: World) -> None:  # noqa: F811
    world.add()
    world.on["smoke"] = fails(KeyError("oops"))
    with pytest.raises(Crashed, match="KeyError: 'oops'"):
        world.run()
    assert (world.last()["outcome"], world.last()["cause"]) == (COULD_NOT_RUN, "unexpected")


@pytest.mark.parametrize("trigger", [evidence.MANUAL, evidence.SCHEDULED])
def test_a_crash_shows_its_type_and_place_and_not_the_values(
        world: World, monkeypatch, trigger) -> None:  # noqa: F811
    """What Python prints of it goes to the terminal, or to the journal."""
    world.add()
    value = "pa55\\word's"
    given = model("shop")
    given["services"]["web"]["environment"] = {"DB_PASSWORD": value}
    monkeypatch.setattr(run, "production_model", lambda _paths, _project: given)

    def the_place() -> None:
        try:
            raise ValueError(f"first: {value}")
        except ValueError as e:   # an OSError: the command catches those of the record
            raise OSError(5, f"said {value}", value) from e
    world.on["smoke"] = the_place
    main = {evidence.MANUAL: lambda: rehearse_cmd.run_rehearse("shop", world.paths),
            evidence.SCHEDULED: lambda: rehearse_cmd._scheduled(world.paths)}[trigger]
    with pytest.raises(Crashed) as crash:
        main()
    shown = "".join(traceback.format_exception(crash.value))
    assert "Crashed: OSError: " in shown and "in the_place" in shown
    assert "pa55" not in shown + json.dumps(world.last())
    assert world.last()["cause"] == "unexpected"


def test_a_failed_clean_up_keeps_the_result_and_the_directory(world: World, capsys) -> None:  # noqa: F811
    world.add()

    def gone() -> None:
        if "look" in world.events:   # after the last check of the first run
            raise DockerError("daemon gone")
    world.on["docker"] = gone
    assert world.run()["last"]["outcome"] == PASSED
    assert len(list(world.paths.rehearsal_runs.glob("*/*"))) == 1
    # Until it can be cleared no other copy is made.
    # What is left can be another project's: the box's log has it, not the result.
    last = world.run()["last"]
    assert last["cause"] == "clean-up" and "daemon gone" not in last["reason"]
    [entry] = [e for e in map(json.loads, world.paths.log_file.read_text().splitlines())
               if "earlier rehearsal left" in e["msg"]]
    assert "daemon gone" in entry["msg"] and not entry.get("project")
    said = capsys.readouterr()
    assert "daemon gone" not in said.out + said.err
    del world.on["docker"]
    ends(world, PASSED, None)


def test_one_at_a_time(world: World) -> None:  # noqa: F811
    world.add()
    with evidence.run_lock(world.paths), pytest.raises(evidence.AlreadyRunning):
        world.run()
    assert not world.paths.project_recovery_state("shop").exists()


def test_who_holds_and_who_waits_for_the_gate_is_read_from_proc(tmp_path, monkeypatch) -> None:
    gate = tmp_path / "gate"
    gate.touch()
    st = gate.stat()
    here = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    locks = tmp_path / "locks"
    monkeypatch.setattr(budget, "LOCKS", locks)
    held = f"1: FLOCK  ADVISORY  READ 811 {here} 0 EOF\n"
    other = "2: FLOCK  ADVISORY  WRITE 812 08:01:7 0 EOF\n3: POSIX  ADVISORY  WRITE 9 " \
            f"{here} 0 EOF\n"
    locks.write_text(held + other)
    assert budget._gate_locks(gate) == {"READ"}
    locks.write_text(held + f"1: -> FLOCK  ADVISORY  WRITE 813 {here} 0 EOF\n" + other)
    assert budget._gate_locks(gate) == {"READ", "WRITE"}
