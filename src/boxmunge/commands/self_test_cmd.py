# SPDX-License-Identifier: Apache-2.0
"""boxmunge self-test -- prove backup/restore/rollback works via canary project.

Deploys the built-in canary project, exercises the full lifecycle,
then tears it down. Exit 0 = everything works.

The canary's runtime state outside its project directory (health, alerts,
start refusals, scans, supply-chain records: every per-project file
project-delete removes) is self-test's own. It is cleared before a run,
so a record an old run left (a health monitor's critical_stopped, which
keeps a restore from starting the app) cannot fail this one, and again at
teardown. Only the canary's name is ever touched.

One run at a time, whoever starts it (self_test_record.run_lock); each
result is stored (self_test_record). self_test_schedule is the weekly run.
"""

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from boxmunge import self_test_alerts, signer_client
from boxmunge import self_test_record as rec
from boxmunge.compose_stop import compose_down
from boxmunge.docker_run import DockerError, docker_env
from boxmunge.docker_run import run as docker_run
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import copy_entry_nofollow
from boxmunge.fs_tree import mkdir_nofollow, remove_nofollow, rmtree_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.paths import SELF_TEST_PROJECT, BoxPaths
from boxmunge.root_health_scrub import redact
from boxmunge.self_test_stop import TimeLimit, stopped_for_upgrade, time_limit
from boxmunge.state import StateError


CANARY_PROJECT = SELF_TEST_PROJECT
CANARY_PORT = 19876
CANARY_MARKER = ".self-test-canary"
# The marker while atomic_write_text writes it, before its rename.
MARKER_TEMP = re.compile(re.escape(f".{CANARY_MARKER}.") + r"[0-9a-f]{12}\.tmp")
DOCKER_DATA = Path("/var/lib/docker")
MIN_FREE_BYTES = 10**9
FULL_BYTES = 10**7    # a backup that fails with less free than this met a full disk
CAUSE_CHARS = 500     # the end of a backup's error that a reason keeps
BUILD_TIMEOUT = 600   # seconds for the pull and the build together
START_TIMEOUT = 120
# A scheduled attempt's steps, then its clean-up. Together they stay under the
# 900 seconds the auto-update timer waits for upgrade.lock (locks.sh).
STEPS_LIMIT = 600
TEARDOWN_LIMIT = 240
# How long the self-test that ends a directly run `boxmunge upgrade` or a
# user-namespace migration (trigger UPGRADE) waits for a running one.
UPGRADE_WAIT = 900
# The steps that judge the backup system. A failure of any other means the
# test did not get that far.
JUDGING_STEPS = frozenset({"backup", "restore"})
OUTCOME_TEXT = {rec.RESTORE_FAILED: "the backup or restore went wrong",
                rec.COULD_NOT_RUN: "the test could not run"}


@dataclass
class SelfTestStep:
    name: str
    passed: bool
    detail: str


@dataclass
class SelfTestReport:
    steps: list[SelfTestStep] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return all(s.passed for s in self.steps)

    @property
    def first_failure(self) -> SelfTestStep | None:
        return next((s for s in self.steps if not s.passed), None)

    @property
    def outcome(self) -> str:
        """What the run says, from the step that failed first."""
        failed = self.first_failure
        if failed is None:
            return rec.PASSED
        return rec.RESTORE_FAILED if failed.name in JUDGING_STEPS else rec.COULD_NOT_RUN

    @property
    def exit_code(self) -> int:
        return 0 if self.success else 1

    def format_text(self) -> str:
        lines = ["boxmunge self-test results:", ""]
        for step in self.steps:
            status = "PASS" if step.passed else "FAIL"
            line = f"  {status}  {step.name}"
            if step.detail:
                line += f" -- {step.detail}"
            lines.append(line)
        lines.append("")
        lines.append("RESULT: ALL PASSED" if self.success
                     else f"RESULT: FAILED ({OUTCOME_TEXT[self.outcome]})")
        return "\n".join(lines)

    def format_json(self) -> str:
        return json.dumps({
            "success": self.success,
            "outcome": self.outcome,
            "steps": [
                {"name": s.name, "passed": s.passed, "detail": s.detail}
                for s in self.steps
            ],
        }, indent=2)


def _canary_project_path() -> Path:
    """Path to the built-in canary project shipped with boxmunge."""
    installed = Path("/opt/boxmunge/canary")
    if installed.exists():
        return installed
    return Path(__file__).parent.parent.parent.parent / "canary"


def _wait_for_health(port: int, timeout_seconds: int = 30) -> bool:
    """Wait for the canary app to respond to healthcheck."""
    for _ in range(timeout_seconds):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def _http_get_json(url: str) -> dict:
    resp = urllib.request.urlopen(url, timeout=10)
    return json.loads(resp.read())


def _http_post(url: str, data: str = "canary-test") -> int:
    req = urllib.request.Request(url, data=data.encode(), method="POST")
    resp = urllib.request.urlopen(req, timeout=10)
    return resp.status


def _least_free(paths: BoxPaths) -> tuple[int, Path]:
    """Bytes free on the fuller of the disks a run writes to, and where."""
    return min((shutil.disk_usage(p).free, p) for p in (paths.root, DOCKER_DATA) if p.exists())


def _step_preflight(report: SelfTestReport, paths: BoxPaths, trigger: str) -> bool:
    """What a run needs before it starts: the backup signer, disk space, the
    port. Low disk space does not stop the self-test that ends a directly run
    `boxmunge upgrade` or a user-namespace migration (trigger UPGRADE)."""
    print("  [1/8] Checking the signer, disk space and port...")
    try:
        signer_client.check(paths)
    except signer_client.SignerError as e:
        report.steps.append(SelfTestStep(
            "preflight", False, f"the backup signer cannot sign: {e.cause}. Fix: {e.fix}"))
        return False
    try:
        free, where = _least_free(paths)
        if free < MIN_FREE_BYTES and trigger != rec.UPGRADE:
            report.steps.append(SelfTestStep(
                "preflight", False, f"{free / 10**9:.1f} GB free at {where}, "
                                    f"{MIN_FREE_BYTES / 10**9:.0f} GB needed"))
            return False
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", CANARY_PORT))
    except OSError as e:
        report.steps.append(SelfTestStep(
            "preflight", False, f"disk space or 127.0.0.1:{CANARY_PORT} is not usable: {e}"))
        return False
    report.steps.append(SelfTestStep("preflight", True, ""))
    return True


def _compose(*args: str) -> list[str]:
    return ["docker", "compose", "-f", "compose.yml", "-p", CANARY_PROJECT, *args]


def _step_build(report: SelfTestReport, project_dir: Path) -> bool:
    """Pull and build the canary's images, within a limit of their own: a
    slow registry is not a slow start."""
    print("  [2/8] Pulling and building the canary's images...")
    deadline = time.monotonic() + BUILD_TIMEOUT
    try:
        for args in (("pull", "--ignore-buildable", "--policy", "missing"), ("build",)):
            left = max(1, int(deadline - time.monotonic()))
            docker_run(_compose(*args), cwd=project_dir, capture=True, timeout=left)
    except DockerError as e:
        report.steps.append(SelfTestStep("build", False, str(e)))
        return False
    report.steps.append(SelfTestStep("build", True, ""))
    return True


def _step_start(report: SelfTestReport, project_dir: Path) -> bool:
    print("  [3/8] Starting the canary project...")
    try:
        docker_run(_compose("up", "-d", "--no-build", "--pull", "never"),
                   cwd=project_dir, capture=True, timeout=START_TIMEOUT)
    except DockerError as e:
        report.steps.append(SelfTestStep("start", False, str(e)))
        return False
    if not _wait_for_health(CANARY_PORT):
        report.steps.append(SelfTestStep("start", False, "Health check timeout"))
        return False
    report.steps.append(SelfTestStep("start", True, ""))
    return True


def _step_insert_data(report: SelfTestReport) -> bool:
    """Insert test data via HTTP."""
    print("  [4/8] Inserting test data...")
    try:
        for i in range(3):
            _http_post(f"http://127.0.0.1:{CANARY_PORT}/data", f"canary-{i}")
        data = _http_get_json(f"http://127.0.0.1:{CANARY_PORT}/data")
        if data["count"] < 3:
            report.steps.append(SelfTestStep(
                "insert-data", False, f"Expected >= 3 rows, got {data['count']}",
            ))
            return False
        report.steps.append(SelfTestStep("insert-data", True, f"{data['count']} rows"))
        return True
    except Exception as e:
        report.steps.append(SelfTestStep("insert-data", False, str(e)))
        return False


def _backup_failure(paths: BoxPaths, cause: str) -> SelfTestStep:
    """The failed step for a backup that failed. A full disk says nothing of
    the backup system, so it goes under a step that does not judge it."""
    said = redact(cause, frozenset())
    if len(said) > CAUSE_CHARS:
        said = "..." + said[-CAUSE_CHARS:]
    free, where = _least_free(paths)
    if "No space left on device" not in cause and free >= FULL_BYTES:
        return SelfTestStep("backup", False, said)
    return SelfTestStep("disk-space", False, f"the disk filled up during the backup ("
                                             f"{free / 10**9:.2f} GB free at {where}): {said}")


def _step_backup(report: SelfTestReport, paths: BoxPaths) -> bool:
    """Run backup."""
    print("  [5/8] Running backup...")
    try:
        from boxmunge.commands.backup_cmd import snapshot_locked
        from boxmunge.fileutil import project_lock
        with project_lock(CANARY_PROJECT, paths):
            result = snapshot_locked(CANARY_PROJECT, paths)
        if result.rc != 0:
            report.steps.append(_backup_failure(paths, result.cause))
            return False
        report.steps.append(SelfTestStep("backup", True, ""))
        return True
    except Exception as e:
        report.steps.append(SelfTestStep("backup", False, str(e)))
        return False


def _step_wipe(report: SelfTestReport, project_dir: Path) -> bool:
    """Wipe the database to simulate data loss."""
    print("  [6/8] Wiping database...")
    try:
        subprocess.run(
            ["docker", "compose", "-f", "compose.yml",
             "-p", CANARY_PROJECT, "exec", "-T", "db",
             "psql", "-U", "canary", "-d", "canarydb",
             "-c", "DROP TABLE IF EXISTS canary_data;"
                   " CREATE TABLE canary_data"
                   " (id SERIAL PRIMARY KEY, value TEXT);"],
            cwd=project_dir, check=True, capture_output=True, timeout=30,
            env=docker_env(),
        )
        data = _http_get_json(f"http://127.0.0.1:{CANARY_PORT}/data")
        if data["count"] != 0:
            report.steps.append(SelfTestStep(
                "wipe", False, f"Expected 0 rows, got {data['count']}",
            ))
            return False
        report.steps.append(SelfTestStep("wipe", True, "0 rows confirmed"))
        return True
    except Exception as e:
        report.steps.append(SelfTestStep("wipe", False, str(e)))
        return False


def _step_restore(report: SelfTestReport, paths: BoxPaths) -> bool:
    """Restore from backup and verify data recovered."""
    print("  [7/8] Restoring from backup...")
    try:
        from boxmunge.commands.restore import run_restore
        result = run_restore(CANARY_PROJECT, paths, yes=True, canary=True)
        if result != 0:
            report.steps.append(SelfTestStep("restore", False, "run_restore returned non-zero"))
            return False
        if not _wait_for_health(CANARY_PORT):
            report.steps.append(SelfTestStep(
                "restore", False, "Health check timeout after restore",
            ))
            return False
        data = _http_get_json(f"http://127.0.0.1:{CANARY_PORT}/data")
        if data["count"] < 3:
            report.steps.append(SelfTestStep(
                "restore", False, f"Expected >= 3 rows, got {data['count']}",
            ))
            return False
        report.steps.append(SelfTestStep("restore", True, f"{data['count']} rows recovered"))
        return True
    except Exception as e:
        report.steps.append(SelfTestStep("restore", False, str(e)))
        return False


def _install_canary(src: Path, project_dir: Path) -> None:
    """Copy the canary in, its marker first: a run killed at any point
    leaves a directory the next one knows is the self-test's."""
    mkdir_nofollow(project_dir, 0o755)
    atomic_write_text(project_dir / CANARY_MARKER, "", 0o644)
    src_fd = open_dir_path(src)
    try:
        dest_fd = open_dir_path(project_dir)
        try:
            for name in sorted(os.listdir(src_fd)):
                copy_entry_nofollow(src_fd, name, dest_fd)
        finally:
            os.close(dest_fd)
    finally:
        os.close(src_fd)
    atomic_write_text(project_dir / ".env", f"CANARY_PORT={CANARY_PORT}\n", 0o644)


def _teardown_canary(project_dir: Path) -> None:
    """Remove the canary's containers, networks and volumes, then its
    directory, the marker last. Without a compose.yml nothing was started,
    or a teardown got past this step already. Raises NotTheSelfTests for a
    directory without the marker."""
    _require_ours(project_dir)
    if not project_dir.exists():
        return
    if (project_dir / "compose.yml").exists():
        compose_down(project_dir, project_name=CANARY_PROJECT,
                     remove_volumes=True, remove_orphans=True)
        remove_nofollow(project_dir / "compose.yml")
    for name in sorted(os.listdir(project_dir)):
        if name != CANARY_MARKER:
            remove_nofollow(project_dir / name)
    rmtree_nofollow(project_dir, missing_ok=True)


def left_over(paths: BoxPaths) -> bool:
    """Whether a self-test's directory is there (a live run's included)."""
    return (paths.project_dir(CANARY_PROJECT) / CANARY_MARKER).exists()


class NotTheSelfTests(OSError):
    """Something under the canary's name that the self-test did not make."""


def _marker_unfinished(project_dir: Path) -> bool:
    """Whether a run was killed before its marker was in place: the directory
    is empty, or holds only the marker's temp files."""
    return all(MARKER_TEMP.fullmatch(name) and stat.S_ISREG((project_dir / name).lstat().st_mode)
               for name in os.listdir(project_dir))


def _require_ours(project_dir: Path) -> None:
    """Raise NotTheSelfTests unless the self-test made what is at its name."""
    try:
        directory = stat.S_ISDIR(project_dir.lstat().st_mode)
    except FileNotFoundError:
        return
    if directory and ((project_dir / CANARY_MARKER).exists() or _marker_unfinished(project_dir)):
        return
    raise NotTheSelfTests(
        f"{project_dir} already exists and was not created by the self-test. The "
        f"self-test deletes the {CANARY_PROJECT!r} project, so it will not run. Move "
        f"or remove it (and rename the project if it is yours), then re-run")


def clear_canary(paths: BoxPaths) -> None:
    """Remove everything of the canary's (the caller holds the run lock).
    Raises DockerError or OSError; NotTheSelfTests, with nothing touched, when
    what is there is not the self-test's."""
    _teardown_canary(paths.project_dir(CANARY_PROJECT))
    problem = _reset_canary_state(paths)
    if problem:
        raise OSError(problem)


def _reset_canary_state(paths: BoxPaths) -> str | None:
    """Remove the canary's per-project state outside its directory, under
    its project lock. Returns why it could not, else None."""
    from boxmunge.commands.project_delete_cmd import remove_project_state
    from boxmunge.fileutil import LockError, project_lock
    try:
        with project_lock(CANARY_PROJECT, paths):
            remove_project_state(paths, CANARY_PROJECT)
    except (LockError, OSError) as e:
        return f"cannot clear {CANARY_PROJECT}'s runtime state: {e}"
    return None


def show(report: SelfTestReport, paths: BoxPaths, *, as_json: bool) -> None:
    """Print and log a finished run."""
    print(report.format_json() if as_json else report.format_text())
    failed = report.first_failure
    if failed is None:
        log_operation("self-test", "Self-test passed", paths)
    else:
        log_error("self-test", f"Self-test failed ({OUTCOME_TEXT[report.outcome]}): "
                               f"{failed.name} -- {failed.detail}", paths)


def _record(paths: BoxPaths, write: Callable[[], None]) -> None:
    """Keep a result. A record that cannot be written never changes what the
    run found: it is reported here, and health warns until it is mended."""
    try:
        write()
    except (StateError, OSError) as e:
        self_test_alerts.report_record_problem(paths, e)


def not_started(paths: BoxPaths, step: str, reason: str, trigger: str) -> SelfTestReport:
    """The report, recorded, of a run stopped before its first step."""
    report = SelfTestReport([SelfTestStep(step, False, reason)])
    _record(paths, lambda: rec.finished(paths, report.outcome, step, reason, trigger, ran=False))
    return report


def attempt(paths: BoxPaths, trigger: str, *, wait: float = 0) -> SelfTestReport:
    """One whole run under the run lock, its result recorded. Raises
    AlreadyRunning, recording nothing, when another run holds the lock."""
    with rec.run_lock(paths, wait=wait):
        _record(paths, lambda: rec.started(paths, trigger))
        try:
            report = _run(paths, trigger)
        except BaseException as e:   # stopped by a signal: recorded, then raised again
            if (trigger == rec.SCHEDULED
                    and stopped_for_upgrade(paths, os.environ.get("INVOCATION_ID"))):
                raise   # a skip, which self_test_schedule records
            why = f"the run was stopped before it finished ({type(e).__name__})"
            _record(paths, lambda: rec.finished(paths, rec.COULD_NOT_RUN, "interrupted",
                                                why, trigger))
            raise
        failed = report.first_failure or SelfTestStep("", True, "")
        _record(paths, lambda: rec.finished(paths, report.outcome, failed.name,
                                            failed.detail, trigger))
        return report


def _begin(report: SelfTestReport, paths: BoxPaths, trigger: str, src: Path,
           project_dir: Path) -> bool:
    """Everything before the canary is copied in; False, reported, if the run
    cannot go on."""
    try:
        _require_ours(project_dir)
    except NotTheSelfTests as e:
        problem = str(e)
    else:
        problem = (None if (src / "manifest.yml").exists()
                   else "Canary project not found. Is boxmunge installed correctly?")
    if problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        report.steps.append(SelfTestStep("setup", False, problem))
        return False
    try:
        clear_canary(paths)
    except (DockerError, OSError) as e:
        report.steps.append(SelfTestStep("reset", False, str(e)))
        return False
    return _step_preflight(report, paths, trigger)


def _steps(report: SelfTestReport, paths: BoxPaths, src: Path, project_dir: Path) -> bool:
    try:
        _install_canary(src, project_dir)
    except OSError as e:
        report.steps.append(SelfTestStep("setup", False, str(e)))
        return False
    steps = [
        lambda: _step_build(report, project_dir),
        lambda: _step_start(report, project_dir),
        lambda: _step_insert_data(report),
        lambda: _step_backup(report, paths),
        lambda: _step_wipe(report, project_dir),
        lambda: _step_restore(report, paths),
    ]
    return all(step() for step in steps)


def _tear_down(paths: BoxPaths, project_dir: Path, limit: float | None) -> list[str]:
    """Remove the canary and its state; what went wrong. What a clean-up out
    of time leaves, the next health tick or run removes."""
    problems = []
    try:
        with time_limit(limit):
            try:
                _teardown_canary(project_dir)
            except NotTheSelfTests as e:
                return [str(e)]
            except (DockerError, OSError) as e:
                problems.append(str(e))
            state_problem = _reset_canary_state(paths)
            if state_problem:
                problems.append(state_problem)
    except TimeLimit:
        problems.append(f"the clean-up took more than {limit:.0f} seconds")
    return problems


def _run(paths: BoxPaths, trigger: str) -> SelfTestReport:
    report = SelfTestReport()
    canary_src = _canary_project_path()
    project_dir = paths.project_dir(CANARY_PROJECT)
    scheduled = trigger == rec.SCHEDULED
    begun = passed = False
    try:
        with time_limit(STEPS_LIMIT if scheduled else None):
            begun = _begin(report, paths, trigger, canary_src, project_dir)
            passed = begun and _steps(report, paths, canary_src, project_dir)
        if passed:
            print("  [8/8] Tearing down canary...")
    except TimeLimit:
        passed = False
        report.steps.append(SelfTestStep(
            "time-limit", False, f"not finished within {STEPS_LIMIT // 60} minutes"))
    finally:
        problems = (_tear_down(paths, project_dir, TEARDOWN_LIMIT if scheduled else None)
                    if begun else [])
        if problems:
            report.steps.append(SelfTestStep("teardown", False, "; ".join(problems)))
        elif passed:
            report.steps.append(SelfTestStep("teardown", True, ""))
    return report


def _not_judged(paths: BoxPaths, e: rec.AlreadyRunning) -> int:
    """The self-test that ends a directly run `boxmunge upgrade` or a
    user-namespace migration never got the run lock: nothing is known against
    either, so it goes on (0)."""
    message = (f"the closing self-test did not run: {e} (waited {UPGRADE_WAIT // 60} minutes). "
               f"That fails nothing; run `boxmunge self-test` later to check backup and restore")
    print(f"WARNING: {message}", file=sys.stderr)
    log_warning("self-test", message, paths)
    not_started(paths, "run-lock", str(e), rec.UPGRADE)
    return 0


def run_self_test(paths: BoxPaths, as_json: bool = False, *, trigger: str = rec.MANUAL) -> int:
    """Run the full self-test lifecycle. Returns 0 on success."""
    from boxmunge.lifecycle import migration_refusal
    refusal = migration_refusal("self-test", paths)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 1
    try:
        report = attempt(paths, trigger, wait=UPGRADE_WAIT if trigger == rec.UPGRADE else 0)
    except rec.AlreadyRunning as e:
        if trigger == rec.UPGRADE:
            return _not_judged(paths, e)
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    show(report, paths, as_json=as_json)
    if report.success:
        self_test_alerts.announce_recovery(paths)
    return report.exit_code


def cmd_self_test(args: list[str]) -> None:
    """CLI entry point for self-test command."""
    from boxmunge.commands.argv import parse_args
    parsed = parse_args("self-test", args, flags={"--json", "--scheduled"})
    paths = BoxPaths()
    if parsed.has("--scheduled"):
        from boxmunge.self_test_schedule import run_scheduled
        sys.exit(run_scheduled(paths))
    sys.exit(run_self_test(paths, as_json=parsed.has("--json")))
