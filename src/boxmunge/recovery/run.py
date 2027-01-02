# SPDX-License-Identifier: Apache-2.0
"""One rehearsal, start to finish.

The live project is only read: its lock is held while its settings and the
files its services read are copied, and nothing else of it is used. Whatever
happens after the run's directory is made, `clear` runs; what a kill or a
power cut leaves, the next run or health tick clears.
"""
from __future__ import annotations

import fcntl
import os
import signal
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from boxmunge import compose_guard
from boxmunge.backup import BackupError, decrypted_snapshot, resolve_backup_service
from boxmunge.backup_evidence import project_evidence
from boxmunge.backup_standing import plugin_with_data
from boxmunge.commands.check import run_smoke_in_container
from boxmunge.compose_resolve import ComposeResolveError
from boxmunge.config import ConfigError, load_config
from boxmunge.docker_containers import project_containers
from boxmunge.docker_run import DockerError
from boxmunge.engine_version import engine_version_problem
from boxmunge.fileutil import LockError, project_lock_wait
from boxmunge.lock_file import LockFile
from boxmunge.log import log_file_only, log_operation, log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.paths import BoxPaths
from boxmunge.recovery import (
    COULD_NOT_RUN, FAILED, PASSED, SKIPPED, SUFFIX, Crashed, Ended, UnknownSnapshot, alerts,
    budget, cleanup, could_not_run, evidence, isolate, private, switch,
)
from boxmunge.recovery.alerts import COMPONENT
from boxmunge.recovery.fetch import fetch
from boxmunge.recovery.select import Chosen, choose
from boxmunge.restore_core import run_restore_command, wait_ready
from boxmunge.restore_safety import RestoreError, verify_plaintext
from boxmunge.smoke_ready import smoke_when_ready
from boxmunge.snapshot_trust import SnapshotRefused, TrustOptions, open_verified
from boxmunge.staged_release import has_slot, staging_target
from boxmunge.staging_isolation import (
    StagingIsolationError, identities, production_model, staging_model,
)
from boxmunge.state import StateError, read_state
from boxmunge.system_container import SystemContainerError, connect
from boxmunge.termination import Terminated
from boxmunge.userns.marker import migration_in_progress
from boxmunge.userns.offset import RemapError, remap_offset

LOCK_WAIT = 60   # for the project's lock: a health check may be holding it

NO_WAY_OUT = ("the copy had no way out, so nothing the app does with other services was tried")
EMPTY_DATA = "data the backup does not hold started empty"
NO_CHECKS = "the app has no smoke test, so nothing beyond the restore was shown"
NO_ADDRESSES = ("Docker has no free address range for the copy's network; remove networks nothing "
                "uses, or give Docker more with default-address-pools in /etc/docker/daemon.json")
NOT_NEWEST = ("whether the newest off-site backup restores: this was an older one, so the last pass "
              "and a failure that stands are left as they were")
NO_LOGIN = "the identity realm was not restored, and signing in was not tried"


def rehearse(paths: BoxPaths, project: str, trigger: str, *, snapshot: str | None = None,
             echo: Callable[[str], None] = print) -> dict[str, Any]:
    """Run one rehearsal and return the project's record, its result under
    `last`. Raises AlreadyRunning; StateError or OSError when the record
    cannot be kept; UnknownSnapshot, with the record as it was; Crashed for
    anything unexpected, once it is recorded. No other project's record is
    read, so a damaged one is not in the way."""
    with evidence.run_lock(paths):
        evidence.close_interrupted(paths, project)
        known = evidence.load(paths, project)
        evidence.begin(paths, project, trigger)
        run = _Run(paths, project, snapshot, echo)
        started = time.monotonic()
        result: dict[str, Any] = {"outcome": COULD_NOT_RUN, "cause": "interrupted",
                                  "reason": "the run was stopped before it finished"}
        try:
            result = run.result()
        except UnknownSnapshot:
            result = {}   # a refusal, not a result
            raise
        except Exception as e:   # recorded, and still a crash
            said = run.private.scrub(f"{type(e).__name__}: {e}")
            result = {"outcome": COULD_NOT_RUN, "cause": "unexpected", "reason": said}
            raise Crashed(said).with_traceback(e.__traceback__) from None
        finally:
            if not result:
                evidence.put_back(paths, project, known)
            else:
                record = evidence.finish(paths, project, {
                    **run.kept(result), "trigger": trigger,
                    "seconds": round(time.monotonic() - started)})
                log_operation(COMPONENT, f"Rehearsal {result['outcome']}: "
                                         f"{record['last']['reason']}", paths, project=project)
        if trigger == evidence.SCHEDULED:   # whoever starts one by hand sees its result
            alerts.tell(paths, project, record, known.get("failure"))
        return record


class _Run:
    def __init__(self, paths: BoxPaths, project: str, snapshot: str | None,
                 echo: Callable[[str], None]) -> None:
        self.paths, self.project, self.wanted, self.echo = paths, project, snapshot, echo
        self.checks: list[dict[str, str]] = []
        self.private = private.Private()   # what the app's own words may repeat
        # What the record keeps whatever the outcome, filled in as it is known.
        self.shown: dict[str, Any] = {"checks": self.checks, "limitations": [NO_WAY_OUT]}

    def kept(self, result: dict[str, Any]) -> dict[str, Any]:
        """The result with what was shown, as it is kept and sent: what the
        copy printed is in it, so the values the copy was given are not."""
        return {**self.shown, **result, "reason": self.private.scrub(result["reason"]),
                "checks": [{**c, "detail": self.private.scrub(c["detail"])}
                           for c in self.checks]}

    def result(self) -> dict[str, Any]:
        try:
            with _jobs_gate(self.paths):
                try:
                    with budget.limits(self.paths, budget.TIME_LIMIT):
                        self._sweep()
                        self._look_first()
                        return self._steps(cleanup.new_run(self.paths, self.project))
                finally:
                    self._clear_up()
        except Ended as e:
            ended = e
        except budget.Cut as e:
            ended = e.ended
        return {"outcome": ended.outcome, "cause": ended.cause, "reason": ended.reason}

    def _sweep(self) -> None:
        try:
            cleanup.sweep(self.paths)
        except (DockerError, OSError) as e:
            self._log_left(f"What an earlier rehearsal left could not be removed: {e}")
            raise could_not_run("clean-up", "what an earlier run left could not be removed "
                                            "(the box's log says why)") from e

    def _log_left(self, message: str) -> None:
        """For the box's log alone, under no project. What is left may be
        another project's, and a key of this one can read its results, its
        log entries and what this run prints."""
        with log_file_only(self.paths):
            log_warning(COMPONENT, message, self.paths)

    def _look_first(self) -> None:
        if os.path.lexists(self.paths.probation):
            raise Ended(SKIPPED, "upgrade", "an upgrade is in its trial period")
        if migration_in_progress(self.paths) is not None:
            raise Ended(SKIPPED, "upgrade", "a user-namespace migration is open")
        try:
            plugin = plugin_with_data(self.paths, self.project)
        except StateError as e:
            raise could_not_run("set-up", e) from e
        if plugin:
            raise Ended(SKIPPED, "plugin", f"{self.project} is a plugin, and a rehearsal needs "
                                           f"the restore command an app's manifest has")
        name = self.project + SUFFIX
        if os.path.lexists(self.paths.projects / name):
            raise could_not_run("name", f"a project called {name} exists, and the copy would "
                                        f"need that name")
        old_engine = engine_version_problem(advise=False)
        if old_engine is not None:
            raise could_not_run("isolation", old_engine)

    def _clear_up(self) -> None:
        """After every run, wherever it was cut: outside the limits, and with
        SIGTERM held back until it is done. It goes by the directories there
        are, so it needs nothing the run may not have got to noting."""
        signal.setitimer(signal.ITIMER_REAL, 0)   # a cut may land as the limits end
        with _uninterrupted():
            try:
                if cleanup.left_over(self.paths):
                    cleanup.sweep(self.paths)
            except (DockerError, OSError) as e:
                # The result stands; the directory left behind is what the
                # health check reports and the next tick clears.
                self._log_left(f"A rehearsal's copy is not cleared up yet (after the run for "
                               f"{self.project}): {e}")

    # -- the steps -----------------------------------------------------------

    def _steps(self, directory: Path) -> dict[str, Any]:
        chosen = self._choose(directory)
        try:
            manifest, service, copy = self._copy(chosen, directory)
        except Ended as e:
            if not e.lasting:
                raise
            raise could_not_run(
                e.cause, f"{e.reason}. {switch.leave_out(self.project)}") from e
        with self._plaintext(directory, chosen) as plaintext:
            self._start_empty(copy, service)
            self.echo(f"  restoring into {copy.project}...")
            try:
                run_restore_command(directory, copy.project, service,
                                    manifest["backup"]["restore_command"], plaintext,
                                    compose_file=copy.compose_file)
            except RestoreError as e:
                self._check("restore", evidence.FAIL, str(e))
                raise Ended(FAILED, "restore", str(e)) from e
        self._check("restore", evidence.PASS, chosen.name)
        self._start_all(copy)
        return self._judge(copy, manifest)

    def _check(self, name: str, result: str, detail: str = "") -> None:
        self.checks.append({"name": name, "result": result, "detail": detail})

    def _choose(self, directory: Path) -> Chosen:
        try:
            remote = load_config(self.paths).get("backup_remote")
            if not remote:
                raise Ended(SKIPPED, "no-remote", "no off-site backup is set up")
            tools = connect(self.paths)
            chosen = choose(tools, remote, self.project,
                            project_evidence(self.paths, self.project), self.wanted)
        except (ConfigError, StateError, SystemContainerError) as e:
            raise could_not_run("set-up", e) from e
        self.shown["snapshot"] = {
            "name": chosen.name, "at": chosen.at.isoformat(), "bytes": chosen.size,
            "remote": chosen.remote, "newest": chosen.newest, "age_hours": round(
                (evidence.now() - chosen.at).total_seconds() / 3600)}
        if not chosen.newest:
            self.shown["limitations"].append(NOT_NEWEST)
        self.echo(f"  {chosen.name} ({chosen.size} bytes) from {chosen.remote}")
        self._tools = tools
        return chosen

    def _copy(self, chosen: Chosen, directory: Path) -> tuple[dict[str, Any], str, isolate.Copy]:
        """Production's manifest and the separate copy, proven separate."""
        paths, project = self.paths, self.project
        project_dir = paths.project_dir(project)
        try:
            with project_lock_wait(project, paths, timeout=LOCK_WAIT,
                                   on_wait=lambda _holder: None):
                manifest = load_manifest(paths.project_manifest(project))
                service = resolve_backup_service(manifest)
                if not manifest["backup"].get("restore_command"):
                    raise could_not_run("set-up", "backup.restore_command is missing from the "
                                                  "manifest")
                self.private = private.project_values(paths, project)
                model = production_model(paths, project)
                if model is None:
                    raise could_not_run("set-up", f"{project} is not deployed")
                release = read_state(paths.project_deploy_state(project))
                services = isolate.wanted_services(manifest, service, model)
                self.private |= private.service_values(model, services, project)
                self.shown["budget"] = budget.check(paths, chosen.size, len(services))
                images = self.shown["images"] = isolate.image_ids(model, services)
                copy = isolate.build(model, project, project_dir, directory, images)
            live = [("production", identities(model, project, project_dir))]
            if has_slot(paths, project):
                target = staging_target(paths, project)
                live.append(("staging", identities(staging_model(target), target.project_name,
                                                   target.cwd)))
        except LockError as e:
            raise could_not_run("busy", e) from e
        except (ManifestError, BackupError, StateError) as e:
            raise could_not_run("set-up", e) from e
        except (ComposeResolveError, StagingIsolationError) as e:
            raise could_not_run("isolation", e) from e
        copy.prove(live)
        self._note_limits(manifest, model, services, release, chosen)
        return manifest, service, copy

    def _note_limits(self, manifest: dict[str, Any], model: dict[str, Any], services: list[str],
                     release: dict[str, Any], chosen: Chosen) -> None:
        checked = [n for n, s in manifest["services"].items() if s.get("smoke")]
        self.shown["coverage"] = evidence.WITH_CHECKS if checked else evidence.RESTORE_ONLY
        self.shown["release"] = {k: release.get(k) for k in ("current_ref", "deployed_at")}
        limits = self.shown["limitations"]
        limits.append(EMPTY_DATA)
        unchecked = sorted(set(model["services"]) - set(checked))
        if not checked:
            limits.append(NO_CHECKS)
        elif unchecked:
            limits.append(f"no smoke test for: {', '.join(unchecked)}")
        if manifest.get("identity"):
            limits.append(NO_LOGIN)
        deployed = release.get("deployed_at")
        if deployed and datetime.fromisoformat(deployed) > chosen.at:
            limits.append("the app was deployed after this backup was taken; the version "
                          "running now was used")

    @contextmanager
    def _plaintext(self, directory: Path, chosen: Chosen) -> Iterator[int]:
        """The snapshot from the remote, its signature checked, decrypted
        and readable to its end."""
        fetch(self._tools, chosen, directory)
        try:
            if not self.paths.backup_key.exists():
                raise BackupError(f"the backup key is missing: {self.paths.backup_key}")
            with open_verified(self.paths, self.project, chosen.name, TrustOptions(), "rehearse",
                               directory=directory) as verified, \
                    decrypted_snapshot(verified, self.paths) as plaintext:
                verify_plaintext(plaintext)
                self.shown["snapshot"]["sha256"] = verified.statement.sha256
                self._check("snapshot", evidence.PASS, "signature, decryption and contents")
                yield plaintext   # the caller turns its own failures into Ended
        except (SnapshotRefused, BackupError, RestoreError) as e:
            if isinstance(e, SnapshotRefused) and e.box_wide:
                raise could_not_run("signing", e) from e
            self._check("snapshot", evidence.FAIL, str(e))
            raise Ended(FAILED, "snapshot", str(e)) from e
        except OSError as e:   # this box, not the snapshot
            raise could_not_run("box", e) from e

    def _up(self, copy: isolate.Copy, **how: Any) -> None:
        compose_guard.compose_up_rehearsal(copy.directory, copy.project,
                                           compose_file=isolate.COMPOSE_FILE, **how)

    def _start_empty(self, copy: isolate.Copy, service: str) -> None:
        """The copy's containers and volumes made, and the service that
        restores started on empty data."""
        try:
            self._up(copy, start=False)
            if copy.owners:
                copy.give_volumes(remap_offset(self.paths))
            self._up(copy, services=[service])
            wait_ready(copy.project, service, echo=self.echo)
        except (DockerError, RemapError, RestoreError) as e:
            said = str(e).lower()
            if "address pool" in said:   # Docker's two wordings for none free
                raise could_not_run("network", f"{NO_ADDRESSES}: {e}") from e
            gone = "no such image" in said
            raise could_not_run("image" if gone else "start",
                                f"the copy could not be started: {e}") from e

    def _start_all(self, copy: isolate.Copy) -> None:
        """Every service from the start, on the restored data."""
        try:
            self._up(copy, force_recreate=True)
        except DockerError as e:
            try:
                bad = [(c.service, c.health or f"exited with code {c.exit_code}")
                       for c in project_containers(copy.project)
                       if c.health == "unhealthy" or not c.running and c.exit_code]
            except DockerError as e2:
                raise could_not_run("start", e2) from e
            if not bad:
                raise could_not_run("start", f"the restored copy could not be started: "
                                             f"{e}") from e
            for service, state in bad:
                self._check(f"{service} container", evidence.FAIL, state)
            raise Ended(FAILED, "container", "on the restored data, " + "; ".join(
                f"{service}: {state}" for service, state in bad)) from e

    def _judge(self, copy: isolate.Copy, manifest: dict[str, Any]) -> dict[str, Any]:
        def smoke(services: dict[str, Any]):
            return run_smoke_in_container(copy.directory, {**manifest, "services": services},
                                          [isolate.COMPOSE_FILE], copy.project, finish=False)

        services = manifest["services"]
        ready = smoke_when_ready(copy.project, lambda: smoke(services),
                                 echo=lambda line: self.echo(f"  {self.private.scrub(line)}"))
        for name, settings in services.items():
            if settings.get("smoke"):
                got = ready if ready.status == "ok" else smoke({name: settings})
                self._check(f"{name} smoke test", _verdict(got), got.message)
        self._containers(copy)
        bad = [c for c in self.checks if c["result"] == evidence.FAIL]
        unknown = [c for c in self.checks if c["result"] == evidence.NOT_RUN]
        if bad:
            raise Ended(FAILED, "checks", "on the restored data, " + "; ".join(
                f"{c['name']} failed: {c['detail']}" for c in bad))
        if unknown:
            raise could_not_run("checks", "; ".join(
                f"{c['name']} could not run: {c['detail']}" for c in unknown))
        name = self.shown["snapshot"]["name"]
        if self.shown["coverage"] == evidence.RESTORE_ONLY:
            return {"outcome": PASSED, "cause": None, "reason": f"{name} restored; {NO_CHECKS}"}
        return {"outcome": PASSED, "cause": None,
                "reason": f"{name} restored, and the app's own checks passed on it"}

    def _containers(self, copy: isolate.Copy) -> None:
        try:
            found = {c.service: c for c in project_containers(copy.project)}
        except DockerError as e:
            raise could_not_run("start", f"the copy's containers could not be read: {e}") from e
        for service in copy.services:
            c = found.get(service)
            if c is None:
                state = "no container"
            elif c.running:
                state = "" if c.health in (None, "healthy") else c.health
            else:
                # The copy restarts nothing, so production's policy says
                # whether ending is what this service does.
                state = "" if c.exit_code == 0 and service in copy.one_shots \
                    else f"exited with code {c.exit_code}"
            self._check(f"{service} container", evidence.FAIL if state else evidence.PASS, state)


def _verdict(smoke: Any) -> str:
    if smoke.status == "ok":
        return evidence.PASS
    return evidence.NOT_RUN if smoke.could_not_run else evidence.FAIL


@contextmanager
def _jobs_gate(paths: BoxPaths) -> Iterator[None]:
    """Shared, as every job holds it, so an upgrade cannot start under the
    run; budget.limits lets go of it as soon as one waits."""
    with LockFile(paths.jobs_gate) as gate:
        if not gate.acquire(fcntl.LOCK_SH | fcntl.LOCK_NB):
            raise Ended(SKIPPED, "upgrade", "an upgrade is running")
        yield


@contextmanager
def _uninterrupted() -> Iterator[None]:
    """Hold SIGTERM back for the block, then act on it."""
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)
    if seen:
        raise Terminated(seen[0])
