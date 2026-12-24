"""boxmunge check <project> — run health checks."""

import dataclasses
import json
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from boxmunge import compose_inventory
from boxmunge.commands.argv import parse_args, require_project_name
from boxmunge.commands.smoke_result import (
    SmokeResult, cannot_run, interpret_smoke_result, smoke_command,
)
from boxmunge.manifest import load_manifest, ManifestError
from boxmunge.paths import BoxPaths
from boxmunge.service_exec import (
    UNREAPED, ServiceCommandOutputLimit, ServiceCommandTimeout, run_in_container,
)

if TYPE_CHECKING:
    from boxmunge.compose_inventory import RunningInventory
    from boxmunge.staged_release import ComposeTarget

    # The containers running on the box, listed once per check-all tick.
    TickListing = Callable[[], RunningInventory]


# In the smoke's environment on check-all's tick only: every other smoke run
# gates something, so an alert-only check runs under this (PROJECT_CONVENTIONS.md).
PERIODIC_ENV = "BOXMUNGE_CHECK=periodic"
# Seconds one container's smoke script may run.
SMOKE_TIMEOUT = 60


def _smoke_one(container: str, script: str, svc_name: str,
               periodic: bool = False) -> SmokeResult:
    """One container's smoke. A script that overruns (or is running when
    boxmunge is interrupted) is killed inside the container, where killing
    the docker client alone would leave it running, one more on every tick."""
    try:
        result = run_in_container(
            container, smoke_command(script, svc_name), timeout=SMOKE_TIMEOUT,
            env=[PERIODIC_ENV] if periodic else [], capture_output=True, text=True)
    except ServiceCommandTimeout as e:
        # Nothing in the message that differs from tick to tick (a process
        # group, say): the monitor alerts again whenever the message changes.
        if e.stopped_group is None:
            outcome = f"and stopping it there FAILED ({e.stop_error}), so it may still be running"
        elif e.unreaped:
            outcome = f"and was killed there; {UNREAPED}"
        else:
            outcome = "and was stopped there"
        what = (f"timed out ({SMOKE_TIMEOUT}s)" if not isinstance(e, ServiceCommandOutputLimit)
                else f"was stopped for {e.reason}")
        return SmokeResult(
            status="warning",
            message=f"Smoke test for {svc_name} {what} in container {container} {outcome}",
        )
    except OSError as e:
        return SmokeResult(status="warning", message=f"Smoke test for {svc_name}: {e}")
    return interpret_smoke_result(result.returncode, result.stdout, result.stderr)


def _smoke_results(smoke_services: dict[str, str], targets: dict[str, list[str]],
                   compose_project: str, periodic: bool) -> Iterator[tuple[str, SmokeResult]]:
    """(service, result) of each smoke as it is asked for: one per running
    container of each service, or that the service has none to run it in."""
    for svc_name, smoke in smoke_services.items():
        script = f"/boxmunge-scripts/{Path(smoke).name}"
        containers = targets.get(svc_name, [])
        if not containers:
            yield svc_name, cannot_run(
                f"service {svc_name!r} has no running container in compose "
                f"project {compose_project!r}"
            )
        for container in containers:
            yield svc_name, _smoke_one(container, script, svc_name, periodic)


def _most_severe(results: Iterable[tuple[str, SmokeResult]]) -> tuple[str, SmokeResult] | None:
    """The first critical result, which ends the run: nothing after it can
    change the verdict. Without one, the first warning once every smoke has
    run, so that a warning never hides a critical behind it. None when all
    passed. The result's `could_not_run` holds only when no script ran and
    failed: a warning that a script gave, beside one of a container that
    could not run it, is a verdict on the app."""
    first_warning = None
    all_could_not_run = True
    for svc_name, sr in results:
        if sr.status == "critical":
            return svc_name, sr
        if sr.status != "ok":
            all_could_not_run = all_could_not_run and sr.could_not_run
            if first_warning is None:
                first_warning = (svc_name, sr)
    if first_warning is None:
        return None
    svc_name, sr = first_warning
    return svc_name, dataclasses.replace(sr, could_not_run=all_could_not_run)


def _logs_through(target: "ComposeTarget | None") -> Callable[[str], str] | None:
    if target is None:
        return None
    from boxmunge.docker import compose_logs_capture

    def fetch(service: str) -> str:
        return compose_logs_capture(target.cwd, service=service, **target.kwargs())
    return fetch


def run_smoke_in_container(
    project_dir: Path,
    manifest: dict[str, Any],
    compose_files: list[str],
    project_name: str | None = None,
    *,
    logs_target: "ComposeTarget | None" = None,
    hint: "Callable[[str], str | None] | None" = None,
    periodic: bool = False,
    tick: "TickListing | None" = None,
    finish: bool = True,
) -> SmokeResult:
    """Execute per-service smoke tests inside their running containers.

    Uses ``docker exec`` directly (not ``docker compose exec``) to avoid
    reading compose files — which would fail when the invoking user cannot
    read secrets.env. Containers are found by their Compose labels, which
    needs no compose file either; every running replica is tested.

    The compose overlay mounts boxmunge-scripts/ at /boxmunge-scripts: each
    environment mounts its own release's boxmunge-scripts/ (production's
    project dir, staging's slot), and localhost:PORT naturally reaches the
    service.

    A failure's writable hint reads the service's logs through
    ``logs_target`` (staging passes its slot target); without one, through
    production's compose files in ``project_dir``. ``hint(service)`` may add
    a line about the failing service (deploy's default-user hint).
    ``periodic`` (check-all's tick only) sets PERIODIC_ENV in the script's
    environment.

    ``tick`` is check-all's listing of the whole box, taken once per tick;
    without it the project's own containers are listed.

    Returns the most severe result with the message that caused it (see
    _most_severe), or ok if all pass. ``finish=False`` leaves out the log
    hint and ``hint(service)``, which cost a log read: smoke_after_start
    runs a smoke several times and finishes the result it returns (see
    finish_smoke).
    """
    from boxmunge.docker_run import DockerError

    services = manifest.get("services", {})
    compose_project = project_name or manifest.get("project", project_dir.name)
    smoke_services = {n: s["smoke"] for n, s in services.items() if s.get("smoke")}
    if not smoke_services:
        return SmokeResult(status="ok", message="")

    def listed() -> dict[str, list[str]]:
        return compose_inventory.running_inventory(compose_project).services(compose_project)

    try:
        targets = listed() if tick is None else tick().services(compose_project)
        if tick is not None and not smoke_services.keys() <= targets.keys():
            # The tick's listing predates this project's lock: a deploy that
            # ended since may have recreated the service. Ask before saying
            # it has no container.
            targets = listed()
    except DockerError as e:
        return cannot_run(f"cannot list the containers of {compose_project}: {e}")

    failed = _most_severe(_smoke_results(smoke_services, targets, compose_project, periodic))
    if failed is None:
        return SmokeResult(status="ok", message="")
    svc_name, sr = failed
    result = dataclasses.replace(sr, service=svc_name)
    if not finish:
        return result
    return finish_smoke(result, project_dir, manifest, logs_target=logs_target, hint=hint)


def finish_smoke(result: SmokeResult, project_dir: Path, manifest: dict[str, Any], *,
                 logs_target: "ComposeTarget | None" = None,
                 hint: "Callable[[str], str | None] | None" = None) -> SmokeResult:
    """A failed result with what the failing service's logs say (a writable
    hint, which reads them) and ``hint(service)`` added to its message. A
    passing result, or one that is not a service's, is returned as it is."""
    if result.status == "ok" or result.service is None:
        return result
    from boxmunge.writable_diagnostics import smoke_failure_message
    message = smoke_failure_message(result.message, project_dir, manifest, result.service,
                                    _logs_through(logs_target))
    extra = hint(result.service) if hint is not None else None
    return dataclasses.replace(result, service=None,
                               message=f"{message}\n{extra}" if extra else message)


def smoke_after_start(
    project_dir: Path, manifest: dict[str, Any], compose_files: list[str],
    project_name: str | None = None, *,
    logs_target: "ComposeTarget | None" = None,
    hint: "Callable[[str], str | None] | None" = None,
) -> SmokeResult:
    """run_smoke_in_container for a project just started: the smoke runs
    once its app has had time to come up (smoke_ready), and only the result
    that is returned is given its log hint."""
    from boxmunge.smoke_ready import smoke_when_ready
    compose_project = project_name or manifest.get("project", project_dir.name)
    return smoke_when_ready(
        compose_project,
        lambda: run_smoke_in_container(project_dir, manifest, compose_files, project_name,
                                       logs_target=logs_target, hint=hint, finish=False),
        finish=lambda r: finish_smoke(r, project_dir, manifest, logs_target=logs_target, hint=hint))


def should_downgrade_smoke_failure(project_name: str, paths: BoxPaths) -> bool:
    """Return True if this is a first deploy (no deploy has been recorded).

    On first deploy, smoke test failures are downgraded from critical/failure
    to warning, since secrets and other config may not be fully in place yet.
    The state file alone is not evidence of a deploy: deploy registers the
    project's ULID there before the smoke test runs (audit D-36).
    """
    from boxmunge.state import read_state
    return "current_ref" not in read_state(paths.project_deploy_state(project_name))


def run_check(project_name: str, paths: BoxPaths, verbose: bool = True) -> int:
    """Run health checks on a project.

    Returns 0 if healthy, 1 if warning, 2 if critical.
    """
    return check_with_reason(project_name, paths, verbose)[0]


def check_with_reason(project_name: str, paths: BoxPaths, verbose: bool = True,
                      *, periodic: bool = False,
                      tick: "TickListing | None" = None) -> tuple[int, str]:
    """run_check's status, and the smoke message that decided it ("" when
    smoke passed or did not run): check-all records the very failure that
    set the status, from the one smoke run. check-all alone passes
    ``periodic`` and ``tick`` (run_smoke_in_container)."""
    project_dir = paths.project_dir(project_name)
    manifest_path = paths.project_manifest(project_name)

    if not project_dir.exists():
        if verbose:
            print(f"ERROR: Project not found: {project_name}", file=sys.stderr)
        return 1, ""

    if paths.is_project_pre_registered(project_name):
        if verbose:
            print(f"ERROR: Project '{project_name}' is pre-registered (secrets set) but "
                  f"not yet deployed. Upload its first bundle, then deploy it with: "
                  f"boxmunge prod-deploy {project_name}", file=sys.stderr)
        return 1, ""

    try:
        manifest = load_manifest(manifest_path)
    except ManifestError as e:
        if verbose:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1, ""

    if verbose:
        print(f"{project_name}: checking...")
        # Not a health result: the running containers are fine, the next
        # deploy is not. Reported on every check until it is re-linked.
        from boxmunge.git_layout import layout_problem
        problem = layout_problem(paths, project_dir, manifest)
        if problem:
            print(f"  git:      WARNING {problem}")

    worst_status = 0
    smoke_message = ""

    # Surface security posture during routine checks.
    # - profile: off services produce a WARNING line (no exit-code escalation
    #   — the operator opted in with a reason; the deploy-time warning is the
    #   canonical alert, this is just routine visibility).
    # - per-flag overrides produce an INFO line so they are visible to a new
    #   operator scanning a project, without implying anything is wrong.
    # Default profile + no overrides produces no message (silent success).
    from boxmunge.security_overlay import (
        services_with_off_profile, services_with_overrides,
    )
    if verbose:
        for svc_name, reason in services_with_off_profile(manifest):
            reason_text = reason or "(no reason recorded)"
            print(
                f"  security: WARNING SECURITY OFF -- {svc_name} "
                f"(reason: {reason_text})"
            )
        for svc_name, diffs in services_with_overrides(manifest):
            print(
                f"  security: INFO override -- {svc_name} "
                f"({', '.join(diffs)})"
            )

    # Per-service smoke tests — exec inside each container
    has_smoke = any(svc.get("smoke") for svc in manifest.get("services", {}).values())
    if has_smoke:
        compose_files = ["compose.yml", "compose.boxmunge.yml"]
        result = run_smoke_in_container(
            project_dir, manifest, compose_files, periodic=periodic, tick=tick,
        )
        if verbose:
            if result.status == "ok":
                print(f"  smoke:    in-container -> passed")
            else:
                print(f"  smoke:    in-container -> {result.status}: {result.message}")
        if result.status == "critical":
            worst_status = max(worst_status, 2)
        elif result.status == "warning":
            worst_status = max(worst_status, 1)
        if result.status != "ok":
            smoke_message = result.message

    from boxmunge.app_health import listener
    admin = listener(paths, project_name, manifest)
    if admin is not None:
        if verbose:
            print(f"  admin:    {admin['status']}: {admin['message']}")
        if admin["status"] != "ok":
            worst_status = max(worst_status, 1)
            smoke_message = smoke_message or admin["message"]

    if verbose:
        if worst_status == 0:
            print(f"{project_name}: OK")
        elif worst_status == 1:
            print(f"{project_name}: WARNING")
        else:
            print(f"{project_name}: CRITICAL")

    return worst_status, smoke_message


_STATUS_FROM_EXIT = {0: "ok", 1: "warning", 2: "critical"}


def collect_check(project_name: str, paths: BoxPaths) -> dict[str, Any]:
    """Run the project's smoke checks and return the `check --json` payload.

    Schema:
      {"project": "X", "exit_code": 0, "status": "ok", "smoke": {"status": "...", "message": "..."}}

    The smoke object is omitted when no service in the manifest declares one.
    A project that cannot be checked gets exit_code 1 and an "error" message
    instead of status and smoke.
    """
    project_dir = paths.project_dir(project_name)
    manifest_path = paths.project_manifest(project_name)
    payload: dict[str, Any] = {"project": project_name}

    if not project_dir.exists():
        payload["exit_code"] = 1
        payload["error"] = f"Project not found: {project_name}"
        return payload

    if paths.is_project_pre_registered(project_name):
        payload["exit_code"] = 1
        payload["error"] = (
            f"Project '{project_name}' is pre-registered (secrets set) but "
            f"not yet deployed."
        )
        return payload

    try:
        manifest = load_manifest(manifest_path)
    except ManifestError as e:
        payload["exit_code"] = 1
        payload["error"] = str(e)
        return payload

    has_smoke = any(svc.get("smoke") for svc in manifest.get("services", {}).values())
    smoke_obj: dict[str, str] | None = None
    worst = 0
    if has_smoke:
        compose_files = ["compose.yml", "compose.boxmunge.yml"]
        result = run_smoke_in_container(project_dir, manifest, compose_files)
        smoke_obj = {"status": result.status, "message": result.message}
        if result.status == "critical":
            worst = 2
        elif result.status == "warning":
            worst = 1

    from boxmunge.app_health import listener
    admin = listener(paths, project_name, manifest)
    if admin is not None:
        payload["admin"] = admin
        if admin["status"] != "ok":
            worst = max(worst, 1)
    payload["exit_code"] = worst
    payload["status"] = _STATUS_FROM_EXIT.get(worst, "unknown")
    if smoke_obj is not None:
        payload["smoke"] = smoke_obj
    return payload


def _run_check_json(project_name: str, paths: BoxPaths) -> int:
    """Emit the check payload as a single JSON object on stdout."""
    payload = collect_check(project_name, paths)
    print(json.dumps(payload))
    return payload["exit_code"]


def cmd_check(args: list[str]) -> None:
    """CLI entry point for check command."""
    parsed = parse_args(
        "check", args, flags={"--json"}, min_positional=1, max_positional=1,
    )
    project = require_project_name("check", parsed.positional[0], paths=BoxPaths())
    paths = BoxPaths()
    if parsed.has("--json"):
        sys.exit(_run_check_json(project, paths))
    sys.exit(run_check(project, paths))
