# SPDX-License-Identifier: Apache-2.0
"""The identity service's lifecycle: the compose project `boxmunge-idp`.

Three containers from one pinned digest (contract v2 §2.2): signer, admin and
front, started in that order with health checks, and stopped the other way
round, front first, so nothing is staged after admin's final journal flush on
SIGTERM. systemd's boxmunge-idp.service runs `start` and stops them the same
way (its ExecStop lines need no Python, so they work from any release).

There are no service verbs. The service starts with the first identity
deploy (`ensure_running`, which root's identity helper calls before it talks
to the admin socket, then `ensure_probed`, the gate probe that deploy needs)
and stops when the last realm is retired
(`stop_after_last_retire`). A box with no identity never runs, pulls or
enables any of it. Restarting it never restarts Caddy.

`start` is idempotent: it checks the pinned image (image_check), makes the
host directories and the proxy token (host_setup), renders compose.yml and
brings the containers up. When they run another digest, it is an image
switch (image_switch): snapshots first, then the swap, then a per-realm
report. The running and the new image each get idp_starting.START_UP_WAIT to finish
their start-up work. Going back on the latest switch doesn't depend on the snapshots
(switch_back). platform_services calls `start` after every slot apply, so an
upgrade or a rollback to another pin switches the image on that release's code.

    python -I -m boxmunge.identity.service start      # boxmunge-idp.service
    python -I -m boxmunge.identity.service prepare    # install.sh: pull and check the pin
"""
from __future__ import annotations

import os
import string
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources

from boxmunge.health_checks.hardening import IDENTITY_TIMERS
from boxmunge.identity import host_paths, idp_starting
from boxmunge.identity.admin_starts import AdminStarts
from boxmunge.identity.image_check import ImageRefused, Verified, box_pin, ensure_image, verified_for

INGRESS = "boxmunge-idp-ingress"
PROBE_UNIT = "boxmunge-identity-probe.service"
JOURNAL_UNIT = "boxmunge-identity-journal.service"
STOP_SECONDS = 30
HEALTHY_WAIT = 90
START_WAIT = 35          # inside the root helper's 50 s budget (identity_ensure.RUNTIME_LIMIT_SECONDS)
STARTED_FIRST = "Started the identity service (first project using it)."


class ServiceError(Exception):
    """A lifecycle step failed: the message names the fix."""


def start_errors() -> tuple[type[BaseException], ...]:
    """Everything `start` raises for a step that failed, its snapshots' encryption and Docker included."""
    from boxmunge.backup import BackupError
    from boxmunge.config import ConfigError
    from boxmunge.docker_run import DockerError
    from boxmunge.identity.admin_client import IdentityRefusal
    from boxmunge.identity.backup_state import CollectError
    from boxmunge.identity.backup_store import BackupsBusy
    from boxmunge.identity.host_setup import HostSetupError
    from boxmunge.identity.image_switch import SwitchFailed
    from boxmunge.identity.journal_copies import JournalCopyError
    from boxmunge.identity.offbox import OffboxError
    from boxmunge.identity.realms import RealmsFileError
    from boxmunge.identity.root_dir import RootDirError
    from boxmunge.system_container import SystemContainerError
    from boxmunge.userns.offset import RemapError
    return (ServiceError, SwitchFailed, ImageRefused, HostSetupError, RemapError, CollectError, OffboxError, BackupsBusy,
            IdentityRefusal, RootDirError, JournalCopyError, RealmsFileError, BackupError, SystemContainerError,
            DockerError, ConfigError, OSError, ValueError)


@dataclass
class Docker:
    """The Docker calls the lifecycle makes (tests replace it)."""

    def run(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        from boxmunge.docker_run import docker_env
        try:
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                                  check=False, env=docker_env())
        except subprocess.TimeoutExpired as exc:
            raise ServiceError(f"docker {' '.join(args[:3])} did not finish in {timeout:g} s. Check Docker, "
                               f"then run: sudo systemctl restart {host_paths.UNIT}") from exc

    def check(self, *args: str, timeout: float = 120) -> str:
        result = self.run(*args, timeout=timeout)
        if result.returncode:
            raise ServiceError(f"docker {' '.join(args[:3])} failed: {(result.stderr or '').strip()[-400:]}. "
                               f"Check Docker, then run: sudo systemctl restart {host_paths.UNIT}")
        return result.stdout

    def container_image(self, name: str) -> str | None:
        """The image reference the container was created from, or None when there is none."""
        result = self.run("container", "inspect", "--format", "{{.Config.Image}}", name)
        return result.stdout.strip() if result.returncode == 0 else None

    def status(self, name: str) -> str | None:
        """The container's state (running, exited, ...), or None when there is none."""
        result = self.run("container", "inspect", "--format", "{{.State.Status}}", name)
        return result.stdout.strip() if result.returncode == 0 else None

    def last_end(self, name: str) -> tuple[int, str] | None:
        """How (exit code) and when the container ended, or None while it hasn't (or there is none).
        The time names the end: a start that fails can change the code, but not the time."""
        result = self.run("container", "inspect", "--format",
                          "{{.State.Status}} {{.State.ExitCode}} {{.State.FinishedAt}}", name)
        if result.returncode != 0 or not result.stdout.startswith("exited "):
            return None
        _, code, finished = result.stdout.split()
        return int(code), finished

    def exit_code(self, name: str) -> int | None:
        end = self.last_end(name)
        return None if end is None else end[0]

    def health(self, name: str) -> str:
        return self.check("container", "inspect", "--format", "{{.State.Health.Status}}", name).strip()

    def wait_healthy(self, name: str, wait: float = HEALTHY_WAIT, sleep: Callable[[float], None] = time.sleep,
                     clock=time.monotonic) -> None:
        deadline = clock() + wait
        while (status := self.health(name)) != "healthy":
            if (code := self.exit_code(name)) is not None:
                raise ServiceError(f"{name} ended while it was starting (exit code {code}). Read docker logs {name}.")
            if status == "unhealthy" or clock() >= deadline:
                raise ServiceError(f"{name} did not become healthy within {wait:g} s (it is "
                                   f"{status or 'not reporting health'}). Read docker logs {name}; every realm "
                                   f"stays paused until it is.")
            sleep(1)

    def stop(self, name: str) -> None:
        self.check("stop", "--time", str(STOP_SECONDS), name, timeout=STOP_SECONDS + 30)

    def start(self, name: str) -> None:
        self.check("start", name)

    def network_exists(self, name: str) -> bool:
        return self.run("network", "inspect", name).returncode == 0

    def bring_up(self, compose_file) -> None:
        """compose up of the IdP stack, a platform stack like Caddy, then each container healthy."""
        from boxmunge.compose_guard import compose_up_platform
        compose_up_platform(compose_file.parent, [compose_file.name], host_paths.COMPOSE_PROJECT, build=False)
        for name in host_paths.CONTAINERS:
            self.wait_healthy(name)


def systemctl(*args: str) -> int:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=600,
                          check=False).returncode


# ---- ordered stop and start (the restore path uses these too) -----------------------------------

def stop_containers(docker: Docker | None = None) -> None:
    """Front, then admin, then signer, each stopped before the next is asked."""
    docker = docker or Docker()
    for name in host_paths.STOP_ORDER:
        docker.stop(name)


def start_idp_in_order(starts: AdminStarts, *, wait: float = HEALTHY_WAIT,
                       sleep: Callable[[float], None] = time.sleep, clock=time.monotonic) -> None:
    """Signer, then admin, then front, each healthy before the next starts. An admin that ends
    by itself is started again (admin_starts)."""
    def up(name: str) -> None:
        starts.docker.start(name)
        starts.docker.wait_healthy(name, wait, sleep, clock)
    signer, admin, front = host_paths.CONTAINERS
    up(signer)
    starts.through(lambda: up(admin))
    up(front)


def start_admin(docker: Docker) -> None:
    docker.start(host_paths.CONTAINERS[1])
    docker.wait_healthy(host_paths.CONTAINERS[1])


# ---- start ---------------------------------------------------------------------------------------

def _digest_of(reference: str) -> str:
    return reference.rpartition("@")[2] if "@" in reference else reference


def render_compose(paths, image: str, profiles: dict[str, bytes] | None = None) -> str:
    """The compose file for `image`, a digest reference (Verified.reference), naming the
    seccomp `profiles` (this release's unless given; seccomp.install puts them on the host).
    Raises SeccompError (a ValueError) for vendored seccomp profiles it can't use."""
    import json

    from boxmunge.identity.seccomp import role_profiles, security_opts
    root = host_paths.identity_root(paths)
    chosen = role_profiles() if profiles is None else profiles
    template = resources.files("boxmunge.identity").joinpath("compose.yml").read_text(encoding="utf-8")
    opts = {f"{role.upper()}_SECURITY_OPT": json.dumps(values)
            for role, values in security_opts(root, chosen).items()}
    return string.Template(template).substitute(
        IMAGE=image, IDENTITY=str(root),
        RUN=str(host_paths.RUN_ROOT), TOKEN_DIR=str(host_paths.token_dir(paths)), **opts)


def _write_compose(paths, image: str, profiles: dict[str, bytes] | None = None, protect: str | None = None) -> bool:
    """Write compose.yml and the seccomp profiles it names, recording them for the image's digest
    (identity.seccomp_record); True when it changed (or is new). `profiles` are this release's
    unless given: an image put back is given the ones it ran with. `protect` is the digest being
    switched away from, kept in the record (seccomp_record.remember)."""
    from boxmunge.fileutil import atomic_write_bytes
    from boxmunge.identity import seccomp, seccomp_record
    root = host_paths.identity_root(paths)
    profiles = seccomp.role_profiles() if profiles is None else profiles
    path, text = host_paths.compose_file(paths), render_compose(paths, image, profiles).encode()
    seccomp.install(root, profiles)
    seccomp_record.remember(paths, _digest_of(image), profiles, protect)
    try:
        if path.read_bytes() == text:   # root's 0600 file in root's 0711 identity/
            return False
    except FileNotFoundError:
        pass
    atomic_write_bytes(path, text, 0o600, (os.geteuid(), os.getegid()), refuse_link=True)
    return True


def _up(paths, image: str, docker: Docker, *, exists: bool, profiles: dict[str, bytes] | None = None,
        protect: str | None = None) -> AdminStarts:
    """compose up on `image`. Compose leaves a running container running, so
    whatever runs is stopped first, in order, when the definition changed
    (Compose would recreate signer and admin while front still runs) or when
    only some of the three run (one started outside the unit, say): the unit
    starts all three, signer first. `profiles` and `protect` as for _write_compose. Returns
    the count of admin's starts, for the wait for its start-up work."""
    changed = _write_compose(paths, image, profiles, protect)
    if exists:
        states = {name: docker.status(name) for name in host_paths.STOP_ORDER}
        running = [name for name, state in states.items() if state == "running"]
        if running and (changed or len(running) < len(states)):
            for name in running:
                docker.stop(name)
    starts = AdminStarts(docker, paths)
    starts.through(lambda: docker.bring_up(host_paths.compose_file(paths)))
    return starts


def _release() -> str:
    from boxmunge.version import get_release_semver
    return get_release_semver()


def _prepare_host(paths) -> None:
    from boxmunge.identity.host_setup import Mapped, ensure_token, prepare_dirs
    from boxmunge.userns.offset import required_offset
    mapped = Mapped(required_offset(paths))
    prepare_dirs(paths, mapped)
    ensure_token(paths, mapped)


def _admin():
    from boxmunge.commands.identity_ensure import admin_client
    return admin_client("operator:supervisor")


def _backups(paths):
    from boxmunge.identity.backup import Backups
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.offbox import from_config
    from boxmunge.identity.offbox_seal import Sealer
    return Backups(paths, _admin(), Store(paths, AgeCipher(paths)),
                   from_config(paths), Sealer(paths))


def start(paths, *, docker: Docker | None = None, progress: Callable[[str], None] = print,
          backups_factory=_backups, prepare_host=_prepare_host) -> list[str]:
    """Bring the service up on the pinned image; an image switch when it runs another.
    Returns the per-realm lines of a switch ([] otherwise). Raises ServiceError or ImageRefused.
    Holds the maintenance lock throughout (a switch stops the containers itself), refuses
    while a failed restore left the service stopped, and records a switch that could not
    bring the old image back (identity.maintenance)."""
    from boxmunge.identity import maintenance
    from boxmunge.identity.image_switch import SwitchFailed
    with maintenance.held(paths):
        stopped = maintenance.left_stopped(paths)
        if stopped is not None and stopped["by"] == "restore":
            raise ServiceError(f"{stopped['why']} Fix: {stopped['fix']}")
        try:
            lines = _start(paths, docker or Docker(), progress, backups_factory, prepare_host)
        except SwitchFailed as failed:
            if not failed.old_runs:
                maintenance.mark_left_stopped(paths, "switch", str(failed),
                                              f"Read journalctl -u {host_paths.UNIT}, fix what it names, then "
                                              f"run sudo systemctl restart {host_paths.UNIT} (needs root)")
            raise
        maintenance.clear_left_stopped(paths, "switch")
        return lines


def _start(paths, docker: Docker, progress, backups_factory, prepare_host) -> list[str]:
    from boxmunge.identity import image_switch, seccomp_record, switch_back
    release = _release()
    verified = ensure_image(paths, box_pin(), release)
    if not docker.network_exists(INGRESS):
        raise ServiceError(f"The {INGRESS} network does not exist, so front would have no way to Caddy. Start "
                           f"Caddy (it creates the network): sudo boxmunge-server upgrade --apply, then retry.")
    prepare_host(paths)
    running = docker.container_image(host_paths.CONTAINERS[1])
    if running is None or _digest_of(running) == verified.digest:
        start_up_done(_admin(), progress, _up(paths, verified.reference, docker, exists=running is not None),
                       "The service runs, and each realm is served once it is done.")
        return []
    from_digest = _digest_of(running)
    backups = backups_factory(paths)
    back = switch_back.plan(backups, from_digest, verified.digest, release, lambda: _realm_ids(paths),
                            lambda: _start_running_image(AdminStarts(docker, paths), backups.idp))
    if back is None:
        snapshots = _forward_snapshots(paths, docker, backups, from_digest, progress)
        schemas = switch_back.read_schemas(backups)
    else:
        snapshots, schemas = lambda: back.snapshots(progress), back.schemas
    new = []        # the count of the new image's admin starts, once it was brought up
    try:
        image_switch.switch(backups, from_digest, verified.digest, release=release, schemas=schemas,
                            stop=lambda: stop_containers(docker),
                            start=lambda: new.append(_up(paths, verified.reference, docker, exists=False,
                                                         protect=from_digest)),
                            fallback=lambda: _up(paths, running, docker, exists=False,
                                                 profiles=seccomp_record.recall(paths, from_digest), protect=from_digest),
                            started=lambda: start_up_done(backups.idp, progress, new[-1]),
                            snapshots=snapshots, kept=back.kept if back else None, progress=progress)
    except image_switch.SwitchFailed as failed:
        if failed.old_runs:
            # A realm the new image migrated before it failed is store_too_new on the old one: alert it.
            start_up_done(backups.idp, progress, AdminStarts(docker, paths), "The old image runs; health reports each realm once it is done.")
            lines, alerts = image_switch.realm_lines(backups.idp.call("health", {}))
            image_switch.alert(paths, alerts)
            for line in lines:
                progress(line)
        raise
    lines, alerts = image_switch.realm_lines(backups.idp.call("health", {}))
    image_switch.alert(paths, alerts)
    return lines


def _start_running_image(starts: AdminStarts, idp, realm_wait: float = idp_starting.REALM_WAIT) -> None:
    """The image that runs now, healthy and done with its start-up work, so it can be asked for snapshots."""
    start_idp_in_order(starts)
    idp_starting.wait_until_started(idp, realm_wait=realm_wait, revive=starts.again)


def start_up_done(idp, progress, starts: AdminStarts, later: str = "The new image runs, and the switch is recorded as finished once "
                                                                    "it is done.") -> bool:
    """Whether the image just started finished its start-up work in time; False, after saying
    so, when it is still at it. Raises StartUpStopped when it stopped answering, and
    ServiceError when admin ended as often as it may."""
    try:
        idp_starting.wait_until_started(idp, revive=starts.again)
    except idp_starting.StillStarting as exc:
        progress(f"{exc.message} {later} {idp_starting.LOOK}")
        return False
    return True


def _forward_snapshots(paths, docker: Docker, backups, from_digest: str, progress):
    """None (the running image serves the snapshots), or what stands in for them when it isn't healthy.
    A realm still `starting` by itself after the wait stops pre_upgrade, which names it."""
    try:
        _start_running_image(AdminStarts(docker, paths), backups.idp, realm_wait=idp_starting.START_UP_WAIT)
    except idp_starting.StillStarting as exc:
        raise ServiceError(f"{exc.message} It can't be snapshotted yet, so nothing was switched and it goes on "
                           f"running. {idp_starting.LOOK} Then run: sudo boxmunge-server upgrade --apply") from exc
    except (ServiceError, idp_starting.StartUpStopped) as exc:
        progress(f"The running identity service isn't healthy ({exc}); switching away from it without "
                 f"snapshots through it.")
        return lambda: offline_snapshots(backups, from_digest, _realm_ids(paths), progress)
    return None


def offline_snapshots(backups, running_pin, realm_ids, progress):
    from boxmunge.identity.pre_upgrade import pre_upgrade_offline
    return pre_upgrade_offline(backups, running_pin, realm_ids, progress)


def _realm_ids(paths) -> dict[str, str]:
    """realms.json's realms that aren't retired -> realm_id (the box's own record, no
    service needed). Every one must have a stand-in snapshot, or the switch refuses."""
    from boxmunge.identity import realms
    data = realms.load(paths) or realms.empty()
    return {name: entry["id"] for name, entry in data["realms"].items() if entry["state"] != "retired"}


def prepare(paths) -> str | None:
    """install.sh: pull and check the pinned image on a box running the service,
    so an upgrade stops before its swap when the image can't be had or trusted."""
    if systemctl("is-enabled", "--quiet", host_paths.UNIT) != 0:
        return None
    verified = ensure_image(paths, box_pin(), _release())
    return f"Identity service image {verified.version} ({verified.digest[:19]}…) is ready."


# ---- the start hook and the stop ------------------------------------------------------------------

def _enable_timers() -> None:
    if systemctl("enable", "--now", *IDENTITY_TIMERS) != 0:
        raise ServiceError(f"The identity timers could not be enabled. Read journalctl -u {JOURNAL_UNIT}, fix "
                           f"what it names, then deploy again.")


def ensure_running(paths, *, wait: float = START_WAIT, sleep: Callable[[float], None] = time.sleep,
                   clock=time.monotonic) -> list[str]:
    """Started by the first identity ensure, before it talks to the admin socket.
    Returns the deploy's lines ([] when it already runs). Raises ServiceError.

    The root helper must finish inside the deploy's timeout, so the start is
    queued (--no-block) and waited for here, at most `wait` seconds: a first
    pull can take longer, and then the deploy is told to run again rather
    than being cut off."""
    if systemctl("is-active", "--quiet", host_paths.UNIT) == 0:
        _enable_timers()    # idempotent: a retried deploy, or a box whose service predates them
        return []
    first = systemctl("is-enabled", "--quiet", host_paths.UNIT) != 0
    if systemctl("enable", "--now", "--no-block", host_paths.UNIT) != 0:
        raise ServiceError(f"The identity service could not be enabled. Read journalctl -u {host_paths.UNIT}, "
                           f"fix what it names, then deploy again.")
    deadline = clock() + wait
    while systemctl("is-active", "--quiet", host_paths.UNIT) != 0:
        if systemctl("is-failed", "--quiet", host_paths.UNIT) == 0:
            raise ServiceError(f"The identity service did not start. Read journalctl -u {host_paths.UNIT}, fix "
                               f"what it names, then deploy again.")
        if clock() >= deadline:
            raise ServiceError(f"The identity service is still starting (its first start fetches and checks its "
                               f"image). Deploy again in a minute; journalctl -u {host_paths.UNIT} shows progress.")
        sleep(1)
    _enable_timers()
    return [STARTED_FIRST if first else "Started the identity service again (it was stopped)."]


def ensure_probed(paths, *, deadline: float, sleep: Callable[[float], None] = time.sleep,
                  clock=time.monotonic) -> list[str]:
    """After ensure_running, before the identity ensure changes anything: no
    identity deploy goes ahead until the gate probe passed on the Caddy that
    runs (gate_probe.deploy_blocked). When no result stands for that Caddy
    (the first identity deploy, or Caddy moved without a probe), the probe
    runs now, as its own unit (a throwaway Caddy; the helper's alarm must not
    cut it off), and is waited for until `deadline` (clock time). Its unit
    runs only while the identity service is enabled, hence after
    ensure_running. A recorded failure is not run again: it names its fix.
    Returns the deploy's lines; raises ServiceError when deploys stay stopped."""
    from boxmunge.identity import gate_probe
    blocked = gate_probe.deploy_blocked(paths)
    if blocked is None:
        return []
    if not gate_probe.probe_due(paths):
        raise ServiceError(blocked)
    systemctl("reset-failed", PROBE_UNIT)      # an earlier run's failure must not read as this one's
    if systemctl("start", "--no-block", PROBE_UNIT) != 0:
        raise ServiceError(f"The gate probe could not be started, so identity deploys stay stopped. Read "
                           f"journalctl -u {PROBE_UNIT}, fix what it names, then deploy again.")
    while gate_probe.probe_due(paths):
        if systemctl("is-failed", "--quiet", PROBE_UNIT) == 0:
            raise ServiceError(_probe_incomplete(paths))
        if clock() >= deadline:
            raise ServiceError(f"The gate probe is still checking the Caddy that runs (identity deploys wait "
                               f"for it once per Caddy version). Deploy again in a minute; journalctl -u "
                               f"{PROBE_UNIT} shows progress.")
        sleep(1)
    blocked = gate_probe.deploy_blocked(paths)
    if blocked is not None:
        raise ServiceError(blocked)
    return ["Gate probe passed on the Caddy that runs."]


def _probe_incomplete(paths) -> str:
    """Why the probe's unit ended with no result, and what to do: a realm that waits for its restore
    leaves the live checks incomplete; anything else is in the unit's journal."""
    from boxmunge.identity.gate_probe import probe_command
    from boxmunge.identity.gate_probe_cmd import waiting_restores
    from boxmunge.state import StateError
    journal = f"Read journalctl -u {PROBE_UNIT}, fix what it names, then deploy again."
    try:
        waiting = waiting_restores(paths)
    except StateError as e:
        return f"The gate probe could not run, so identity deploys stay stopped: {e}. {journal}"
    if waiting.restores:
        return (f"The gate probe can't be completed: {waiting.why()}, so identity deploys stay stopped. Finish the "
                f"restore (boxmunge health names the command), run {probe_command(paths)}, then deploy again.")
    return f"The gate probe could not run, so identity deploys stay stopped. {journal}"


def stop_after_last_retire(paths) -> list[str]:
    """When no realm on the box is left unretired: ship the journals once more and stop the service."""
    from boxmunge.identity import realms
    data = realms.load(paths)
    if data is not None and any(e["state"] != "retired" for e in data["realms"].values()):
        return []
    lines = []
    if systemctl("start", JOURNAL_UNIT) != 0:
        lines.append(f"WARNING: the last journal copy before the stop did not finish; journalctl -u "
                     f"{JOURNAL_UNIT} says why. The journals stay on this box under identity/journal.")
    if systemctl("disable", "--now", host_paths.UNIT) != 0:
        raise ServiceError(f"The identity service did not stop. Read journalctl -u {host_paths.UNIT}, then "
                           f"run: sudo systemctl disable --now {host_paths.UNIT}")
    if systemctl("disable", "--now", *IDENTITY_TIMERS) != 0:
        raise ServiceError(f"The identity timers did not stop. Run: sudo systemctl disable --now "
                           f"{' '.join(IDENTITY_TIMERS)}")
    lines.append("Stopped the identity service: no realm is left on this box. It starts again with the next "
                 "project that uses identity.")
    return lines


def pinned(paths) -> Verified | None:
    """This release's pinned image as checked on this box (digest and version), or None
    before it was checked: what P6's health compares the running service against.
    Raises ImageRefused when the release's pin or the box's record can't be read
    (a caller reports that as an error naming the fix, never as "no pin")."""
    return verified_for(paths, box_pin().digest)


def service_state(paths, docker: Docker | None = None) -> dict:
    """For `identity status`: enabled, active, and the digest each container runs."""
    docker = docker or Docker()
    pin = pinned(paths)
    return {"enabled": systemctl("is-enabled", "--quiet", host_paths.UNIT) == 0,
            "active": systemctl("is-active", "--quiet", host_paths.UNIT) == 0,
            "pinned": None if pin is None else {"digest": pin.digest, "version": pin.version},
            "containers": {name: docker.container_image(name) for name in host_paths.CONTAINERS}}


def main(argv: list[str] | None = None) -> int:
    from boxmunge.paths import BoxPaths
    from boxmunge.state import StateError
    args = sys.argv[1:] if argv is None else argv
    if args not in (["start"], ["prepare"]):
        print("usage: python -m boxmunge.identity.service start|prepare", file=sys.stderr)
        return 64
    if os.geteuid() != 0:
        print(f"ERROR: the identity service lifecycle runs as root ({host_paths.UNIT}).", file=sys.stderr)
        return 1
    paths = BoxPaths()
    try:
        out = start(paths) if args == ["start"] else [line for line in [prepare(paths)] if line]
    except start_errors() + (StateError,) as exc:
        from boxmunge.log import log_error
        log_error("identity", str(exc), paths)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for line in out:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
