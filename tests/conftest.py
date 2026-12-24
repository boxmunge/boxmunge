"""Shared test fixtures for boxmunge tests."""

import logging
import os

import pytest
from pathlib import Path

from boxmunge.paths import BoxPaths

# Provides the `system_container` fixture (a fake boxmunge-system container),
# refuses real docker spawns outside the integration tier, adds CI's
# `--shard K/N` (tests/shard.py) and spreads the long tests through a run
# (tests/spread_long.py), provides `lock_attempts` (tests/conftest_locks.py), and
# stands in for root's backup signer (tests/fake_signer.py).
pytest_plugins = ["tests.fake_system_container", "tests.real_docker_guard", "tests.fake_root",
                  "tests.shard", "tests.guards", "tests.spread_long", "tests.conftest_locks",
                  "tests.fake_signer"]


@pytest.fixture(autouse=True)
def _never_reach_production_version_check(monkeypatch):
    """Point every version-check/report call at a closed local port.

    The shell-shim tests run the real report_failure from the developer's or
    CI's python, which would otherwise POST bogus failure reports to the
    production service. They inherit this variable from the test process.
    """
    monkeypatch.setenv("BOXMUNGE_VERSION_CHECK_URL", "http://127.0.0.1:9")


@pytest.fixture(autouse=True)
def _reset_boxmunge_logger():
    """Reset the cached "boxmunge" logger between tests.

    `boxmunge.log.get_logger` caches its logger (and its rotating file
    handler) in a module global and sets propagate=False. A test that logs
    through a handler rooted at its own tmp_path leaves that handler attached
    after the tmp_path is torn down; a later test that logs on the "boxmunge"
    logger then writes to a dead stream (a "Logging error"), and because
    propagate stays False, caplog captures nothing.

    On teardown we detach the factory-owned handlers, restore propagation,
    and drop the module cache so the next test starts from a pristine logger.
    `get_logger` now leaves foreign handlers (a test's own capture handler)
    in place, so a cold rebuild no longer wipes them.
    """
    yield
    import boxmunge.log as _log

    logger = logging.getLogger("boxmunge")
    for handler in list(logger.handlers):
        if isinstance(handler, logging.StreamHandler):
            logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:  # noqa: BLE001 — best-effort teardown
                pass
    logger.propagate = True
    _log._logger = None


@pytest.fixture(autouse=True)
def _no_writable_diagnostic_sleep(monkeypatch):
    """Skip the 8s post-deploy diagnostic sleep in unit tests.

    Tests that explicitly pass `sleep_fn=...` to
    `run_post_deploy_diagnostics` get their own injection; everything
    else (including the deploy-command integration tests) takes the
    no-op path via this module-level indirection.
    """
    monkeypatch.setattr(
        "boxmunge.writable_diagnostics._sleep_fn",
        lambda _: None,
    )


@pytest.fixture(autouse=True)
def _no_ready_wait_without_docker(request, monkeypatch):
    """Outside the integration tier a smoke after a start finds no containers
    to wait for, so it runs once at once and Docker is never asked
    (tests/test_smoke_ready.py passes its own containers)."""
    if request.node.get_closest_marker("integration") is None:
        monkeypatch.setattr("boxmunge.smoke_ready.read_containers", lambda project: [])


@pytest.fixture(autouse=True)
def _enrolment_without_root(monkeypatch):
    """Registering and deleting a project ask a root helper to enrol it and to end
    its access: no test runs sudo.
    tests/test_access_enrolment.py runs the helper's own functions in-process."""
    for name in ("enrol", "end"):
        monkeypatch.setattr(f"boxmunge.consent_snapshot_client.{name}", lambda paths, project: True)


@pytest.fixture(autouse=True)
def _autofix_probe_without_docker(request, monkeypatch):
    """Outside the integration tier the scan's urgent-autofix probe (a
    `docker run` in the image) finds the image not patchable. So every test
    with a fixable known-exploited finding (or paranoid's, or strict's
    overdue fix) takes the not-patchable path: nothing is queued, today's
    disposition stands, and its alerts carry the "Autofix cannot help" note.
    The autofix tests stub a patchable probe, and
    test_autofix_urgent.test_the_real_probe_decides_queueing runs the real
    probe over faked docker calls."""
    if request.node.get_closest_marker("integration"):
        return
    from boxmunge.cve.autofix_build import NotPatchable
    monkeypatch.setattr("boxmunge.commands.autofix_urgent_scan.probe",
                        lambda ref: NotPatchable("unit tier: the image probe is stubbed"))


@pytest.fixture(autouse=True)
def _no_real_nft(request, monkeypatch):
    """Outside the integration tier root's tick finds no nft, iptables-save
    or ip6tables-save (they share nft.PATH; its firewall drop record says
    `source unreadable`): never the host's ruleset."""
    if request.node.get_closest_marker("integration"):
        return
    monkeypatch.setattr("boxmunge.firewall_drops.nft.PATH", "")
    # Root's other records (root_records: systemctl, journalctl) and CrowdSec's database.
    monkeypatch.setattr("boxmunge.root_records.PATH", "")
    monkeypatch.setattr("boxmunge.firewall_drops.detail_sources.DB", Path("/nonexistent/crowdsec.db"))


@pytest.fixture(autouse=True)
def _roomy_disks(request, monkeypatch):
    """Outside the integration tier the disk-space check finds plenty of room
    on one disk, whatever this machine has, and asks no Docker."""
    if request.node.get_closest_marker("integration"):
        return
    monkeypatch.setattr("boxmunge.health_checks.disk_space.docker_root", lambda: "/var/lib/docker")
    monkeypatch.setattr("boxmunge.health_checks.disk_space._usage", lambda path: (1, 100 * 1024**3))


@pytest.fixture(autouse=True)
def _no_old_build_cache(monkeypatch):
    """A nightly container update finds the one-time build cache clean-up
    done; test_old_build_cache.py runs it on a faked docker."""
    monkeypatch.setattr("boxmunge.commands.container_update_cmd.prune_old_build_cache",
                        lambda paths: None)


@pytest.fixture(autouse=True)
def _no_writable_diagnostic_logs(request, monkeypatch):
    """Outside the integration tier the writable diagnostics' default log
    fetch (after a deploy, on a smoke failure) finds no logs, as on a box
    without Docker; tests that need logs pass `log_fetcher=...`."""
    if request.node.get_closest_marker("integration"):
        return
    monkeypatch.setattr("boxmunge.writable_diagnostics._compose_logs",
                        lambda project_dir, service, tail, project: "")


class FakeContainers:
    """Stands in for `docker_containers.project_containers`.

    A project the test gave containers with ``run`` (or emptied with
    ``remove``) has exactly those. Any other project is running as its
    compose file says: one container per `image:` service of the model
    `docker compose config` last resolved for it, and the fake names each
    image by that compose reference, so tests see the refs they declared.
    A build-only service has no container unless a test runs one.

    ``local_image`` stands in for `docker_containers.local_image` the same
    way: a ref set in ``images`` (to a LocalImage, or None for absent) is
    that; any other ref is present when it is the `image:` of a service in
    a resolved model, again named by that reference.
    """

    def __init__(self) -> None:
        self.by_project: dict[str, list] = {}
        self.models: dict[str, dict] = {}
        self.images: dict[str, object] = {}

    def run(self, project: str, service: str, image_id: str, *,
            repo_digests: tuple[str, ...] = (), name: str | None = None,
            running: bool = True, health: str | None = None, oneoff: bool = False,
            exit_code: int | None = None, restart_policy: str = "unless-stopped",
            created_from: str | None = None):
        from boxmunge.docker_containers import ProjectContainer

        existing = self.by_project.setdefault(project, [])
        replica = 1 + sum(1 for c in existing if c.service == service)
        container = ProjectContainer(
            name=name or f"{project}-{service}-{replica}",
            service=service, image_id=image_id, repo_digests=tuple(repo_digests),
            running=running, health=health, oneoff=oneoff,
            # A stopped container failed unless the test says otherwise.
            exit_code=None if running else (1 if exit_code is None else exit_code),
            restart_policy=restart_policy, created_from=created_from,
        )
        existing.append(container)
        return container

    def remove(self, project: str) -> None:
        """The project has no containers at all."""
        self.by_project[project] = []

    @staticmethod
    def _declared_id(ref: str) -> str:
        import hashlib
        return "sha256:" + hashlib.sha256(ref.encode()).hexdigest()

    def _as_declared(self, project: str) -> list:
        from boxmunge.docker_containers import ProjectContainer

        services = (self.models.get(project) or {}).get("services") or {}
        return [
            ProjectContainer(
                name=f"{project}-{svc}-1", service=svc,
                image_id=self._declared_id(spec["image"]),
                repo_digests=(spec["image"],), running=True, health=None, oneoff=False,
                exit_code=None, restart_policy="unless-stopped", created_from=spec["image"],
            )
            for svc, spec in services.items()
            if isinstance(spec, dict) and isinstance(spec.get("image"), str)
        ]

    def inventory(self, project: str | None = None, **_):
        """Stands in for `compose_inventory.running_inventory`: the running,
        non-one-off containers above, of one project or of every one."""
        from boxmunge.compose_inventory import RunningInventory

        projects = [project] if project is not None else sorted({*self.by_project, *self.models})
        found: dict[str, dict[str, tuple[str, ...]]] = {}
        for p in projects:
            for c in self(p):
                if c.running and not c.oneoff:
                    found.setdefault(p, {})[c.service] = tuple(sorted(
                        (*found.get(p, {}).get(c.service, ()), c.name)))
        return RunningInventory(found, {})

    def local_image(self, ref: str):
        from boxmunge.docker_containers import LocalImage

        if ref in self.images:
            return self.images[ref]
        declared = {
            spec.get("image") for model in self.models.values()
            for spec in ((model or {}).get("services") or {}).values()
            if isinstance(spec, dict)
        }
        if ref in declared:
            return LocalImage(image_id=self._declared_id(ref), repo_digests=(ref,))
        return None

    def fleet(self):
        """Stands in for `docker_containers.fleet_containers`: every project's
        containers above, each image's repo digests including the refs
        `images` names it by (as a pull by digest records them)."""
        from dataclasses import replace
        from boxmunge.docker_containers import FleetContainers

        by_project = {}
        for project in sorted({*self.by_project, *self.models}):
            by_project[project] = tuple(
                replace(c, repo_digests=tuple(dict.fromkeys((*c.repo_digests, *(
                    ref for ref, image in self.images.items()
                    if image.image_id == c.image_id and "@" in ref)))))
                for c in self(project))
        return FleetContainers({p: cs for p, cs in by_project.items() if cs}, {})

    def __call__(self, project_name: str) -> list:
        if project_name in self.by_project:
            return list(self.by_project[project_name])
        return self._as_declared(project_name)


@pytest.fixture(autouse=True)
def fake_containers(request, monkeypatch) -> FakeContainers:
    """Keep container discovery and restart-policy holds off the real Docker
    daemon outside the integration tier."""
    # Quarantine and pause hold restart policies through boxmunge.restart_hold;
    # by default the project has no containers to hold.
    monkeypatch.setattr("boxmunge.restart_hold.project_restart_policies",
        lambda *, project_name: {})
    monkeypatch.setattr("boxmunge.restart_hold.set_restart_policy", lambda n, p: None)
    fake = FakeContainers()
    if not request.node.get_closest_marker("integration"):
        monkeypatch.setattr("boxmunge.docker_containers.project_containers", fake)
        monkeypatch.setattr("boxmunge.docker_containers.fleet_containers", fake.fleet)
        monkeypatch.setattr("boxmunge.compose_inventory.running_inventory", fake.inventory)
        monkeypatch.setattr("boxmunge.docker_containers.project_volumes", lambda p: [])
        monkeypatch.setattr("boxmunge.docker_containers.local_image", fake.local_image)
        # The classic image store: a repo digest is a registry's (supply_chain.identity).
        monkeypatch.setattr("boxmunge.supply_chain.identity.store_kind", lambda: "classic")
        # The start guard inspects a project's existing container bind mounts;
        # off the integration tier there are none unless a test says otherwise.
        monkeypatch.setattr("boxmunge.docker_containers.container_bind_sources",
                            lambda project_name: [])
        # ... and the read-write ones its live containers hold (deploy_window).
        monkeypatch.setattr("boxmunge.docker_containers.writable_binds_held",
                            lambda project_name: [])
        # ... and whether a running container's image has gone from the store.
        monkeypatch.setattr("boxmunge.docker_containers.running_without_image",
                            lambda project_name: {})
        # A start's images are all there (the literal model names a build
        # service's image by Compose's default, which no fake image has).
        monkeypatch.setattr("boxmunge.docker_containers.absent_images", lambda images: [])
        monkeypatch.setattr("boxmunge.docker_containers.container_mounts",
                            lambda project_name: [])
        # Who a project's containers run as (deploy's user-change check).
        monkeypatch.setattr("boxmunge.docker_containers.container_users",
                            lambda project_name: {})
        # Whether a data chown snapshot's service has run since (pending_snapshot).
        monkeypatch.setattr("boxmunge.docker_containers.start_states",
                            lambda project_name: {})
    return fake


@pytest.fixture(autouse=True)
def _no_built_image_removal(request, monkeypatch):
    """Overlay generation drops pre-boxmunge.invalid built-image names and
    project-delete removes a project's built images; outside the integration
    tier neither touches the Docker daemon."""
    if request.node.get_closest_marker("integration"):
        return
    monkeypatch.setattr("boxmunge.built_images.untag_old_built_names", lambda project, build_services, image_services: [])
    monkeypatch.setattr("boxmunge.built_images.name_running_builds",
                        lambda compose_project, build_services: [])
    monkeypatch.setattr("boxmunge.commands.project_delete_cmd.remove_built_images",
                        lambda compose_project: [])


@pytest.fixture(autouse=True)
def _no_kev_network(monkeypatch):
    """Prevent any test from hitting the CISA KEV feed over the network.

    refresh_kev() makes a real HTTP request; calling it in tests would cause
    non-deterministic failures (no network in CI, slow on dev machines).
    This autouse fixture stubs it to a no-op fleet-wide and also stubs
    load_kev to return a fresh, empty catalog so tests that don't explicitly
    exercise KEV staleness don't trigger the stale-feed alert path.

    Tests that need to exercise KEV behavior can override by constructing
    a KevCatalog directly and passing it via the kev= parameter, or by
    monkeypatching load_kev after this fixture runs.
    """
    from datetime import datetime, timezone
    from boxmunge.cve.kev import KevCatalog

    _fresh_empty = KevCatalog(
        cve_ids=frozenset(),
        fetched_at=datetime.now(timezone.utc),
        released_at=datetime.now(timezone.utc),
        source="test",
    )

    from boxmunge.cve.kev_refresh import KevRefresh

    monkeypatch.setattr(
        "boxmunge.cve.kev_refresh.refresh_kev",
        lambda paths, **kw: KevRefresh(source=None),
    )
    monkeypatch.setattr(
        "boxmunge.commands.security_kev.refresh_kev",
        lambda paths, **kw: KevRefresh(source=None),
    )
    # The real refresh_kev also refreshes ENISA's list; tests of the CISA
    # refresh have no answer for it (test_kev_enisa.py puts the real one back).
    from boxmunge.cve.kev_http import SourceResult

    monkeypatch.setattr(
        "boxmunge.cve.kev_refresh.refresh_enisa",
        lambda paths, config, now: SourceResult("enisa", "disabled"),
    )
    monkeypatch.setattr(
        "boxmunge.cve.kev_refresh.refresh_vulncheck", lambda paths, config, now: None,
    )
    monkeypatch.setattr(
        "boxmunge.commands.security_kev.load_kev", lambda paths: _fresh_empty,
    )
    monkeypatch.setattr(
        "boxmunge.commands.security_scan_core.load_kev", lambda paths: _fresh_empty,
    )


@pytest.fixture(autouse=True)
def _compose_config_without_docker(request, monkeypatch, fake_containers):
    """Stand in for `docker compose config` outside the integration tier.

    The compose validator and overlay generator read the resolved model
    from `docker.compose_config`, which needs the Docker CLI. Unit tests
    run without Docker, so this returns the literal compose file as JSON:
    no interpolation, no extends/include merging. That exercises every
    rule on the literal shapes; the real resolution is covered by the
    integration-marked tests, which this fixture leaves alone.
    """
    if request.node.get_closest_marker("integration"):
        return
    import json
    import os

    import yaml

    from boxmunge import docker

    def _literal_config(project_dir, compose_files=None, *, project_name,
                        all_profiles=False, project_directory=None, env_file=None):
        docker.check_compose_project_name(project_name)
        path = Path(project_dir) / (compose_files or ["compose.yml"])[0]
        try:
            doc = yaml.safe_load(path.read_text())
        except (OSError, yaml.YAMLError) as e:
            raise docker.DockerError(f"compose config failed: {e}") from e
        services = doc.get("services") if isinstance(doc, dict) else None
        # Like Compose, bring in the services of included files (one level),
        # so the resolver's literal-versus-resolved service check holds, with
        # their env files made absolute from the included file's base.
        includes = doc.get("include") if isinstance(doc, dict) else None
        for ref in includes if isinstance(includes, list) else []:
            inc = path.parent / (ref if isinstance(ref, str) else "")
            if isinstance(ref, str) and inc.is_file() and isinstance(services, dict):
                inc_doc = yaml.safe_load(inc.read_text()) or {}
                for svc in (inc_doc.get("services") or {}).values():
                    if isinstance(svc, dict) and isinstance(svc.get("env_file"), str):
                        svc["env_file"] = os.path.normpath(inc.parent / svc["env_file"])
                services.update(inc_doc.get("services") or {})
        active = doc
        if isinstance(services, dict):
            # Like Compose, leave out services behind a profile.
            active = {**doc, "services": {n: s for n, s in services.items()
                                          if not (isinstance(s, dict) and s.get("profiles"))}}
        if isinstance(doc, dict):
            # The fake runs what `up` starts, whichever model was asked for.
            fake_containers.models[project_name] = active
        return json.dumps(doc if all_profiles else active)

    monkeypatch.setattr(docker, "compose_config", _literal_config)


@pytest.fixture
def tmp_root(tmp_path: Path) -> Path:
    """Create a temporary boxmunge root directory with standard structure."""
    root = tmp_path / "boxmunge"
    for subdir in [
        "bin", "config", "caddy/sites", "projects", "state/health",
        "state/deploy", "templates/project", "docs", "logs",
        "inbox/.tmp", "inbox/.consumed",
    ]:
        (root / subdir).mkdir(parents=True)
    return root


@pytest.fixture
def paths(tmp_root: Path) -> BoxPaths:
    """BoxPaths pointing at a temporary root."""
    return BoxPaths(root=tmp_root)


@pytest.fixture
def owner_session(monkeypatch):
    """The commands under test run in the owner's SSH session. Only a test that
    asks for it has an identity: without one, every session is refused."""
    from boxmunge.access.session import SessionIdentity
    from tests.access_helpers import OWNER, OWNER_KEY

    def resolve(paths, environ, now, *, via="ssh", client=None):
        return SessionIdentity(OWNER, "owner", OWNER_KEY, via, "laptop", client, (), {}, None)
    monkeypatch.setattr("boxmunge.access.caller.resolve_session", resolve)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)


@pytest.fixture
def root_session(owner_session, monkeypatch):
    """The commands under test run as root, on the supervisor's route."""
    from boxmunge.access.session import SessionIdentity
    from tests.access_helpers import OWNER
    root = SessionIdentity(OWNER, "owner", None, "supervisor", "supervisor", None, (), {}, None)
    monkeypatch.setattr("boxmunge.access.caller.supervisor_session", lambda paths: root)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: True)


@pytest.fixture(autouse=True)
def _host_apt_config(monkeypatch, tmp_path_factory):
    """The host's 20auto-upgrades as a box with automatic updates has it, and
    no scheduled reboot: no test reads or depends on the machine's own."""
    conf = tmp_path_factory.mktemp("apt") / "20auto-upgrades"
    conf.write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    monkeypatch.setattr("boxmunge.host_patching.AUTO_UPGRADES_CONF", conf)
    monkeypatch.setattr("boxmunge.host_patching_carry.AUTO_UPGRADES_CONF", conf)


@pytest.fixture(autouse=True)
def _no_container_reprobe_wait(monkeypatch):
    """health re-probes a missing Caddy or system container after 5 s; not in tests."""
    monkeypatch.setattr("boxmunge.commands.health_cmd.REPROBE_DELAY", 0)


@pytest.fixture(autouse=True)
def _unremapped_daemon(request, monkeypatch, tmp_path_factory):
    """Outside the integration tier the box is not remapped: an empty /etc
    and a daemon reporting no userns. tests.userns_helpers.remap_box makes
    one test's box remapped."""
    if request.node.get_closest_marker("integration"):
        return
    from tests.userns_helpers import UNREMAPPED_INFO

    monkeypatch.setattr("boxmunge.userns.offset.ETC", tmp_path_factory.mktemp("etc"))
    monkeypatch.setattr("boxmunge.userns.offset.docker_info", lambda: dict(UNREMAPPED_INFO))


@pytest.fixture(autouse=True)
def _users_decided_without_images(request, monkeypatch):
    """Off the integration tier, deploy, stage and promote build no images:
    the step that builds them and decides users records nothing, so the
    overlay emits no user, as for a project deployed before users were
    decided, and resolves no digests, as for a release that runs no
    registry image; and there are no candidate images to remove. Tests of that
    step are marked `decides_users`."""
    if request.node.get_closest_marker("integration"):
        return
    monkeypatch.setattr("boxmunge.commands.release_config.remove_candidates",
                        lambda project_name: None)
    if request.node.get_closest_marker("decides_users"):
        return
    from boxmunge.commands.deploy_images import ReleasePrep
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    monkeypatch.setattr("boxmunge.commands.deploy_images.prepare_release_users",
                        lambda paths, target, manifest, *, component, pull, render,
                        rollback=False, refetch=frozenset(), recorded=None:
                        ReleasePrep({}, ReleaseDigests({}, {}) if recorded is None
                                    else recorded))


@pytest.fixture(autouse=True, scope="session")
def _deploy_guard_off():
    """Every stage, deploy, promote and rollback runs the deploy guard,
    which scans the release's images with Trivy
    (commands/security_regression_guard). For the whole session, module-
    and session-scoped fixtures included (the userns tier deploys from
    one), it passes every release, and Trivy's version key is a new one on
    each call, so a quarantine gate's test never reads a cached scan
    (cve.scan_cache). Tests marked `deploy_guard` get the real ones back
    (_deploy_guard_on)."""
    from boxmunge.commands import quarantine_gate, security_regression_guard
    real = (security_regression_guard.guard_release, quarantine_gate.trivy_version_key)
    versions = iter(range(1, 1 << 30))
    mp = pytest.MonkeyPatch()
    mp.setattr(security_regression_guard, "guard_release", lambda paths, target, manifest: None)
    mp.setattr(quarantine_gate, "trivy_version_key", lambda **_kw: f"test-db-{next(versions)}")
    yield real
    mp.undo()


@pytest.fixture(autouse=True)
def _deploy_guard_on(request, monkeypatch, _deploy_guard_off):
    """A test marked `deploy_guard` runs the real guard and Trivy version key."""
    if not request.node.get_closest_marker("deploy_guard"):
        return
    from boxmunge.commands import quarantine_gate, security_regression_guard
    guard_release, trivy_version_key = _deploy_guard_off
    monkeypatch.setattr(security_regression_guard, "guard_release", guard_release)
    monkeypatch.setattr(quarantine_gate, "trivy_version_key", trivy_version_key)


@pytest.fixture(scope="session", autouse=True)
def _no_real_dns_or_tls_probe():
    """No test asks the internet's DNS or handshakes with a local port 443:
    the DNS preflight (dns_preflight.check_hosts) finds every host pointing
    at this box, and the certificate probe (cert_probe.probe_host) finds a
    valid certificate. Session-scoped, so module-scoped fixtures that deploy
    (the userns scenario's) are covered too; a test's own monkeypatch still
    wins. The tests of those modules call the real code through their own
    seams (dns_view.DnsLookup.ask, cert_probe.classify)."""
    from boxmunge import cert_probe, dns_preflight

    def ready(paths, hosts, lookup=None, **_):
        return dns_preflight.DnsReport(
            ("203.0.113.10",), "test stub",
            tuple(dns_preflight.HostCheck(h.lower()) for h in hosts))

    def valid(host):
        return cert_probe.CertProbe(host, cert_probe.VALID, "test stub: trusted certificate",
                                    "R11 (Let's Encrypt)", "2027-01-01T00:00:00Z", 90)

    patch = pytest.MonkeyPatch()
    patch.setattr(dns_preflight, "check_hosts", ready)
    patch.setattr(cert_probe, "probe_host", valid)
    yield
    patch.undo()


class FakeTimers:
    """Stands in for userns.daemon_ctl.SystemdTimers where `upgrade --apply`
    restarts the boxmunge timers last: off a box there is no systemd. Each
    restart is recorded in ``events``; set ``fail`` to an exception to raise."""

    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.fail: Exception | None = None

    def __call__(self) -> "FakeTimers":
        return self

    def restart_enabled(self) -> tuple[list[str], list[str]]:
        from boxmunge.health_checks.hardening import BOXMUNGE_TIMERS, JOBS_PATH_UNIT
        if self.fail is not None:
            raise self.fail
        self.events.append("timers restarted")
        return [*BOXMUNGE_TIMERS, JOBS_PATH_UNIT], []


@pytest.fixture(autouse=True)
def fake_timers(monkeypatch) -> FakeTimers:
    """No test restarts the host's systemd timers through `upgrade --apply`.
    The tests of SystemdTimers itself stub daemon_ctl._systemctl."""
    fake = FakeTimers([])
    monkeypatch.setattr("boxmunge.commands.upgrade_cmd.SystemdTimers", fake)
    monkeypatch.setattr("boxmunge.platform_services.restart", lambda paths, **kwargs: None)
    return fake


@pytest.fixture(autouse=True)
def ui_state_test_owner(monkeypatch):
    from boxmunge.api import root_state
    monkeypatch.setattr(root_state, "OWNER", os.getuid())
    monkeypatch.setattr(root_state, "GROUP", os.getgid())
    # Upgrades to 0.13.1+ run the root-only plugin grant migration.
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


@pytest.fixture(autouse=True)
def _project_builds_without_daemon(request, monkeypatch):
    """Existing unit suites stub Docker builds; builder transport has its own tests."""
    if "integration" in request.node.path.parts or request.node.path.stem.startswith("test_project_builder"):
        return
    from contextlib import contextmanager
    from boxmunge import build_local_images, project_builder
    @contextmanager
    def compose(target, **kwargs):
        yield target.command()
    @contextmanager
    def contexts(refs):
        yield None, {ref: "oci-layout:///private-test-image" for ref in refs}
    @contextmanager
    def session(project):
        yield f"boxmunge-{project}"
    monkeypatch.setattr(project_builder, "ensure", lambda project: f"boxmunge-{project}")
    monkeypatch.setattr(project_builder, "session", session)
    monkeypatch.setattr(project_builder, "remove", lambda project: None)
    monkeypatch.setattr(project_builder, "remove_all_workers", lambda: [])
    monkeypatch.setattr(build_local_images, "compose_contexts", compose)
    monkeypatch.setattr(build_local_images, "contexts", contexts)


@pytest.fixture(autouse=True)
def _alert_records_trust_this_uid(monkeypatch):
    """Alert channel records trust root's alone (alert_channels.status);
    tests run unprivileged, so they stand in for root, as test_root_health
    does for root's health record."""
    from boxmunge.alert_channels import status
    monkeypatch.setattr(status, "TRUSTED_UID", os.geteuid())
