# SPDX-License-Identifier: Apache-2.0
"""First-run UI orchestration using the existing signed plugin lifecycle."""
from dataclasses import asdict, dataclass
import os
import shlex
import subprocess

from boxmunge import ui_claim, ui_config
from boxmunge.api.result import ActionError
from boxmunge.dns_preflight import box_uses_local_certs, check_hosts, problem_lines
from boxmunge.lock_file import root_lock
from boxmunge.plugin_backend import DockerPluginBackend
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_access import AUTO_JOIN_ORIGIN, BoxConsent
from boxmunge.plugin_hostname import default_host
from boxmunge.plugin_store import PluginStore, require_stable_platform
from boxmunge.release_version import ReleaseVersionError
from boxmunge.state import StateError
from boxmunge.starter_registry import REACHABLE_HOSTS, RegistryProbeError, probe as probe_starter_registry
from boxmunge.supply_chain.verify import Identity, VerifyError
from boxmunge.version import FALLBACK_VERSION, get_release_semver


@dataclass(frozen=True)
class StarterPin:
    # The existing installer accepts a canonical repository here; version
    # selects its signed release, whose digest is then verified and installed.
    image_reference: str
    version: str
    publisher_issuer: str
    publisher_subject: str
    publisher_repository: str | None = None

    def identity(self):
        return Identity(self.publisher_issuer, self.publisher_subject,
                        self.image_reference, self.publisher_repository)


# Any release tag's release.yml run: the same pin as the upgrade shim's
# COSIGN_CERT_IDENTITY_REGEXP. It stays the same across releases, so the
# installed starter's publisher pin survives a platform upgrade; the version
# (the running release) selects the image, and plugin install verifies it
# against exactly that release's tag (plugin_publisher.for_version).
STARTER_SUBJECT_REGEXP = (r"^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml"
                          r"@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$")


STARTER_REPOSITORY = "ghcr.io/boxmunge/dashboard-starter"
STARTER_ISSUER = "https://token.actions.githubusercontent.com"


def _starter_pin() -> StarterPin | None:
    try:
        version = get_release_semver()
    except ReleaseVersionError:
        return None
    if version == FALLBACK_VERSION:
        return None
    return StarterPin(STARTER_REPOSITORY, version,
                      STARTER_ISSUER,
                      STARTER_SUBJECT_REGEXP, "boxmunge/boxmunge")


DASHBOARD_STARTER_PIN = _starter_pin()


def _auth_host(paths, host):
    if not ui_config.configured(paths):
        return None
    config = _step("auth host", "sudo boxmunge-server ui setup --auth-host " + host,
                   lambda: ui_config.read(paths))
    if config["auth_host"] != host:
        raise StateError(f"UI enable stopped at auth host: {config['auth_host']} is already configured. "
                         f"No change was made. Inspect `ui passkeys list`, then use "
                         f"`sudo boxmunge-server ui auth-host set {host}` to change it explicitly.")
    return config


def _dns(paths, host, *plugin_hosts):
    hosts = list(dict.fromkeys((host, *plugin_hosts)))
    if box_uses_local_certs(paths):
        # As for deploys: Caddy's local CA needs no public DNS.
        print("DNS preflight: not run: this box issues every certificate from Caddy's "
              "local CA (local_certs in the Caddyfile).")
        return
    report = check_hosts(paths, hosts)
    if report.ready and report.box and report.hosts and all(
            not check.skipped and not check.proxied for check in report.hosts):
        return
    records = "; ".join(f"{name} {'AAAA' if ':' in address else 'A'} {address}"
                        for name in hosts for address in report.box)
    remedy = (f"Create DNS records: {records}; remove A/AAAA records pointing elsewhere. "
              if records else "Inspect this box's public addresses and create matching A/AAAA records. ")
    problems = problem_lines(report) + [f"{check.host}: {check.skipped or 'address match was skipped'}"
                                        for check in report.hosts if check.skipped or check.proxied]
    raise StateError("UI enable stopped at DNS: " + "; ".join(map(_clause, problems or ["DNS could not be checked"])) + ". "
                     + remedy + f"Nothing was changed. Then retry `ui enable {host}`.")


def _clause(text):
    """`text` (often an error message, itself a sentence) to embed before a
    full stop of ours, without its own trailing full stops."""
    return str(text).rstrip().rstrip(".")


class Stopped(StateError):
    """UI enable stopped at a named step; the message is complete."""


def _step(name, command, call):
    try:
        return call()
    except Stopped:
        raise
    except (ValueError, OSError, StateError, ActionError, VerifyError) as exc:
        raise Stopped(f"UI enable stopped at {name}: {_clause(exc)}. Finish by hand: `{command}`.") from exc


def _install_command(pin):
    return shlex.join(["sudo", "boxmunge-server", "plugin", "install", pin.image_reference,
                       "--version", pin.version, "--publisher-issuer", pin.publisher_issuer,
                       "--publisher-subject", pin.publisher_subject,
                       *(["--publisher-repository", pin.publisher_repository] if pin.publisher_repository else [])])


STARTER_HOSTS = ("ghcr.io", *REACHABLE_HOSTS)


def _registry(pin):
    try:
        probe_starter_registry(pin.version)
    except RegistryProbeError as exc:
        # No mirror route: the release signature binds the image to its
        # ghcr.io repository, and verification checks that repository.
        remedies = []
        if exc.unavailable:
            remedies.append(f"this release's starter image ({pin.image_reference}:{pin.version}) isn't "
                            "published or public; nothing on this box changes that, so retry later or "
                            "install a reviewed plugin by hand")
        if exc.unreachable:
            remedies.append(f"allow HTTPS from this box to {', '.join(exc.unreachable)}")
        if not remedies:
            remedies.append(f"retry later; the hosts it needs are {', '.join(STARTER_HOSTS)}")
        remedy = "; ".join(remedies)
        raise StateError(f"UI enable stopped at starter registry: {_clause(exc)}. No change was made. "
                         + remedy[0].upper() + remedy[1:] + ", then run ui enable again.") from exc


def existing_starter(paths, pin):
    """The installed starter's registration ({name, **entry}) when its
    publisher pin and image repository are `pin`'s; otherwise None."""
    from boxmunge.supply_chain.refs import parse_image_ref
    if not os.path.lexists(paths.config / "plugins.yml"):
        return None
    for name, entry in PluginStore(paths).entries().items():
        release = entry["release"]
        # A failed or interrupted (installing) entry is the starter too:
        # retrying it is an update, not a first install.
        if (entry["phase"] in ("active", "failed", "installing") and isinstance(release, dict)
                and release.get("publisher") == asdict(pin.identity())
                and parse_image_ref(release.get("image", "")).repository == pin.image_reference):
            return {"name": name, **entry}
    return None


def is_current(existing, pin):
    """Whether the installed starter is active at `pin`'s version. A starter
    from another release is reinstalled at this release's version."""
    return bool(existing and existing["phase"] == "active"
                and existing["release"].get("version") == pin.version)


def install_starter(paths, pin, host, *, auth_host=None, before_changes=None, repair_failed=False):
    """Install, or reinstall, the starter at `pin` through the signed plugin
    lifecycle. Without `auth_host` the configured one is kept; enable and the
    upgrade's starter update (starter_update) both install through here.
    repair_failed: see PluginManager.install."""
    backend = DockerPluginBackend(paths) if auth_host is None else DockerPluginBackend(paths, auth_host=auth_host)
    return PluginManager(paths, backend).install(
        pin.image_reference, pin.version, pin.identity(), host=host, before_changes=before_changes,
        repair_failed=repair_failed)


# Root's narrow entry for deploy (bootstrap/ui-enable.sh): exactly
# `enable HOST [--all-projects]`, `theme install ABS_PATH` or `theme remove ID`.
HELPER = "boxmunge-ui"
ALL_PROJECTS = "--all-projects"
VIEW_TEXT = ("view every project, including projects added later: its status, health and app "
             "data. Only logs and security findings need separate grants.")


def run_helper(paths, label, *args):
    """Run root's fixed helper through deploy's sudo rule with a fixed
    environment; a failure exits with the helper's code."""
    helper = paths.bin / HELPER
    if not os.path.lexists(helper):
        raise StateError(f"This box has no {label} helper yet ({helper}); it is installed by the "
                         "upgrade to this release. Run upgrade, then retry. Nothing was changed.")
    result = subprocess.run(["sudo", "-n", str(helper), *args], stdin=subprocess.DEVNULL, check=False,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if result.returncode:
        raise SystemExit(result.returncode)


def enable_as_deploy(paths, host, *, all_projects=False):
    """Deploy's `ui enable HOST`: root's helper through its fixed sudo rule."""
    ui_config.validate_host(host)
    run_helper(paths, "ui enable", "enable", host, *([ALL_PROJECTS] if all_projects else []))


def view_all(paths, name, host, *, join):
    """With `join` (a first enable, or --all-projects), give the dashboard
    root's "*" observe entry unless it already has a "*" entry; otherwise only
    say how. A rerun never puts back an entry the owner removed."""
    if join and BoxConsent.add_if_absent(paths, "*", name, "observe", AUTO_JOIN_ORIGIN):
        print(f"Dashboard {name} can now {VIEW_TEXT}")
    elif name in BoxConsent.load(paths).entries.get("*", {}):
        print(f"Dashboard {name} keeps its existing access to every project.")
    else:
        print(f"Dashboard {name} sees only the projects that allow it. To let it {VIEW_TEXT} "
              f"Run `ui enable {host} {ALL_PROJECTS}` over SSH.")


def _window(paths, *, first):
    """Open the claim window (ui_claim) on a first enable or after an automatic
    switch-off: (the open window's record or None when claimed, opened now)."""
    doc = ui_claim.read(paths)
    if first or (doc is not None and doc["state"] == ui_claim.OFF):
        return ui_claim.open_window(paths), True
    return (doc if doc is not None and doc["state"] == ui_claim.OPEN else None), False


def _finish(paths, name, host, window, *, join):
    view_all(paths, name, host, join=join)
    doc, opened = window
    if doc is None:
        return
    print(ui_claim.open_text(doc))
    if opened:
        from boxmunge.notify import notify
        notify(paths, "boxmunge: dashboard switched on",
               ui_claim.open_text(doc) + " If nobody signs in, the dashboard switches itself off.",
               component="ui")


def enable(paths, host, *, all_projects=False):
    ui_config.validate_host(host)
    if os.geteuid() != 0:
        # Deploy reaches root's enable only through its fixed sudo helper.
        enable_as_deploy(paths, host, all_projects=all_projects)
        return
    def stable_platform():
        # Nothing to finish by hand: the refusal names how the wait ends.
        try:
            require_stable_platform(paths)
        except (ValueError, OSError, StateError) as exc:
            raise Stopped(f"UI enable stopped at upgrade readiness: {_clause(exc)}. No change was made. "
                          f"Then run `ui enable {host}` again.") from exc
    # Everything before the pin check is read-only: even lock/audit files must
    # stay absent when this release has no published starter. The platform
    # check (remapping committed, no probation) comes first, so an unremapped
    # or soaking box refuses before any network probe.
    stable_platform()
    config = _auth_host(paths, host)
    pin = DASHBOARD_STARTER_PIN
    def starter_state():
        return _step("starter state", "sudo boxmunge-server plugin list --json", lambda: existing_starter(paths, pin))
    existing = starter_state() if pin is not None else None
    # ui enable selects the shipped starter's ui route explicitly; install
    # receives the checked host even if the image's default route changes.
    starter_host = existing['host'] if existing else default_host(paths, 'ui')
    _dns(paths, host, starter_host)
    if pin is None:
        raise StateError("no published dashboard-starter is pinned for this release. No change was made. "
                         "Install a reviewed signed plugin by hand: "
                         "`sudo boxmunge-server plugin install REVIEWED_REPOSITORY "
                         "--version REVIEWED_VERSION --publisher-issuer REVIEWED_ISSUER "
                         "--publisher-subject '^REVIEWED_SUBJECT$' --publisher-repository boxmunge/boxmunge"
                         + (f" --auth-host {host}" if config is None else "")
                         + "`, then run `ui enroll`.")
    def consent_setup():
        _step("plugin access", f"ui enable {host}", lambda: BoxConsent.create_empty(paths))
    def access_hint():
        print("Access comes from box policy and each project's `plugins:` block.")
    def already_enabled(existing):
        if not os.path.lexists(paths.config / "plugin-access.yml"):
            consent_setup()
        print(f"Auth host {host} is already configured; starter {existing['name']} {pin.version} is already "
              f"installed at https://{existing['host']}.")
        print("For another one-time enrollment link, run ui enroll over SSH.")
        access_hint()
        _finish(paths, existing["name"], host, _window(paths, first=False), join=all_projects)
    def current(existing):
        return is_current(existing, pin)
    if config and current(existing):
        already_enabled(existing)
        return
    _registry(pin)
    # Repeat under the lock so probation cannot start between the first check
    # and activation.
    with root_lock(paths, paths.upgrade_lock):
        config = _auth_host(paths, host)
        existing = starter_state()
        if existing and existing['host'] != starter_host:
            starter_host = existing['host']
            _dns(paths, host, starter_host)
        if config and current(existing):
            already_enabled(existing)
            return
        stable_platform()
        opened = []
        def setup():
            from boxmunge.commands.ui_cmd import setup_locked
            consent_setup()
            # A first enable opens the claim window before the starter is
            # registered, so an interrupted install still switches itself off.
            opened.append(_window(paths, first=True))
            _step("auth host and keys", f"sudo boxmunge-server ui setup --auth-host {host}",
                  lambda: setup_locked(paths, host))
        if config is not None:
            print(f"Auth host {host} is already configured.")
        def install():
            return install_starter(paths, pin, starter_host, auth_host=None if config is not None else host,
                                   before_changes=setup if config is None else None)
        record = _step("starter install", _install_command(pin), install)
        window = opened[0] if opened else _window(paths, first=False)
        access_hint()
        if config and existing:
            # Passkeys enrolled for this auth host still work: no new link.
            previous = existing["release"].get("version")
            change = (f"updated from {previous} to {pin.version}" if previous != pin.version
                      else f"reinstalled at {pin.version}")
            print(f"Starter {record['name']} {change} at https://{record['host']}.")
            print("If no passkey is enrolled yet, or for another one-time enrollment link, "
                  "run ui enroll over SSH.")
            _finish(paths, record["name"], host, window, join=all_projects)
            return
        print(f"Starter {record['name']} installed at https://{record['host']}.")
        # Only a first install (no starter registered before) joins by itself.
        _finish(paths, record["name"], host, window, join=all_projects or existing is None)
        from boxmunge.commands.ui_cmd import run
        _step("enrollment", "ui enroll", lambda: run(["enroll"], paths))
