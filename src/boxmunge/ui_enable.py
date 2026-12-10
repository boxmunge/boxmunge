# SPDX-License-Identifier: Apache-2.0
"""First-run UI orchestration using the existing signed plugin lifecycle."""
from dataclasses import asdict, dataclass
import os
import shlex

from boxmunge import ui_config
from boxmunge.api.result import ActionError
from boxmunge.dns_preflight import check_hosts, problem_lines
from boxmunge.fileutil import exclusive_lock
from boxmunge.plugin_backend import DockerPluginBackend
from boxmunge.plugin_lifecycle import PluginManager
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
    # The exact signer of this version's image. The stable publisher_subject
    # is what the installer stores, so the pin survives upgrades; the image
    # itself must be signed by this release's own run, so an older genuine
    # starter retagged as this version is refused.
    release_subject: str | None = None

    def identity(self):
        return Identity(self.publisher_issuer, self.publisher_subject,
                        self.image_reference, self.publisher_repository)

    def release_identity(self):
        if self.release_subject is None:
            raise StateError("The starter pin has no exact release signer; refusing to install.")
        return Identity(self.publisher_issuer, self.release_subject,
                        self.image_reference, self.publisher_repository)


# Any release tag's release.yml run: the same pin as the upgrade shim's
# COSIGN_CERT_IDENTITY_REGEXP. It stays the same across releases, so the
# installed starter's publisher pin survives a platform upgrade; the version
# (the running release) selects the image that is installed.
STARTER_RELEASE_PREFIX = r"^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v"
STARTER_SUBJECT_REGEXP = STARTER_RELEASE_PREFIX + r"[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$"


def _starter_pin() -> StarterPin | None:
    try:
        version = get_release_semver()
    except ReleaseVersionError:
        return None
    if version == FALLBACK_VERSION:
        return None
    # A release version is digits, dots and -rc.N only: escaping dots is enough.
    return StarterPin("ghcr.io/boxmunge/dashboard-starter", version,
                      "https://token.actions.githubusercontent.com",
                      STARTER_SUBJECT_REGEXP, "boxmunge/boxmunge",
                      STARTER_RELEASE_PREFIX + version.replace(".", r"\.") + "$")


DASHBOARD_STARTER_PIN = _starter_pin()


def _auth_host(paths, host):
    if not os.path.lexists(paths.config / "ui.json"):
        return None
    config = _step("auth host", "sudo boxmunge-server ui setup --auth-host " + host,
                   lambda: ui_config.read(paths))
    if config["auth_host"] != host:
        raise StateError(f"UI enable stopped at auth host: {config['auth_host']} is already configured. "
                         f"No change was made. Inspect `ui passkeys list`, then use "
                         f"`sudo boxmunge-server ui auth-host set {host}` to change it explicitly.")
    return config


def _dns(paths, host):
    report = check_hosts(paths, [host])
    if report.ready and report.box and report.hosts and all(
            not check.skipped and not check.proxied for check in report.hosts):
        return
    records = "; ".join(f"{host} {'AAAA' if ':' in address else 'A'} {address}"
                        for address in report.box)
    remedy = (f"Create DNS records: {records}; remove A/AAAA records pointing elsewhere. "
              if records else "Inspect this box's public addresses and create matching A/AAAA records. ")
    problems = problem_lines(report) + [f"{check.host}: {check.skipped or 'address match was skipped'}"
                                        for check in report.hosts if check.skipped or check.proxied]
    raise StateError("UI enable stopped at DNS: " + "; ".join(problems or ["DNS could not be checked"]) + ". "
                     + remedy + f"Then retry `sudo boxmunge-server ui enable {host}`.")


def _step(name, command, call):
    try:
        return call()
    except (ValueError, OSError, StateError, ActionError, VerifyError) as exc:
        raise StateError(f"UI enable stopped at {name}: {exc}. Finish by hand: `{command}`.") from exc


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
        raise StateError(f"UI enable stopped at starter registry: {exc}. No change was made. "
                         + remedy[0].upper() + remedy[1:] + ", then run ui enable again.") from exc


class _ReleaseSignedBackend:
    """Installs with the stable publisher pin stored, but verifies the image
    against this release's exact signer."""

    def __init__(self, backend, pin):
        self._backend, self._pin = backend, pin

    def artifact(self, source, version, publisher):
        pin = self._pin
        if (source, version, publisher) != (pin.image_reference, pin.version, pin.identity()):
            raise StateError("Starter install was asked for another image or publisher than its pin.")
        return self._backend.artifact(source, version, pin.release_identity())

    def __getattr__(self, name):
        return getattr(self._backend, name)


def _existing(paths, pin):
    from boxmunge.supply_chain.refs import parse_image_ref
    if not os.path.lexists(paths.config / "plugins.yml"):
        return None
    for name, entry in PluginStore(paths).entries().items():
        release = entry["release"]
        # A failed entry is the starter too: retrying it is an update, not a first install.
        if (entry["phase"] in ("active", "failed") and isinstance(release, dict)
                and release.get("publisher") == asdict(pin.identity())
                and parse_image_ref(release.get("image", "")).repository == pin.image_reference):
            return {"name": name, **entry}
    return None


def enable(paths, host):
    ui_config.validate_host(host)
    if os.geteuid() != 0:
        raise StateError("UI enable needs the supervisor account. Run sudo boxmunge-server ui enable " + host)
    # Everything before the pin check is read-only: even lock/audit files must
    # stay absent when this release has no published starter.
    config = _auth_host(paths, host)
    _dns(paths, host)
    pin = DASHBOARD_STARTER_PIN
    if pin is None:
        raise StateError("no published dashboard-starter is pinned for this release. No change was made. "
                         "Install a reviewed signed plugin by hand: "
                         "`sudo boxmunge-server plugin install REVIEWED_REPOSITORY "
                         "--version REVIEWED_VERSION --publisher-issuer REVIEWED_ISSUER "
                         "--publisher-subject '^REVIEWED_SUBJECT$'"
                         + (f" --auth-host {host}" if config is None else "")
                         + "`, then run `ui enroll`.")
    def already_enabled(existing):
        print(f"Auth host {host} is already configured; starter {existing['name']} {pin.version} is already "
              f"installed at https://{existing['host']}. No change was made.")
        print("For another one-time enrollment link, run ui enroll over SSH.")
    def starter_state():
        return _step("starter state", "sudo boxmunge-server plugin list --json", lambda: _existing(paths, pin))
    def current(existing):
        # A starter from an earlier release is reinstalled at this release's version.
        return (existing and existing["phase"] == "active"
                and existing["release"].get("version") == pin.version)
    existing = starter_state()
    if config and current(existing):
        already_enabled(existing)
        return
    _registry(pin)
    def stable_platform():
        _step("upgrade readiness", "upgrade status", lambda: require_stable_platform(paths))
    # Refuse without even creating the upgrade lock, then repeat under the
    # lock so probation cannot start between this check and activation.
    stable_platform()
    with exclusive_lock(paths.upgrade_lock):
        config = _auth_host(paths, host)
        existing = starter_state()
        if config and current(existing):
            already_enabled(existing)
            return
        stable_platform()
        if config is None:
            from boxmunge.commands.ui_cmd import setup_locked
            _step("auth host and keys", f"sudo boxmunge-server ui setup --auth-host {host}",
                  lambda: setup_locked(paths, host))
        else:
            print(f"Auth host {host} is already configured.")
        from boxmunge.commands.confirm import confirm
        def install():
            backend = _ReleaseSignedBackend(DockerPluginBackend(paths), pin)
            return PluginManager(paths, backend).install(
                pin.image_reference, pin.version, pin.identity(), confirm=confirm)
        record = _step("starter install", _install_command(pin), install)
        if config and existing:
            # Passkeys enrolled for this auth host still work: no new link.
            previous = existing["release"].get("version")
            change = (f"updated from {previous} to {pin.version}" if previous != pin.version
                      else f"reinstalled at {pin.version}")
            print(f"Starter {record['name']} {change} at https://{record['host']}.")
            print("If no passkey is enrolled yet, or for another one-time enrollment link, "
                  "run ui enroll over SSH.")
            return
        print(f"Starter {record['name']} installed at https://{record['host']}.")
        from boxmunge.commands.ui_cmd import run
        _step("enrollment", "ui enroll", lambda: run(["enroll"], paths))
