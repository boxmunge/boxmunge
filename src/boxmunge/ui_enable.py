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
from boxmunge.state import StateError
from boxmunge.supply_chain.verify import Identity, VerifyError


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


# Set only when a reviewed, published starter release and its publisher exist.
# An unset pin never falls back to a local image, guessed name or identity.
DASHBOARD_STARTER_PIN: StarterPin | None = None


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


def _existing(paths, pin):
    from boxmunge.supply_chain.refs import parse_image_ref
    if not os.path.lexists(paths.config / "plugins.yml"):
        return None
    for name, entry in PluginStore(paths).entries().items():
        release = entry["release"]
        if (entry["phase"] == "active" and isinstance(release, dict)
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
        print(f"Auth host {host} is already configured; starter {existing['name']} is already "
              f"installed at https://{existing['host']}. No change was made.")
        print("For another one-time enrollment link, run ui enroll over SSH.")
    def starter_state():
        return _step("starter state", "sudo boxmunge-server plugin list --json", lambda: _existing(paths, pin))
    existing = starter_state()
    if config and existing:
        already_enabled(existing)
        return
    def stable_platform():
        _step("upgrade readiness", "upgrade status", lambda: require_stable_platform(paths))
    # Refuse without even creating the upgrade lock, then repeat under the
    # lock so probation cannot start between this check and activation.
    stable_platform()
    with exclusive_lock(paths.upgrade_lock):
        config = _auth_host(paths, host)
        existing = starter_state()
        if config and existing:
            already_enabled(existing)
            return
        stable_platform()
        if config is None:
            from boxmunge.commands.ui_cmd import run
            _step("auth host and keys", f"sudo boxmunge-server ui setup --auth-host {host}",
                  lambda: run(["setup", "--auth-host", host], paths))
        else:
            print(f"Auth host {host} is already configured.")
        from boxmunge.commands.confirm import confirm
        def install():
            return PluginManager(paths, DockerPluginBackend(paths)).install(
                pin.image_reference, pin.version, pin.identity(), confirm=confirm)
        record = _step("starter install", _install_command(pin), install)
        print(f"Starter {record['name']} installed at https://{record['host']}.")
        from boxmunge.api.actions import build_registry
        from boxmunge.api.ceremonies import Ceremonies
        from boxmunge.api.plugin_grants import PluginGrants
        from boxmunge.api.principal import Principal
        def enroll():
            service = Ceremonies(paths, host, build_registry(), authorize_resource=PluginGrants(paths).authorize)
            return service.enrollment(Principal.operator("supervisor"), "passkey")
        result = _step("enrollment", "ui enroll", enroll)
        print(f"Open https://{host}/enroll/{result['id']}#token={result['token']}")
        print("This link expires in ten minutes and works once. Keep it private.")
