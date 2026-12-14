# SPDX-License-Identifier: Apache-2.0
"""First-run UI orchestration using the existing signed plugin lifecycle."""
from dataclasses import asdict, dataclass
import os
import shlex

from boxmunge import ui_config
from boxmunge.api.result import ActionError
from boxmunge.dns_preflight import box_uses_local_certs, check_hosts, problem_lines
from boxmunge.lock_file import root_lock
from boxmunge.plugin_backend import DockerPluginBackend
from boxmunge.plugin_lifecycle import GrantNotConfirmed, PluginManager
from boxmunge.plugin_grant_map import describe
from boxmunge.plugin_hostname import default_host
from boxmunge.plugin_store import PluginStore, require_stable_platform
from boxmunge.project_registry import load_registered_projects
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


def _starter_pin() -> StarterPin | None:
    try:
        version = get_release_semver()
    except ReleaseVersionError:
        return None
    if version == FALLBACK_VERSION:
        return None
    return StarterPin("ghcr.io/boxmunge/dashboard-starter", version,
                      "https://token.actions.githubusercontent.com",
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
                     + remedy + f"Nothing was changed. Then retry `sudo boxmunge-server ui enable {host}`.")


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


def _existing(paths, pin):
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


def _drop_operate_command(entry, registered):
    command = ["sudo", "boxmunge-server", "plugin", "grants", entry["name"]]
    if entry.get("all") == "operate":
        command += ["--operate", "all"]
        observe = sorted(name for name, tier in entry["grant"].items() if tier == "observe")
        if observe:
            command += ["--observe", ",".join(observe)]
        command += ["--confirm-all-projects"]
    else:
        kept = sorted(name for name, tier in entry["grant"].items() if tier == "operate" and name in registered)
        if kept:
            command += ["--operate", ",".join(kept)]
        if entry.get("all") == "observe":
            command += ["--observe", "all"]
        else:  # keep the grant's own named observe scope; never widen it
            observe = sorted(name for name, tier in entry["grant"].items() if tier == "observe")
            if observe:
                command += ["--observe", ",".join(observe)]
    return shlex.join(command)


def _dangling_notice(paths, entry):
    # Fleet operate already covers future names; named operate adds no access.
    if entry.get("all") == "operate":
        return _drop_operate_command(entry, set())
    targets = {name for name, tier in entry["grant"].items() if tier == "operate"}
    if not targets:
        return
    registered = load_registered_projects(paths)
    command = _drop_operate_command(entry, registered)
    missing = sorted(targets - registered)
    if not missing:
        return command
    names = ", ".join(f"`{name}`" for name in missing)
    absent = "is not a project" if len(missing) == 1 else "are not projects"
    future = ("A project created later with that name" if len(missing) == 1
              else "Projects created later with those names")
    print(f"Plugin {entry['name']} keeps operate on {names}, which {absent} on this box. "
          f"{future} would get operate; to remove it run `{command}`.")
    return command


def _operate_advice(paths, entry):
    try:
        return _dangling_notice(paths, entry)
    except (ValueError, OSError, StateError, ActionError, VerifyError) as exc:
        reason = " ".join(str(exc).split())
        print("Could not check the dashboard's operate grant against the project list: "
              f"{reason}; run `sudo boxmunge-server plugin list` to check it.")


def enable(paths, host):
    ui_config.validate_host(host)
    if os.geteuid() != 0:
        raise StateError("UI enable needs the supervisor account. Run sudo boxmunge-server ui enable " + host)
    def stable_platform():
        _step("upgrade readiness", "upgrade status", lambda: require_stable_platform(paths))
    # Everything before the pin check is read-only: even lock/audit files must
    # stay absent when this release has no published starter. The platform
    # check (remapping committed, no probation) comes first, so an unremapped
    # or soaking box refuses before any network probe.
    stable_platform()
    config = _auth_host(paths, host)
    pin = DASHBOARD_STARTER_PIN
    def starter_state():
        return _step("starter state", "sudo boxmunge-server plugin list --json", lambda: _existing(paths, pin))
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
    def grant_hint(name):
        print("To grant project operations later, run over SSH: "
              f"sudo boxmunge-server plugin grants {name} --operate <project> --observe all "
              "(replace <project> with the chosen project name).")
    def already_enabled(existing):
        _operate_advice(paths, existing)
        print(f"Auth host {host} is already configured; starter {existing['name']} {pin.version} is already "
              f"installed at https://{existing['host']}. No change was made.")
        print("For another one-time enrollment link, run ui enroll over SSH.")
        grant_hint(existing['name'])
    def current(existing):
        # A starter from an earlier release is reinstalled at this release's version.
        return (existing and existing["phase"] == "active"
                and existing["release"].get("version") == pin.version)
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
        def setup():
            # Runs inside install, once the starter's grant is confirmed, so a
            # refusal or a run without a terminal leaves no keys or ui.json.
            from boxmunge.commands.ui_cmd import setup_locked
            _step("auth host and keys", f"sudo boxmunge-server ui setup --auth-host {host}",
                  lambda: setup_locked(paths, host))
        if config is not None:
            print(f"Auth host {host} is already configured.")
        from boxmunge.commands import confirm
        noticed = False
        def ask(_command):
            nonlocal noticed
            # Install calls this with the plugin lifecycle lock held.
            retained = _existing(paths, pin)
            if retained:
                print(f"Keeping the {retained['name']}'s existing grant: {describe(retained)}.")
                command = _operate_advice(paths, retained)
                noticed = True
                remedy = (f"set the grant explicitly with `{command}`" if command else
                          "check the grant with `sudo boxmunge-server plugin list`")
                return confirm.confirm("ui enable", retry=(
                    "ui enable needs a terminal to confirm keeping the retained operate grant; "
                    f"rerun with ssh -t, or {remedy} then rerun ui enable"))
            return confirm.confirm("ui enable", retry="run ui enable again from a terminal (over SSH, use ssh -t)")
        def install():
            backend = DockerPluginBackend(paths) if config is not None else DockerPluginBackend(paths, auth_host=host)
            try:
                return PluginManager(paths, backend).install(
                    pin.image_reference, pin.version, pin.identity(), host=starter_host, confirm=ask,
                    before_changes=setup if config is None else None, preserve_grants=True)
            except GrantNotConfirmed as exc:
                raise Stopped("UI enable stopped at the starter's operate grant: it was not confirmed. "
                              "Nothing was changed.") from exc
        record = _step("starter install", _install_command(pin), install)
        if not noticed:
            _operate_advice(paths, record)
        grant_hint(record['name'])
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
