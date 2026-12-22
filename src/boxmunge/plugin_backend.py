# SPDX-License-Identifier: Apache-2.0
"""Host implementation of plugin lifecycle. Invoked by the supervisor only."""
import grp
import json
import errno
import os
import pwd
import subprocess
import secrets
import time

import yaml

from boxmunge.paths import PLUGIN_PROJECT_STAGE
from boxmunge.fs_nofollow import atomic_write_beneath
from boxmunge.fs_walk import open_dir_path, fchown_deploy, rename_noreplace
from boxmunge.fileutil import durable_unlink
from boxmunge.fs_tree import rmtree_beneath
from boxmunge import plugin_ownership as ownership
from boxmunge import plugin_storage as storage
from boxmunge import plugin_removal
from boxmunge.fileutil import durable_rename_dir, registry_lock
from boxmunge.domain_index import collect, lookup, unreadable_projects
from boxmunge.dns_preflight import box_uses_local_certs, check_hosts, problem_lines
from boxmunge.plugin_artifact import docker, inspect
from boxmunge import gate_health
from boxmunge.plugin_host import exact_mode, gate_runtime, ingress, private_directory, systemctl, write
from boxmunge.plugin_overlay import PLUGIN_SERVICE, generate
from boxmunge.plugin_manifest import image_ref
from boxmunge.plugin_hostname import default_host
from boxmunge.project_registry import register_project_locked, check_new_name, load_registered_projects, read_registry, remove_project
from boxmunge import ui_sites
from boxmunge.ui_config import read
from boxmunge.userns.offset import required_offset
from boxmunge.userns.requirement import existing_plugin_offset


class ImageCheckError(RuntimeError):
    """Docker could not say whether an image is in this box's store."""


API_SOCKET_ROOT = "/run/boxmunge/plugins"


def _socket_owner(path):
    """Owner UID of the socket itself (never a link's target), None if absent."""
    try:
        return os.lstat(path).st_uid
    except FileNotFoundError:
        return None


def container_start_stamp(name):
    from boxmunge.docker_run import run
    result = run(['docker', 'container', 'inspect', name], capture=True)
    doc = json.loads(result.stdout)[0]
    return doc['Id'], doc['State']['StartedAt'], doc['RestartCount']


class DockerPluginBackend:
    artifact = staticmethod(inspect)

    def __init__(self, paths, *, defer_gate_restart=False, existing_only=False, auth_host=None):
        """existing_only: the caller only changes or removes installed plugins,
        which an unremapped box may do (requirement.existing_plugin_offset).
        `auth_host` is for ui enable, which sets it up only after the
        starter's grant is confirmed; otherwise it is read from UI setup."""
        if os.geteuid() != 0:
            raise PermissionError("Plugin installation needs sudo boxmunge-server plugin.")
        self.paths = paths
        self.offset = existing_plugin_offset(paths) if existing_only else required_offset(paths)
        self.auth_host = auth_host if auth_host is not None else read(paths)["auth_host"]
        self._gate_ready = False
        self.defer_gate_restart = defer_gate_restart

    def image_present(self, image):
        """Whether a registry digest or local image ID is in this box's store.

        False only when Docker answers that it has no such image; raises
        ImageCheckError when Docker cannot answer (daemon down, timeout, any
        other error), so a plugin is never called missing on a guess."""
        from boxmunge.bounded_run import run_bounded
        try:
            result = run_bounded(["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=60,
                                 keep=4096, budget=4096, capture_output=True, text=True,
                                 env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
        except subprocess.TimeoutExpired:
            raise ImageCheckError(f"Docker timed out checking the image: docker image inspect {image} "
                                  "took over 60s") from None
        if result.returncode == 0:
            return True
        stderr = (result.stderr or "").strip()
        if "no such image" in stderr.lower():
            return False
        raise ImageCheckError(f"Docker could not check the image: docker image inspect {image} "
                              f"exited {result.returncode}: {stderr or '(no stderr)'}")

    def scan_registry_image(self, name, image):
        """Scan a pulled registry release before it starts."""
        from boxmunge.commands.quarantine_gate import scan_plugin_image
        from boxmunge.plugin_registry_update import local_image
        scan_plugin_image(self.paths, name, local_image(image), registry=True)

    def discard_registry_image(self, image, releases):
        """Remove a refused pull unless any registration's release pins it."""
        from boxmunge.plugin_registry_update import discard_unless_pinned
        discard_unless_pinned(image, releases)

    def default_host(self, block):
        return default_host(self.paths, block["routes"]["host"])

    def preflight(self, host):
        if host == self.auth_host:
            raise ValueError("Plugin and gate need separate hosts. Choose another --host.")
        index = collect(self.paths)
        if unreadable_projects(index):
            raise ValueError("A project domain list cannot be read. Run domains over SSH and fix it before installing a plugin.")
        if lookup(index, host) or lookup(index, self.auth_host):
            raise ValueError("A project already serves this UI or auth host. Choose a separate hostname.")
        if box_uses_local_certs(self.paths):
            # As for deploys: Caddy's local CA needs no public DNS.
            print("DNS preflight: not run: this box issues every certificate from Caddy's "
                  "local CA (local_certs in the Caddyfile).")
            return
        report = check_hosts(self.paths, [host, self.auth_host])
        if not report.ready:
            raise ValueError("Plugin DNS is not ready: " + "; ".join(problem_lines(report)) +
                             ". Create A/AAAA records for these hosts pointing to this box, then retry plugin install.")

    def _runtime(self, name):
        base = self.paths.config / "plugin-runtime"
        private_directory(base)
        directory = base / name
        private_directory(directory)
        return directory

    def _check_project(self, name, *, registered=None):
        paths = self.paths
        if registered is None:
            registered = name in load_registered_projects(paths)
        if os.path.lexists(paths.project_dir(name)):
            try:
                ownership.require(paths, name)
            except FileNotFoundError as exc:
                raise ValueError("This project has no plugin ownership record. Choose another plugin name; its files were left untouched.") from exc
        elif registered:
            raise ValueError("This name belongs to a registered project. Choose another plugin name.")
        else:
            check_new_name(name, paths, plugin=True)

    def check_provision(self, name, entry, manifest):
        self._check_project(name)
        host_uid = self.offset + entry["uid"]
        for lookup_id in (pwd.getpwuid, grp.getgrgid):
            try:
                lookup_id(host_uid)
            except KeyError:
                continue
            raise ValueError("The allocated plugin host UID/GID belongs to an existing account. Inspect plugin list and host identities over SSH.")

    def record_ledger(self, name, entry):
        """Approve the release's pinned image in the plugin's supply-chain
        ledger (supply_chain.plugin_release). Callers run it before they
        register or publish anything, under the project lock: a ledger that
        cannot be written refuses with nothing changed."""
        from boxmunge.supply_chain.plugin_release import record_plugin_release, release_image
        record_plugin_release(self.paths, name, PLUGIN_SERVICE, release_image(entry["release"]))

    def provision(self, name, entry, manifest):
        from boxmunge.supply_chain.plugin_release import check_pin, release_image
        paths = self.paths
        image = release_image(entry["release"])
        check_pin(name, image)  # a bad pin refuses before anything is written
        self.check_provision(name, entry, manifest)
        self._gate_user()
        runtime = self._runtime(name)
        host_uid = self.offset + entry["uid"]
        data_volume = None
        if "data_limit_bytes" in entry:
            storage.ensure(name, entry)
            data_volume = storage.name(name)
        model = generate(name, image_ref(entry["release"]), entry["uid"], host_uid, host=entry["host"], data_volume=data_volume)
        # Keep slow host setup outside this innermost lock. Check ownership
        # again after waiting, then publish and register as one short operation.
        with registry_lock(paths):
            registry = read_registry(paths)
            self._check_project(name, registered=name in registry.names)
            self._publish_project(name, manifest, model, runtime, registry)

    def _publish_project(self, name, manifest, model, runtime, registry):
        paths = self.paths
        parent = open_dir_path(paths.projects, create=True)
        stage, temporary, published = None, None, False
        stage_created, marker_attempted = False, False
        directory = None
        try:
            try:
                directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError:
                private_directory(paths.projects / PLUGIN_PROJECT_STAGE, mode=0o711)
                stage = os.open(PLUGIN_PROJECT_STAGE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                st = os.fstat(stage)
                if st.st_uid != ownership.OWNER or st.st_mode & 0o022:
                    raise ValueError("Plugin project staging needs a supervisor-owned directory without other writers.")
                temporary = ".project-" + secrets.token_hex(16)
                os.mkdir(temporary, 0o755, dir_fd=stage)
                stage_created = True
                directory = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=stage)
                exact_mode(directory, paths.projects / PLUGIN_PROJECT_STAGE / temporary, 0o755)
            if temporary is None:
                ownership.require(paths, name, directory)
            project_manifest = {"schema_version": manifest.get("schema_version", 3), "project": name, "plugin": manifest["plugin"],
                                "services": {PLUGIN_SERVICE: {"port": 8000, "internal": True}}}
            for filename, doc in (("manifest.yml", project_manifest), ("compose.yml", model)):
                atomic_write_beneath(directory, filename, yaml.safe_dump(doc).encode(),
                                     where=paths.project_dir(name), mode=0o644)
            if temporary is not None:
                marker_attempted = True
                ownership.created(paths, name, directory)
                rename_noreplace(stage, temporary, name, dest_dir_fd=parent)
                published = True
                os.fsync(stage)
                os.fsync(parent)
            fchown_deploy(directory, str(paths.project_dir(name)))
        finally:
            if directory is not None:
                os.close(directory)
            if stage is not None:
                try:
                    if stage_created and not published:
                        rmtree_beneath(stage, temporary, paths.projects / PLUGIN_PROJECT_STAGE / temporary)
                        if marker_attempted:
                            try:
                                durable_unlink(ownership.marker(paths, name))
                            except FileNotFoundError:
                                pass
                finally:
                    os.close(stage)
            os.close(parent)
        ownership.require(paths, name)
        write(runtime / "compose.yml", yaml.safe_dump(model))
        if name not in registry.names:
            register_project_locked(name, paths, plugin=True, read=registry)

    def _gate_user(self):
        uid = self.offset + 65530
        try:
            group = grp.getgrnam("boxmunge-gate")
        except KeyError:
            result = subprocess.run(["groupadd", "--gid", str(uid), "boxmunge-gate"], capture_output=True, timeout=15)
            if result.returncode:
                raise ValueError("Cannot create the gate group. Inspect getent group boxmunge-gate over SSH.")
            group = grp.getgrnam("boxmunge-gate")
        try:
            user = pwd.getpwnam("boxmunge-gate")
        except KeyError:
            result = subprocess.run(["useradd", "--system", "--uid", str(uid), "--gid", "boxmunge-gate",
                "--no-create-home", "--shell", "/usr/sbin/nologin", "boxmunge-gate"], capture_output=True, timeout=15)
            if result.returncode:
                raise ValueError("Cannot create the gate user. Inspect getent passwd boxmunge-gate over SSH.")
            user = pwd.getpwnam("boxmunge-gate")
        if user.pw_uid != uid or group.gr_gid != uid or user.pw_gid != uid:
            raise ValueError("boxmunge-gate has the wrong mapped UID/GID. Inspect userns check over SSH before retrying.")

    def activate(self, name, entry, entries):
        runtime = self._runtime(name)
        systemctl("enable", "--now", "boxmunge-apid-worker.socket")
        token = self._refresh_gate(entries)
        systemctl("enable", "--now", "boxmunge-apid-gate.socket")
        systemctl("enable", "--now", f"boxmunge-apid@{self.offset + entry['uid']}.socket")
        self._settle_api_socket(self.offset + entry["uid"])
        self._up(name, runtime)
        ingress(self.paths, self.auth_host, entries, token)
        self.refresh(name, entry)

    def _up(self, name, runtime):
        docker("compose", "-p", name, "-f", str(runtime / "compose.yml"), "up", "-d", "--pull", "never")

    def redeploy(self, name, entry, entries):
        """Only root's fixed runtime template reaches Compose on a swap."""
        ownership.require(self.paths, name)
        runtime = self._runtime(name)
        data_volume = storage.name(name) if "data_limit_bytes" in entry else None
        model = generate(name, image_ref(entry["release"]), entry["uid"], self.offset + entry["uid"],
                         host=entry["host"], data_volume=data_volume)
        write(runtime / "compose.yml", yaml.safe_dump(model))
        self._up(name, runtime)
        self.reroute(entries)
        self.refresh(name, entry)

    def current_image(self, name):
        from boxmunge.docker_containers import project_containers
        containers = [c for c in project_containers(name) if c.service == PLUGIN_SERVICE and not c.oneoff and c.running]
        if len(containers) > 1:
            raise ValueError("Plugin has multiple running UI containers; inspect Docker as root.")
        return containers[0].image_id if containers else None

    def wait_healthy(self, name, image, *, timeout=60):
        from boxmunge.docker_containers import project_containers
        deadline = time.monotonic() + timeout
        stable_since, stamp = None, None
        while True:
            containers = [c for c in project_containers(name) if c.service == PLUGIN_SERVICE and not c.oneoff]
            if len(containers) == 1:
                container = containers[0]
                if container.image_id != image or not container.running or container.health == "unhealthy":
                    raise ValueError("Plugin container failed to start or became unhealthy.")
                if container.health == "healthy":
                    return
                if container.health is None:
                    current = container_start_stamp(container.name)
                    if stable_since is None:
                        stable_since, stamp = time.monotonic(), current
                    elif stamp != current:
                        raise ValueError("Plugin container restarted during its 30 second settle period.")
                    if time.monotonic() - stable_since >= 30:
                        return
            elif stable_since is not None:
                raise ValueError("Plugin container disappeared during its settle period.")
            if time.monotonic() >= deadline:
                raise ValueError("Plugin did not become healthy within 60 seconds.")
            time.sleep(1)

    def _settle_api_socket(self, host_uid):
        """The socket unit hands api.sock to the plugin UID only in its
        ExecStartPost, which an already-running unit never repeats. If the
        owner is wrong, restart the unit (service first) so it runs again,
        then verify; never report a socket that is still wrong as healed."""
        path = f"{API_SOCKET_ROOT}/{host_uid}/api.sock"
        if _socket_owner(path) == host_uid:
            return
        unit = f"boxmunge-apid@{host_uid}"
        systemctl("stop", unit + ".service")
        systemctl("restart", unit + ".socket")
        owner = _socket_owner(path)
        if owner != host_uid:
            raise ValueError(f"The plugin API socket {path} is owned by {'nobody (missing)' if owner is None else f'UID {owner}'}, "
                             f"not UID {host_uid}, even after restarting {unit}.socket. "
                             f"Inspect systemctl status {unit}.socket and journalctl -u {unit}.socket over SSH")

    def _refresh_gate(self, entries):
        token = gate_runtime(self.paths, self.auth_host, entries, self.offset)
        if not self._gate_ready:
            systemctl("enable", "--now", "boxmunge-apid-gate.socket")
            systemctl("try-restart", "boxmunge-apid-gate.service")
            if getattr(self, "defer_gate_restart", False):
                systemctl("enable", "boxmunge-gate.service")
                self._gate_ready = True
                return token
            systemctl("enable", "--now", "boxmunge-gate.service")
            # Reload the trusted host map and new first-party source on install,
            # removal or upgrade. Reuse this one refresh during a fleet heal.
            docker("compose", "-p", "boxmunge-gate", "-f", str(self.paths.root / "gate" / "compose.yml"),
                   "up", "-d", "--build", "--force-recreate")
            gate_health.wait_running(self.paths)
            self._gate_ready = True
        return token

    def withdraw(self, name, entry, entries):
        """After a failed install (`entries` records it as failed): stop its
        container and API socket, and render the gate's host map and Caddy
        routes without it, if the UI routes were ever written: its host then
        keeps an exact site that answers 503 (ui_caddy). Keeps its
        registration, project files, data volume and UID for a retry."""
        runtime = ownership.runtime(self.paths, name)
        if os.path.lexists(runtime / "compose.yml"):
            docker("compose", "-p", name, "-f", str(runtime / "compose.yml"), "down")
        unit = f"boxmunge-apid@{self.offset + entry['uid']}"
        systemctl("disable", "--now", unit + ".socket")
        systemctl("stop", unit + ".service")
        self.reroute(entries)

    def reroute(self, entries):
        """Write the gate's host map and the UI's Caddy sites again for
        `entries` (every registration: routed when installing or active,
        a held 503 site when failed or removing), if they were ever written."""
        if ui_sites.written(self.paths):
            token = gate_runtime(self.paths, self.auth_host, entries, self.offset)
            ingress(self.paths, self.auth_host, entries, token)

    def refresh(self, name, entry):
        systemctl("try-restart", f"boxmunge-apid@{self.offset + entry['uid']}.service")

    def remove(self, name, entry, entries, *, purge=False, before_retire=None):
        runtime = ownership.runtime(self.paths, name)
        project = self.paths.project_dir(name)
        done = plugin_removal.completed(self.paths, name, entry)
        if done:
            if purge and not done['purged'] and 'data_limit_bytes' in entry:
                plugin_removal.purge_data(name, entry)
                plugin_removal.record(self.paths, name, entry, True)
            if purge:
                plugin_removal.purge_runtime(self.paths, name)
            elif os.path.lexists(ownership.marker(self.paths, name)):
                durable_unlink(ownership.marker(self.paths, name))
            return
        try:
            has_project = os.path.lexists(project)
            if has_project:
                ownership.require(self.paths, name)
            elif os.path.lexists(ownership.marker(self.paths, name)):
                ownership.record(self.paths, name)
            # No project directory: nothing to adopt or retire, so a missing
            # record (an install that failed before creating it) blocks nothing.
            # Likewise a Compose file is required only beside a project directory.
            if has_project and not os.path.lexists(runtime / "compose.yml"):
                raise ValueError("The plugin runtime Compose file is missing.")
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"Plugin {name} removal stopped: its ownership record is missing, unreadable or mismatched, or its runtime Compose file is missing. "
                f"The container may still be running; project files at {project} and its registry entry remain. "
                f"The plugin grant is revoked and plugin list keeps the removing entry. "
                f"As supervisor, inspect {runtime}/compose.yml and the project directory, restore the original "
                f"ownership record, runtime Compose file and directory, then retry sudo boxmunge-server plugin remove {name}. "
                f"For an older development install without a record, stop its inspected container with "
                f"sudo docker compose -p {name} -f {runtime}/compose.yml down, then move its project directory "
                f"aside and unregister it before reinstalling. No project directory is adopted automatically."
            ) from exc
        has_compose = os.path.lexists(runtime / "compose.yml")
        if not has_compose:
            from boxmunge import docker_containers
            running = [c.name for c in docker_containers.project_containers(name) if c.running]
            if running:
                raise ValueError(
                    f"Plugin {name} has no runtime Compose file but containers are running: {', '.join(running)}. "
                    f"As root, stop them (docker stop {' '.join(running)}), then retry plugin remove {name}.")
        token = self._refresh_gate(entries)
        ingress(self.paths, self.auth_host, entries, token)
        unit = f"boxmunge-apid@{self.offset + entry['uid']}"
        systemctl("disable", "--now", unit + ".socket")
        systemctl("stop", unit + ".service")
        if has_compose:
            docker("compose", "-p", name, "-f", str(runtime / "compose.yml"), "down")
        if before_retire is not None:
            before_retire()
        if os.path.lexists(project):
            ownership.require(self.paths, name)
            try:
                durable_rename_dir(project, runtime / ("retired-project-" + entry["revision"]))
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                print(f"WARNING: {project} is on another filesystem and was left in place for inspection.")
        if name in load_registered_projects(self.paths):
            remove_project(name, self.paths)
        if purge and "data_limit_bytes" in entry:
            plugin_removal.purge_data(name, entry)
        # Fully removed: its host is free again, so drop its held (503) site.
        ingress(self.paths, self.auth_host, {n: e for n, e in entries.items() if n != name}, token)
        plugin_removal.record(self.paths, name, entry, purge)
        if purge:
            plugin_removal.purge_runtime(self.paths, name)
        elif os.path.lexists(ownership.marker(self.paths, name)):
            durable_unlink(ownership.marker(self.paths, name))
