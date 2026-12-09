# SPDX-License-Identifier: Apache-2.0
"""Host implementation of plugin lifecycle. Invoked by the supervisor only."""
import grp
import os
import pwd
import subprocess

import yaml

from boxmunge.config import load_config
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.fileutil import durable_rename_dir
from boxmunge.domain_index import collect, lookup, unreadable_projects
from boxmunge.dns_preflight import check_hosts, problem_lines
from boxmunge.plugin_artifact import docker, inspect
from boxmunge.plugin_host import gate_runtime, ingress, private_directory, systemctl, write
from boxmunge.plugin_overlay import generate
from boxmunge.project_registry import add_project, check_new_name, load_registered_projects, remove_project
from boxmunge.ui_config import read
from boxmunge.userns.offset import remap_offset


class DockerPluginBackend:
    artifact = staticmethod(inspect)

    def __init__(self, paths):
        if os.geteuid() != 0:
            raise PermissionError("Plugin installation needs sudo boxmunge-server plugin.")
        self.paths = paths
        self.auth_host = read(paths)["auth_host"]
        self.offset = remap_offset(paths)
        self._gate_ready = False

    def default_host(self, block):
        return block["routes"]["host"] + "." + load_config(self.paths, reads=("hostname",))["hostname"]

    def preflight(self, host):
        if host == self.auth_host:
            raise ValueError("Plugin and gate need separate hosts. Choose another --host.")
        index = collect(self.paths)
        if unreadable_projects(index):
            raise ValueError("A project domain list cannot be read. Run domains over SSH and fix it before installing a plugin.")
        if lookup(index, host) or lookup(index, self.auth_host):
            raise ValueError("A project already serves this UI or auth host. Choose a separate hostname.")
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

    def provision(self, name, entry, manifest):
        paths = self.paths
        if name not in load_registered_projects(paths):
            check_new_name(name, paths)
        elif not os.path.lexists(paths.config / "plugin-runtime" / name):
            raise ValueError("This name belongs to an ordinary project. Choose another plugin name.")
        runtime = self._runtime(name)
        host_uid = self.offset + entry["uid"]
        for lookup_id in (pwd.getpwuid, grp.getgrgid):
            try:
                lookup_id(host_uid)
            except KeyError:
                continue
            raise ValueError("The allocated plugin host UID/GID belongs to an existing account. Inspect plugin list and host identities over SSH.")
        model = generate(name, entry["release"]["image"], entry["uid"], host_uid, host=entry["host"])
        write(runtime / "compose.yml", yaml.safe_dump(model))
        project = paths.project_dir(name)
        mkdir_p_deploy(project)
        # Project inventory can read the manifest. It is not the authoritative
        # Compose file; Docker always uses the root-owned runtime above.
        project_manifest = {"schema_version": 3, "project": name, "plugin": manifest["plugin"],
                            "services": {"ui": {"port": 8000, "internal": True}}}
        write(paths.project_manifest(name), yaml.safe_dump(project_manifest), mode=0o644)
        write(paths.project_compose(name), yaml.safe_dump(model), mode=0o644)
        add_project(name, paths)
        self._gate_user()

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
        token = self._refresh_gate(entries)
        systemctl("enable", "--now", "boxmunge-apid-gate.socket")
        systemctl("enable", "--now", f"boxmunge-apid@{self.offset + entry['uid']}.socket")
        docker("compose", "-p", name, "-f", str(runtime / "compose.yml"), "up", "-d", "--pull", "never")
        ingress(self.paths, self.auth_host, entries, token)
        self.refresh(name, entry)

    def _refresh_gate(self, entries):
        token = gate_runtime(self.paths, self.auth_host, entries, self.offset)
        if not self._gate_ready:
            systemctl("enable", "--now", "boxmunge-apid-gate.socket")
            systemctl("try-restart", "boxmunge-apid-gate.service")
            systemctl("enable", "--now", "boxmunge-gate.service")
            # Reload the trusted host map and new first-party source on install,
            # removal or upgrade. Reuse this one refresh during a fleet heal.
            docker("compose", "-p", "boxmunge-gate", "-f", str(self.paths.root / "gate" / "compose.yml"),
                   "up", "-d", "--build", "--force-recreate")
            self._gate_ready = True
        return token

    def refresh(self, name, entry):
        systemctl("try-restart", f"boxmunge-apid@{self.offset + entry['uid']}.service")

    def remove(self, name, entry, entries):
        token = self._refresh_gate(entries)
        ingress(self.paths, self.auth_host, entries, token)
        unit = f"boxmunge-apid@{self.offset + entry['uid']}"
        systemctl("disable", "--now", unit + ".socket")
        systemctl("stop", unit + ".service")
        docker("compose", "-p", name, "-f", str(self._runtime(name) / "compose.yml"), "down")
        project = self.paths.project_dir(name)
        if os.path.lexists(project):
            durable_rename_dir(project, self._runtime(name) / ("retired-project-" + entry["revision"]))
        if name in load_registered_projects(self.paths):
            remove_project(name, self.paths)
        # Keep root-owned runtime and project files for inspection/reinstallation;
        # removal revokes the registration, route, socket and running container.
