# SPDX-License-Identifier: Apache-2.0
"""The separate copy of a project a rehearsal starts.

Its Compose file is written afresh from the model production runs with, not
laid over it: only the settings proof.py lists are carried across, networks
and volumes are new ones, files the services read are copied, and a
directory a service writes becomes an empty volume. Host hooks, ports,
names, routes and the proxy's network have nowhere to appear. A setting the
separate copy cannot honour ends the rehearsal as one that could not run, by name.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from boxmunge.compose_resolve import ComposeResolveError, resolve_deployed_config
from boxmunge.data_helper import run_helper, volume
from boxmunge.docker_containers import local_image
from boxmunge.docker_run import DockerError
from boxmunge.fs_nofollow import (
    chmod_nofollow, chown_tree_deploy, copy_entry_nofollow, mkdir_p_deploy,
    open_regular_nofollow,
)
from boxmunge.fs_walk import open_dir_path
from boxmunge.recovery import SUFFIX, Ended, could_not_run, proof
from boxmunge.recovery.cleanup import LABEL, label

COMPOSE_FILE = "compose.yaml"
COPY_LIMIT = 256 * 1024 ** 2   # copied while the project's lock is held
# Left out: they address the host, a person or another project, not the app.
DROPPED = frozenset({
    "build", "container_name", "ports", "expose", "restart", "logging", "labels", "profiles",
    "links", "external_links", "extra_hosts", "pull_policy", "scale", "annotations",
    "attach", "develop", "cpu_shares", "oom_score_adj",
})
_COMMON = "rehearsal"   # the network of services that had only shared ones


@dataclass
class Copy:
    """The rehearsal's Compose file, written but not yet proven."""
    project: str                     # the Compose project, <project>-rehearsal
    directory: Path
    services: list[str]
    model: dict[str, Any]
    # Services production lets end; any other that ended is down.
    one_shots: set[str] = field(default_factory=set)
    # Volumes that stand for a live directory: (uid, gid, mode) of that directory.
    owners: dict[str, tuple[int, int, int]] = field(default_factory=dict)

    @property
    def compose_file(self) -> Path:
        return self.directory / COMPOSE_FILE

    def prove(self, live: list[tuple[str, proof.Identities]]) -> None:
        """Raise Ended unless Docker Compose resolves the file to a model
        that shares nothing with `live` and has no way out."""
        try:
            resolved = resolve_deployed_config(self.directory, [COMPOSE_FILE], self.project,
                                               all_profiles=True)
        except ComposeResolveError as e:
            raise could_not_run("isolation", e) from e
        found = proof.problems(resolved, self.project, label(self.directory), self.directory, live)
        if found:
            raise could_not_run("isolation", "the copy could not be shown to be separate from "
                                             "the live project: " + "; ".join(found))

    def give_volumes(self, offset: int) -> None:
        """Give each volume that stands for a live directory that
        directory's owner and mode, as its containers see them. Between
        creating the containers and starting any."""
        for key, (uid, gid, mode) in sorted(self.owners.items()):
            run_helper("rehearsal", volume(f"{self.project}_{key}", "/x"),
                       f"chown {uid - offset}:{gid - offset} /x && chmod {mode:o} /x")


def wanted_services(manifest: dict[str, Any], backup_service: str,
                    model: dict[str, Any]) -> list[str]:
    """The service that restores, those with a smoke test, and what they
    depend on."""
    services = model.get("services") or {}
    queue = [backup_service, *(n for n, s in manifest["services"].items() if s.get("smoke"))]
    wanted: list[str] = []
    while queue:
        name = queue.pop()
        if name in wanted:
            continue
        if name not in services:
            raise could_not_run("isolation", f"production runs no service called {name}")
        wanted.append(name)
        queue += services[name].get("depends_on") or {}
    return sorted(wanted)


def image_ids(model: dict[str, Any], services: list[str]) -> dict[str, str]:
    """The ID of the image each service's tag names now. The caller holds the
    project's lock, so no deploy of it moves a tag meanwhile; the copy runs
    these, whatever the tags name later."""
    found = {}
    for name in services:
        ref = model["services"][name].get("image")
        if not ref:
            raise could_not_run("isolation", f"service {name} names no image")
        try:
            image = local_image(ref)
        except DockerError as e:
            raise could_not_run("image", e) from e
        if image is None:
            raise could_not_run("image", f"service {name}'s image {ref} is not on this box")
        found[name] = image.image_id
    return found


def build(model: dict[str, Any], project: str, project_dir: Path, directory: Path,
          images: dict[str, str]) -> Copy:
    """Write the copy into the run's directory, with the files it reads:
    the services `images` names, each on the image it gives. Raises Ended
    for what a separate copy cannot have."""
    return _Builder(model, project, project_dir, directory).build(images)


class _Builder:
    def __init__(self, model: dict[str, Any], project: str, project_dir: Path,
                 directory: Path) -> None:
        self.model, self.project_dir, self.directory = model, project_dir, directory
        self.label = label(directory)
        self.copy = Copy(project + SUFFIX, directory, [], {})
        self.networks: dict[str, Any] = {}
        self.volumes: dict[str, Any] = {}
        self.used: dict[str, set[str]] = {"configs": set(), "secrets": set()}
        self.copied: dict[Path, Path] = {}
        self.budget = COPY_LIMIT
        self.written_dirs: set[str] = set()

    def build(self, images: dict[str, str]) -> Copy:
        names = list(images)
        all_services = self.model["services"]
        self.written_dirs = {
            m["source"] for svc in all_services.values() for m in svc.get("volumes") or []
            if m["type"] == "bind" and not m.get("read_only")}
        services = {name: {**self._service(name, all_services[name]), "image": image}
                    for name, image in images.items()}
        model: dict[str, Any] = {"name": self.copy.project, "services": services}
        for section, items in (("networks", self.networks), ("volumes", self.volumes),
                               ("configs", self._files("configs")),
                               ("secrets", self._files("secrets"))):
            if items:
                model[section] = items
        self.copy.services, self.copy.model = names, model
        self.copy.one_shots = {n for n in names if str(all_services[n].get("restart") or "no")
                               .partition(":")[0] in ("no", "on-failure")}
        fd = open_regular_nofollow(self.copy.compose_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "w", encoding="utf-8") as f:   # JSON is YAML
            json.dump(model, f, indent=1)
        return self.copy

    def _refuse(self, what: str) -> Ended:
        return could_not_run("isolation", what)

    def _service(self, name: str, svc: dict[str, Any]) -> dict[str, Any]:
        handled = {"depends_on", "deploy", "networks", "network_mode", "volumes", "configs",
                   "secrets", "env_file"}
        unknown = sorted(k for k, v in svc.items()
                         if k not in proof.CARRIED | DROPPED | handled and v)
        if unknown:
            raise self._refuse(f"service {name} uses {', '.join(unknown)}, which a separate "
                               f"copy cannot have")
        out = {k: v for k, v in svc.items() if k in proof.CARRIED and v is not None}
        out |= {"labels": {LABEL: self.label}, "restart": "no", "logging": proof.LOGGING,
                "cpu_shares": 128, "oom_score_adj": 1000}
        if svc.get("depends_on"):
            out["depends_on"] = svc["depends_on"]
        resources = (svc.get("deploy") or {}).get("resources") or {}
        if (resources.get("reservations") or {}).get("devices"):
            raise self._refuse(f"service {name} reserves a device")
        if resources.get("limits"):
            out["deploy"] = {"resources": {"limits": resources["limits"]}}
        if svc.get("network_mode"):
            if svc["network_mode"] != "none":
                raise self._refuse(f"service {name} uses network_mode {svc['network_mode']}")
            out["network_mode"] = "none"
        else:
            out["networks"] = self._networks(svc.get("networks") or {})
        if svc.get("env_file"):
            out["env_file"] = [self._env_file(entry) for entry in svc["env_file"]]
        if svc.get("volumes"):
            out["volumes"] = [self._mount(name, m) for m in svc["volumes"]]
        for section, used in self.used.items():
            if svc.get(section):
                out[section] = svc[section]
                used.update(ref["source"] for ref in svc[section])
        return out

    def _networks(self, joined: dict[str, Any]) -> dict[str, Any]:
        """The project's own networks, each a new internal one with its
        aliases; a shared one (the proxy's) is left out."""
        out: dict[str, Any] = {}
        for key, settings in joined.items():
            if (self.model["networks"][key] or {}).get("external"):
                continue
            aliases = (settings or {}).get("aliases")
            out[key] = {"aliases": aliases} if aliases else None
        out = out or {_COMMON: None}
        for key in out:
            self.networks[key] = {**proof.NETWORK, "labels": {LABEL: self.label}}
        return out

    def _env_file(self, entry: Any) -> Any:
        entry = dict(entry) if isinstance(entry, dict) else {"path": entry}
        path = Path(entry["path"])
        if entry.get("required") is False and not path.exists():
            return {**entry, "path": str(self.directory / "absent.env")}
        return {**entry, "path": str(self._copy(path, private=True))}

    def _volume(self, key: str) -> str:
        self.volumes[key] = {"labels": {LABEL: self.label}}
        return key

    def _mount(self, service: str, mount: dict[str, Any]) -> dict[str, Any]:
        kind, target = mount["type"], mount["target"]
        if kind == "tmpfs" or kind == "volume" and not mount.get("source"):
            return mount
        if kind == "volume":
            return {**mount, "source": self._volume(mount["source"])}
        if kind != "bind":
            raise self._refuse(f"service {service} mounts {target} from {kind!r}")
        source = Path(mount["source"])
        if ".." in source.parts or not source.is_relative_to(self.project_dir) \
                or source == self.project_dir:
            raise self._refuse(f"service {service} mounts {source}, which is not a file or "
                               f"directory of the project's own")
        written = self._written_as(source)
        if written is None:
            return {"type": "bind", "source": str(self._copy(source)), "target": target,
                    "read_only": True}
        if written != str(source):
            raise self._refuse(f"service {service} mounts {source}, inside {written}, which "
                               f"another mount writes")
        st = os.lstat(source)
        if not stat.S_ISDIR(st.st_mode):
            raise self._refuse(f"service {service} mounts {source}, a single file that a "
                               f"service writes")
        key = "dir_" + re.sub(r"[^a-z0-9]+", "_",
                              str(source.relative_to(self.project_dir)).lower()) \
              + f"_{sorted(self.written_dirs).index(written)}"
        self.copy.owners[self._volume(key)] = (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
        return {"type": "volume", "source": key, "target": target,
                "read_only": bool(mount.get("read_only")), "volume": {"nocopy": True}}

    def _written_as(self, source: Path) -> str | None:
        """The directory some service writes that holds `source`: its
        contents are live data, which the rehearsal does not read."""
        return next((d for d in sorted(self.written_dirs) if source.is_relative_to(d)), None)

    def _files(self, section: str) -> dict[str, Any]:
        out = {}
        for key in sorted(self.used[section]):
            item = self.model[section][key]
            if "content" in item:
                out[key] = {"content": item["content"]}
            elif "file" in item:
                out[key] = {"file": str(self._copy(Path(item["file"])))}
            else:
                raise self._refuse(f"{section[:-1]} {key} is neither a file nor text")
        return out

    def _copy(self, source: Path, *, private: bool = False) -> Path:
        """A copy of a live file or directory in the run's directory, with
        its owner and mode, so a service can read the copy if it can read the
        original; one only Compose reads is `private`, and deploy's."""
        if source in self.copied:
            return self.copied[source]
        holder = self.directory / f"copy-{len(self.copied)}"
        try:
            src_dir = open_dir_path(source.parent)
            try:
                st = os.stat(source.name, dir_fd=src_dir, follow_symlinks=False)
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode) and not private):
                    raise self._refuse(f"{source} is not a plain file or directory")
                self.budget -= _size(source)
                if self.budget < 0:
                    raise self._refuse(f"the files the services read are more than "
                                       f"{COPY_LIMIT // 1024 ** 2} MB with {source}")
                mkdir_p_deploy(holder)
                chmod_nofollow(holder, 0o700 if private else 0o711)
                dest_dir = open_dir_path(holder)
                try:
                    copy_entry_nofollow(src_dir, source.name, dest_dir, keep_owner=not private)
                finally:
                    os.close(dest_dir)
                if private:
                    chown_tree_deploy(holder)
            finally:
                os.close(src_dir)
        except OSError as e:
            raise self._refuse(f"{source} could not be copied: {e}") from e
        self.copied[source] = holder / source.name
        return self.copied[source]


def _size(source: Path) -> int:
    def refuse(e: OSError) -> None:
        raise e
    st = os.lstat(source)
    if not stat.S_ISDIR(st.st_mode):
        return st.st_size
    return sum(os.lstat(os.path.join(where, f)).st_size
               for where, _dirs, files in os.walk(source, onerror=refuse) for f in files)
