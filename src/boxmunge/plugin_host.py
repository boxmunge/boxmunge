# SPDX-License-Identifier: Apache-2.0
"""Root-owned plugin runtime files and the Caddy ingress adapter."""
import json
import os
import secrets
import stat
import subprocess

import yaml

from boxmunge.api.ui_keys import key_bytes
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.docker import caddy_config_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_path, parent_and_name
from boxmunge.plugin_artifact import docker
from boxmunge.ui_caddy import generate


def private_directory(path, *, owner=0, mode=0o700):
    parent, name = parent_and_name(path)
    try:
        try:
            os.mkdir(name, mode=mode, dir_fd=parent)
        except FileExistsError:
            pass
    finally:
        os.close(parent)
    directory = open_dir_path(path)
    try:
        st = os.fstat(directory)
        if st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError(f"{path} has an unsafe owner or mode. Inspect it as the supervisor before retrying.")
    finally:
        os.close(directory)


def write(path, body, *, uid=0, mode=0o600):
    atomic_write_bytes(path, body if isinstance(body, bytes) else body.encode(), mode=mode,
                       owner=(uid, uid), refuse_link=True)


def systemctl(*args):
    result = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=180 if "boxmunge-gate.service" in args else 30)
    if result.returncode:
        raise ValueError(f"systemctl {' '.join(args)} failed. Inspect that unit's journal over SSH, then retry plugin install.")


def gate_runtime(paths, auth_host, entries, offset):
    root = paths.root / "gate"
    runtime = root / "runtime"
    private_directory(runtime, mode=0o755)
    host_uid = offset + 65530
    # Root's originals stay private; only the trusted gate gets these copies.
    write(runtime / "proof.key", key_bytes(paths.config / "ui-proof.key", private=True), uid=host_uid, mode=0o400)
    proxy = paths.config / "ui-proxy.key"
    if not os.path.lexists(proxy):
        write(proxy, secrets.token_bytes(32))
    token = key_bytes(proxy, private=True).hex()
    write(runtime / "proxy.token", token, uid=host_uid, mode=0o400)
    config = {"auth_host": auth_host, "hosts": {entry["host"]: name for name, entry in entries.items()
        if entry["phase"] in ("installing", "active")}, "proof_key_file": "/config/proof.key",
        "proxy_token_file": "/config/proxy.token", "api_socket": "/run/boxmunge/gate/api.sock"}
    write(runtime / "gate.json", json.dumps(config), uid=host_uid, mode=0o400)
    return token


def ingress(paths, auth_host, entries, token):
    """Persist Caddy attachments, then attach a running Caddy and reload it."""
    from boxmunge.docker import caddy_reload_locked
    names = [name for name, entry in entries.items() if entry["phase"] in ("installing", "active")]
    from boxmunge.plugin_overlay import GATE_NETWORK, ingress_network
    desired = [GATE_NETWORK, *(ingress_network(name) for name in names)]
    with caddy_config_lock(paths.state):
        compose = paths.caddy / "compose.yml"
        doc, original = _read_caddy(compose)
        networks = doc["services"]["caddy"].get("networks", [])
        if isinstance(networks, list):
            networks = {name: {} for name in networks}
        # Remove only this feature's old attachments. Ordinary project networks
        # and any operator config keep their original values.
        networks = {name: value for name, value in networks.items()
                    if name != GATE_NETWORK and not name.startswith("boxmunge-plugin-")}
        definitions = doc.setdefault("networks", {})
        definitions = {name: value for name, value in definitions.items()
                       if name != GATE_NETWORK and not name.startswith("boxmunge-plugin-")}
        for network in desired:
            networks[network] = {}
            definitions[network] = {"external": True, "name": network}
        doc["services"]["caddy"]["networks"], doc["networks"] = networks, definitions
        atomic_write_bytes(compose, yaml.safe_dump(doc).encode(), mode=stat.S_IMODE(original.st_mode),
                           owner=(original.st_uid, original.st_gid), refuse_link=True)
        attached = json.loads(docker("inspect", "boxmunge-caddy", "--format", "{{json .NetworkSettings.Networks}}"))
        for network in desired:
            if network not in attached:
                docker("network", "connect", network, "boxmunge-caddy")
        for network in attached:
            if network.startswith("boxmunge-plugin-") and network not in desired:
                docker("network", "disconnect", network, "boxmunge-caddy")
        routes = {entry["host"]: name for name, entry in entries.items() if entry["phase"] in ("installing", "active")}
        # A failed or removing plugin still holds its host: a static 503 site.
        held = {entry["host"]: name for name, entry in entries.items() if entry["phase"] in ("failed", "removing")}
        # Journaled as project site files are: a file Caddy rejects is put back
        # to what it last accepted, so it cannot block every later reload.
        from boxmunge.caddy_journal import write_site
        write_site(paths.caddy, paths.caddy_sites / "boxmunge-ui.conf", generate(auth_host, routes, token, held))
        caddy_reload_locked(paths.caddy, force=True)


def _read_caddy(path, *, owner=0):
    fd = open_regular_nofollow(path, os.O_RDONLY)
    with os.fdopen(fd, "r") as stream:
        original = os.fstat(stream.fileno())
        if original.st_uid != owner or original.st_mode & 0o022 or original.st_size > 128 * 1024:
            raise ValueError("Caddy Compose needs its original root owner and safe permissions. Inspect it over SSH.")
        doc = yaml.safe_load(stream.read(128 * 1024 + 1))
    if not isinstance(doc, dict) or not isinstance(doc.get("services", {}).get("caddy"), dict):
        raise ValueError("Caddy Compose configuration is invalid. Run caddy-status over SSH before retrying.")
    return doc, original
