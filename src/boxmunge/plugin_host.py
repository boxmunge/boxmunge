# SPDX-License-Identifier: Apache-2.0
"""Root-owned plugin runtime files and the Caddy ingress adapter."""
import json
import os
import secrets
import stat
import subprocess

import yaml

from boxmunge.api.ui_keys import key_bytes
from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.docker import caddy_config_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_path, parent_and_name
from boxmunge.plugin_artifact import docker
from boxmunge import ui_config, ui_sites
from boxmunge.ui_caddy import generate


def private_directory(path, *, owner=0, mode=0o700):
    """The directory at ``path``, owned by ``owner`` with exactly ``mode``
    whatever the caller's umask (which trims mkdir's mode: a CIS 077 left the
    gate's 0755 runtime 0700, so the mapped gate could not read its config).
    An existing one another user owns, or that others can write, is refused;
    one of ours with another mode is set to ``mode``."""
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
            raise ValueError(f"{path} is owned by UID {st.st_uid} with mode {stat.S_IMODE(st.st_mode):04o}; "
                             f"it must be UID {owner}'s and not writable by others. "
                             f"Inspect it as the supervisor before retrying.")
        exact_mode(directory, path, mode, owner=owner)
    finally:
        os.close(directory)


def exact_mode(fd, path, mode, *, owner=None, group=None):
    """Give the open ``fd`` exactly ``mode`` (and ``owner``/``group`` when
    given) through the descriptor, then check that is what it has: a mode
    passed to mkdir or open is trimmed by the umask. Chown first, as it can
    clear set-id bits."""
    if owner is not None or group is not None:
        os.fchown(fd, -1 if owner is None else owner, -1 if group is None else group)
    os.fchmod(fd, mode)
    st = os.fstat(fd)
    actual = (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
    expected = (mode, st.st_uid if owner is None else owner, st.st_gid if group is None else group)
    if actual != expected:
        raise ValueError(f"{path} has mode {actual[0]:04o} owner {actual[1]}:{actual[2]} after it was set to "
                         f"mode {expected[0]:04o} owner {expected[1]}:{expected[2]}. Inspect its filesystem "
                         f"(mount options, ACLs) as the supervisor before retrying.")


def write(path, body, *, uid=0, mode=0o600):
    atomic_write_bytes(path, body if isinstance(body, bytes) else body.encode(), mode=mode,
                       owner=(uid, uid), refuse_link=True)


def systemctl(*args, retry="retry plugin install"):
    result = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=180 if "boxmunge-gate.service" in args else 30)
    if result.returncode:
        raise ValueError(f"systemctl {' '.join(args)} failed. Inspect that unit's journal over SSH, then {retry}.")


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


def _live_names(entries):
    return [name for name, entry in entries.items() if entry["phase"] in ("installing", "active")]


def _persist_ingress_networks(paths, desired):
    """Make caddy/compose.yml attach Caddy to exactly the ``desired`` ingress
    networks. The caller holds caddy_config_lock."""
    from boxmunge.plugin_overlay import GATE_NETWORK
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


def desired_networks(paths):
    """The ingress networks Caddy needs: none until the UI is set up."""
    from boxmunge.plugin_overlay import GATE_NETWORK, ingress_network
    if not ui_config.configured(paths):
        return []
    from boxmunge.plugin_store import installed
    return [GATE_NETWORK, *(ingress_network(name) for name in _live_names(
        {n: {"phase": g.phase} for n, g in installed(paths).items()}))]


def restore_ingress_networks(paths):
    """Write the UI's ingress networks into a caddy/compose.yml that install.sh
    has just replaced from the release bundle (which knows none of them).
    Compose file only: Caddy is recreated by the caller."""
    desired = desired_networks(paths)
    if desired:
        with caddy_config_lock(paths.state):
            _persist_ingress_networks(paths, desired)


def ingress(paths, auth_host, entries, token):
    """Persist Caddy attachments, then attach a running Caddy and publish the
    UI's sites to it (ui_sites: root's directory, put back if rejected)."""
    names = _live_names(entries)
    from boxmunge.plugin_overlay import GATE_NETWORK, ingress_network
    desired = [GATE_NETWORK, *(ingress_network(name) for name in names)]
    with caddy_config_lock(paths.state):
        _persist_ingress_networks(paths, desired)
        attached = json.loads(docker("inspect", "boxmunge-caddy", "--format", "{{json .NetworkSettings.Networks}}"))
        for network in desired:
            if network not in attached:
                docker("network", "connect", network, "boxmunge-caddy")
        for network in attached:
            if network.startswith("boxmunge-plugin-") and network not in desired:
                docker("network", "disconnect", network, "boxmunge-caddy")
        _publish_ui_sites_locked(paths, auth_host, entries, token)


def _publish_ui_sites_locked(paths, auth_host, entries, token):
    """Generate and publish while the caller holds caddy_config_lock."""
    routes = {entry["host"]: name for name, entry in entries.items()
              if entry["phase"] in ("installing", "active")}
    # A failed or removing plugin still holds its host: a static 503 site.
    held = {entry["host"]: name for name, entry in entries.items()
            if entry["phase"] in ("failed", "removing")}
    ui_sites.publish(paths, generate(auth_host, routes, token, held))


def remove_ingress(paths):
    """Persist a Caddy model usable without the UI, including when stopped.

    Detach the existing container too: ``docker start`` uses its saved network
    endpoints, whereas ``compose up`` uses the model. Neither may require a
    network that the restored release's gate teardown can remove.
    """
    from boxmunge.plugin_overlay import GATE_NETWORK

    def ui_network(name):
        return name == GATE_NETWORK or name.startswith("boxmunge-plugin-")

    with caddy_config_lock(paths.state):
        compose = paths.caddy / "compose.yml"
        if os.path.lexists(compose):
            doc, original = _read_caddy(compose)
            changed = False
            for model in (doc["services"]["caddy"], doc):
                networks = model.get("networks", {})
                remaining = (
                    {name: value for name, value in networks.items() if not ui_network(name)}
                    if isinstance(networks, dict) else [name for name in networks if not ui_network(name)])
                if len(remaining) != len(networks):
                    changed = True
                    if remaining:
                        model["networks"] = remaining
                    else:
                        del model["networks"]
            if changed:
                atomic_write_bytes(compose, yaml.safe_dump(doc).encode(), mode=stat.S_IMODE(original.st_mode),
                                   owner=(original.st_uid, original.st_gid), refuse_link=True)
        containers = docker("ps", "-aq", "--filter", "name=^/boxmunge-caddy$").decode().split()
        for container in containers:
            attached = json.loads(docker("inspect", container, "--format", "{{json .NetworkSettings.Networks}}"))
            for network in attached:
                if ui_network(network):
                    docker("network", "disconnect", "--force", network, container)


def republish_ui_sites(paths, entries=None):
    """Refresh existing UI sites without provisioning plugins or the gate.

    With no entries supplied, take the registration lock before reading.
    Setup alone has no proxy token or sites until the UI is first enabled.
    """
    if not ui_config.configured(paths) and not ui_sites.written(paths):
        return
    if entries is None:
        from boxmunge.plugin_store import PluginStore
        with exclusive_lock(paths.config / "plugins.lock"):
            entries = PluginStore(paths).entries() if os.path.lexists(paths.config / "plugins.yml") else {}
            return republish_ui_sites(paths, entries)
    if not entries and not ui_sites.written(paths):
        return
    auth_host = ui_config.read(paths)["auth_host"]
    token = key_bytes(paths.config / "ui-proxy.key", private=True).hex()
    # An interrupted install stays held, just as in plugin heal.
    routing = {name: entry if entry["phase"] != "installing" else {**entry, "phase": "failed"}
               for name, entry in entries.items()}
    with caddy_config_lock(paths.state):
        _publish_ui_sites_locked(paths, auth_host, routing, token)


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
