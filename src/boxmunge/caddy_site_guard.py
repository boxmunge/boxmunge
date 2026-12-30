# SPDX-License-Identifier: Apache-2.0
"""No file in deploy's caddy/sites may name a host the platform reserves.

The UI's sites are root's (ui_sites), but Caddy sorts a site with a path
(`auth.example.com/*`, `auth.example.com/login*`) ahead of the UI's bare
`auth.example.com` site, wherever each is, so a project site file naming
the sign-in host or a plugin's UI host would be answered instead of the
UI's own site. Deploys refuse releases naming one (reserved_hosts); this
refuses the files themselves (an identity auth host likewise): every Caddy reload (docker.caddy_reload_locked,
and install's steps through `_caddy-sites-check`) stops while one is there,
and health names it.

Caddy itself reads the files, so nothing here can read them differently:
`caddy adapt` runs on a Caddyfile that imports only the project site files,
in the running boxmunge-caddy container (its own binary, mounts and
environment) or, when it is stopped, in a throwaway container of the image
it runs (no network, read-only, bounded in time, memory and processes).
Every host matcher in the adapted routes, at any depth and with any path,
is compared (lowercase, without a trailing dot) with reserved_hosts.held:
the sign-in host, every plugin's UI host in any phase, and every identity
realm's auth host (whose root-owned sites, identity.auth_sites, sit beside
the UI's in caddy/ui-sites). Refused too: a
ui.json or plugins.yml that cannot be read, a site file name Caddy's import
could not be written for, an entry that is not a regular file, a
placeholder in a host matcher, and an adapt that fails, times out, or
cannot run at all (no Caddy container and so no image to run it from:
nothing could load the files then either).
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import uuid
from typing import TYPE_CHECKING, Any, Callable

from boxmunge.docker_run import docker_env
from boxmunge.domain_index import normalise
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.fs_walk import open_dir_path, rename_noreplace
from boxmunge.reserved_hosts import ReservedHostsUnreadable, held

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

CONTAINER = "boxmunge-caddy"
SITES_MOUNT = "/etc/caddy/sites"
UI_FILE = "boxmunge-ui.conf"   # ui_sites.NAME (ui_sites imports docker, which imports this)
ROOT_UID = 0
ADAPT_TIMEOUT = 30
COMPONENT = "caddy-sites"
SPANNING = "the site files together serve a reserved host"
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf")
_MOUNTS = (("caddy_sites", SITES_MOUNT), ("caddy_ui_sites", "/etc/caddy/ui-sites"))


class Unchecked(Exception):
    """The site files could not be checked; why."""


def _root_ui_file_not_moved_yet(paths: BoxPaths) -> bool:
    """The UI's own file, still in caddy/sites where a pre-release 0.13 build
    wrote it, or where ui_sites._migrate is moving it: root's (deploy
    cannot make a root-owned file), and none in caddy/ui-sites yet."""
    if os.path.lexists(paths.caddy_ui_sites / UI_FILE):
        return False
    try:
        st = os.lstat(paths.caddy_sites / UI_FILE)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == ROOT_UID


def site_files(paths: BoxPaths) -> list[str]:
    """What the Caddyfile's `import /etc/caddy/sites/*.conf` loads, in its
    order, but the UI's own root-owned file while it is still there.
    Raises Unchecked for an entry Caddy would load that is not a plain
    regular file with a name an import line can carry."""
    if not paths.caddy_sites.is_dir():
        return []
    skip = UI_FILE if _root_ui_file_not_moved_yet(paths) else None
    names = sorted(n for n in os.listdir(paths.caddy_sites) if n.endswith(".conf") and n != skip)
    for name in names:
        if not _SAFE_NAME.fullmatch(name):
            raise Unchecked(f"{paths.caddy_sites / name}: a site file name boxmunge does not write")
        if not stat.S_ISREG(os.lstat(paths.caddy_sites / name).st_mode):
            raise Unchecked(f"{paths.caddy_sites / name} is not a regular file")
    return names


def caddyfile_for(names: list[str]) -> str:
    """A Caddyfile importing only these project site files, in order."""
    return "".join(f"import {SITES_MOUNT}/{name}\n" for name in names)


def _running() -> bool:
    result = subprocess.run(["docker", "inspect", "--format", "{{.State.Running}}", CONTAINER],
                            capture_output=True, env=docker_env(), text=True, timeout=ADAPT_TIMEOUT)
    return result.returncode == 0 and result.stdout.strip() == "true"


def _image() -> str:
    """The image the Caddy container runs, by ID: always present locally
    while the container exists."""
    result = subprocess.run(["docker", "inspect", "--format", "{{.Image}}", CONTAINER],
                            capture_output=True, env=docker_env(), text=True, timeout=ADAPT_TIMEOUT)
    image = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise Unchecked("there is no Caddy container, so no Caddy to read the site files with")
    return image


def _command(paths: BoxPaths) -> tuple[list[str], str | None]:
    """(argv for `caddy adapt` reading the Caddyfile from stdin, the name of
    a throwaway container to remove on a timeout)."""
    adapt = ["caddy", "adapt", "--config", "/dev/stdin", "--adapter", "caddyfile"]
    if _running():
        return ["docker", "exec", "-i", CONTAINER, *adapt], None
    name = f"boxmunge-caddy-sites-check-{uuid.uuid4().hex[:12]}"
    mounts = [arg for attr, target in _MOUNTS if getattr(paths, attr).is_dir()
              for arg in ("-v", f"{getattr(paths, attr)}:{target}:ro")]
    return (["docker", "run", "--rm", "-i", "--name", name, "--label", "boxmunge.check=caddy-sites",
             "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges:true", "--memory", "256m", "--pids-limit", "64",
             "--cpus", "1", "--tmpfs", "/tmp:size=16m", "-e", "HOME=/tmp", "-e", "XDG_DATA_HOME=/tmp",
             "-e", "XDG_CONFIG_HOME=/tmp", *mounts, _image(), *adapt], name)


def adapt(paths: BoxPaths, names: list[str]) -> dict[str, Any]:
    """Caddy's own JSON for those site files. Raises Unchecked."""
    argv, throwaway = _command(paths)
    try:
        result = subprocess.run(argv, input=caddyfile_for(names), capture_output=True, env=docker_env(), text=True,
                                timeout=ADAPT_TIMEOUT)
    except subprocess.TimeoutExpired:
        if throwaway:
            subprocess.run(["docker", "rm", "-f", throwaway], capture_output=True, env=docker_env(), timeout=ADAPT_TIMEOUT)
        raise Unchecked(f"Caddy did not read the site files within {ADAPT_TIMEOUT}s") from None
    if result.returncode:
        last = (result.stderr.strip().splitlines() or ["(no output)"])[-1][:500]
        raise Unchecked(f"Caddy could not read the site files: {last}")
    try:
        doc = json.loads(result.stdout)
    except ValueError as e:
        raise Unchecked(f"Caddy's adapted config is not JSON ({e})") from e
    if not isinstance(doc, dict):
        raise Unchecked("Caddy's adapted config is not an object")
    return doc


def matched_hosts(node: Any) -> list[str]:
    """Every host in every route's host matcher, at any depth (subroutes,
    named matchers) of an adapted config."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "match" and isinstance(value, list):
                for matcher_set in value:
                    hosts = matcher_set.get("host") if isinstance(matcher_set, dict) else None
                    if isinstance(hosts, list):
                        found += [h for h in hosts if isinstance(h, str)]
            found += matched_hosts(value)
    elif isinstance(node, list):
        for item in node:
            found += matched_hosts(item)
    return found


def _claims(doc: dict[str, Any], reserved: dict) -> list[str]:
    claims = []
    for host in matched_hosts(doc):
        if "{" in host or "}" in host:
            claims.append(f"the host matcher {host!r} holds a placeholder, which cannot be checked")
        elif not host.isascii():
            claims.append(f"the host matcher {host!r} is not ASCII; write an international name in "
                          "its xn-- (punycode) form")
        elif (holder := reserved.get(normalise(host))) is not None:
            claims.append(f"{host}, {holder.what}")
    return claims


def problems(paths: BoxPaths) -> list[tuple[str | None, str]]:
    """Why Caddy must not load caddy/sites as it is: (the site file, or
    None when no single file is to blame, and why). Empty when fine."""
    try:
        reserved = held(paths)
    except ReservedHostsUnreadable as e:
        return [(None, f"{str(e).rstrip('.')}, so the site files cannot be checked against them")]
    if not reserved:
        return []
    try:
        names = site_files(paths)
        if not names or not _claims(adapt(paths, names), reserved):
            return []
        # Only when something is found: each file alone, to name it.
        found = []
        for name in names:
            try:
                claims = _claims(adapt(paths, [name]), reserved)
            except Unchecked:
                continue                      # it needs the others (a snippet): not named alone
            found += [(name, f"{SITES_MOUNT}/{name} serves {claim}") for claim in claims]
        return found or [(None, SPANNING + ", which no one of "
                                "them does alone (a snippet or import spans them)")]
    except Unchecked as e:
        return [(None, str(e))]
    except (OSError, subprocess.SubprocessError) as e:
        return [(None, f"Caddy could not be run to read the site files ({e})")]


def refusal(paths: BoxPaths, found: list[tuple[str | None, str]] | None = None, *,
            outcome: str = "Caddy was not reloaded") -> str | None:
    """The whole message, starting with `outcome` (what was not done), or None."""
    found = problems(paths) if found is None else found
    if not found:
        return None
    return (f"{outcome}: a file in caddy/sites/ (deploy's) serves a host the platform reserves, "
            "which Caddy would answer before the UI's own sites, or the files could not be "
            "checked. " + "; ".join(why for _, why in found)
            + f". Remove that file as supervisor (in {paths.caddy_sites}), then retry")


def before_start(paths: BoxPaths, outcome: str) -> None:
    """Before something starts or recreates Caddy outside caddy_reload_locked:
    set aside each file named as serving a reserved host (settle). Raises
    Unchecked (refusal()'s message, starting with `outcome`, and naming
    what was already set aside) when anything is left."""
    moved, left = settle(paths, problems(paths), "Before Caddy was started or recreated")
    if left:
        raise Unchecked(refusal(paths, left, outcome=outcome)
                        + (f". Already set aside: {', '.join(moved)}" if moved else ""))


def set_aside(paths: BoxPaths, found: list[tuple[str | None, str]]) -> tuple[list[str], dict[str, str]]:
    """Rename each named file out of Caddy's import (`<name>.refused-<id>`,
    kept for inspection, never replacing anything). Never raises: (the
    names set aside, {name: why} for each that was not)."""
    names = sorted({name for name, _ in found if name})
    moved: list[str] = []
    failed: dict[str, str] = {}
    if not names:
        return moved, failed
    try:
        sites = open_dir_path(paths.caddy_sites)
    except OSError as e:
        return moved, {name: f"{paths.caddy_sites} cannot be opened: {e}" for name in names}
    try:
        for name in names:
            try:
                rename_noreplace(sites, name, f"{name}.refused-{uuid.uuid4().hex[:8]}")
            except OSError as e:
                failed[name] = str(e)
                continue
            moved.append(name)
    finally:
        os.close(sites)
    return moved, failed


def settle(paths: BoxPaths, found: list[tuple[str | None, str]],
           when: str) -> tuple[list[str], list[tuple[str | None, str]]]:
    """Set aside each named file in `found` and report it, in one report
    (printed, logged as an error and alerted) naming what was set aside and
    what could not be. What no single file is named for is reported too: an
    error and alert when the files together serve a reserved host, a warning
    when the check could not run. (the names set aside, what is left)."""
    named = [item for item in found if item[0]]
    moved, failed = set_aside(paths, named)
    why = {name: reason for name, reason in named}
    parts = []
    if moved:
        parts.append("Set aside, so Caddy no longer loads them (each kept as <name>.refused-<id> in "
                     f"{paths.caddy_sites}): " + "; ".join(why[name] for name in moved))
    if failed:
        parts.append("NOT set aside, so Caddy may still load them; remove them as supervisor: "
                     + "; ".join(f"{why[name]} ({error})" for name, error in sorted(failed.items())))
    if parts:
        report(paths, "error", f"{when}, site files in caddy/sites served a host the platform "
               "reserves. " + ". ".join(parts) + ".")
    unnamed = [reason for name, reason in found if not name]
    serving = [reason for reason in unnamed if reason.startswith(SPANNING)]
    if serving:
        report(paths, "error", f"{when}: " + "; ".join(serving) + f". Nothing was set aside for this; "
               f"find the files in {paths.caddy_sites} that import each other and remove them as supervisor.")
    if len(serving) < len(unnamed):
        report(paths, "warning", f"{when}, the site files could not be checked: "
               + "; ".join(reason for reason in unnamed if not reason.startswith(SPANNING))
               + ". health's reserved-hosts row shows the state.")
    return moved, [item for item in found if not item[0] or item[0] not in moved]


def drop_planted_ui_copy(paths: BoxPaths) -> None:
    """Once caddy/ui-sites holds the UI's file, one in caddy/sites was put
    there since (only deploy writes there) and would duplicate the UI's
    sites: removed, loudly. One that cannot be removed is left for
    problems() to refuse."""
    legacy = paths.caddy_sites / UI_FILE
    if not (os.path.lexists(paths.caddy_ui_sites / UI_FILE) and os.path.lexists(legacy)):
        return
    try:
        unlink_nofollow(legacy)
    except OSError as e:
        print(f"WARNING: {legacy} duplicates the UI's sites in {paths.caddy_ui_sites} and could "
              f"not be removed ({e}).", file=sys.stderr)
        return
    print(f"WARNING: removed {legacy}: the UI's sites are in {paths.caddy_ui_sites}, and only "
          "deploy writes caddy/sites.", file=sys.stderr)


def after_reload(paths: BoxPaths, reload: Callable[[], None]) -> None:
    """Check again once Caddy has loaded the config: a site file written
    between the check and the load. Caddy is already serving the caller's
    files, so nothing here fails the caller's operation. Named files are set
    aside and reported (settle), and Caddy reloads without them; a failure of
    that reload is reported too."""
    try:
        found = problems(paths)
    except Exception as e:  # never fail a load that already happened
        found = [(None, f"the check could not run ({type(e).__name__}: {e})")]
    if not found:
        return
    moved, _ = settle(paths, found, "After Caddy reloaded")
    if not moved:
        return
    try:
        reload()
    except Exception as e:
        report(paths, "error", f"After Caddy reloaded, {', '.join(moved)} were set aside, but reloading "
               f"Caddy without them failed ({e}), so Caddy may still serve them: reload Caddy as supervisor.")


def report(paths: BoxPaths, level: str, text: str) -> None:
    """Printed, logged (as `level`), and for an error alerted: never raises."""
    print(f"{level.upper()}: {text}", file=sys.stderr)
    try:
        from boxmunge.log import log_error, log_warning
        (log_error if level == "error" else log_warning)(COMPONENT, text, paths)
        if level == "error":
            from boxmunge.notify import notify
            notify(paths, "boxmunge: a Caddy site file serves a reserved host", text,
                   component=COMPONENT, priority=1)
    except Exception as e:
        print(f"WARNING: the report could not be logged or sent: {e}", file=sys.stderr)
