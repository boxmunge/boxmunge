# SPDX-License-Identifier: Apache-2.0
"""No file in deploy's caddy/sites may name a host the platform reserves.

The UI's sites are root's (ui_sites), but Caddy sorts a site with a path
(`auth.example.com/*`, `auth.example.com/login*`) ahead of the UI's bare
`auth.example.com` site, wherever each is. A file written as deploy naming
the sign-in host, or a plugin's UI host, in any form would so be answered
instead of the UI's own site. Deploys refuse releases naming one (reserved_hosts); this refuses
the files themselves: every Caddy reload (docker.caddy_reload_locked, and
the install steps through `_caddy-sites-check`) stops while one is there,
and health names it.

An address is checked by its host (caddy_site_hosts.host_of: no scheme,
port or path, lowercase, no trailing dot) against reserved_hosts.held:
the sign-in host and every plugin's UI host in any phase. A ui.json or
plugins.yml that cannot be read, or a site file that cannot be read as
Caddy reads it, refuses too.
"""
from __future__ import annotations

import fnmatch
import os
import posixpath
import stat
import sys
from typing import TYPE_CHECKING

from boxmunge.caddy_journal import MAX_SITE_BYTES
from boxmunge.caddy_site_hosts import Unverifiable, addresses, expand, host_of, lex
from boxmunge.domain_index import normalise
from boxmunge.fs_nofollow import read_text_nofollow, unlink_nofollow
from boxmunge.reserved_hosts import ReservedHostsUnreadable, held

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

SITES_MOUNT = "/etc/caddy/sites"
UI_SITES_MOUNT = "/etc/caddy/ui-sites"
UI_FILE = "boxmunge-ui.conf"   # ui_sites.NAME (ui_sites imports docker, which imports this)
ROOT_UID = 0


def _read(path) -> str:
    try:
        return read_text_nofollow(path, limit=MAX_SITE_BYTES)
    except (OSError, UnicodeDecodeError) as e:
        raise Unverifiable(f"{path} cannot be read as Caddy reads it ({e}); a link, a FIFO, an "
                           "extra hard link and a file over 1 MiB are refused") from e


def _loader(paths: BoxPaths):
    """Reads the files an import names, from the two directories Caddy
    mounts them from; an import of anything else cannot be checked."""
    dirs = {SITES_MOUNT: paths.caddy_sites, UI_SITES_MOUNT: paths.caddy_ui_sites}

    def load(pattern: str, origin: str) -> list[tuple[str, str]]:
        container = posixpath.normpath(posixpath.join(posixpath.dirname(origin), pattern))
        directory, name = posixpath.split(container)
        if directory not in dirs:
            raise Unverifiable(f"{origin} imports {pattern}, outside {SITES_MOUNT} and "
                               f"{UI_SITES_MOUNT}, which cannot be checked")
        host = dirs[directory]
        names = sorted(n for n in os.listdir(host) if fnmatch.fnmatchcase(n, name)) if host.is_dir() else []
        return [(f"{directory}/{n}", _read(host / n)) for n in names]
    return load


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
    """What the Caddyfile's `import /etc/caddy/sites/*.conf` loads, in order,
    but the UI's own root-owned file while it is still there."""
    if not paths.caddy_sites.is_dir():
        return []
    skip = UI_FILE if _root_ui_file_not_moved_yet(paths) else None
    return sorted(n for n in os.listdir(paths.caddy_sites)
                  if fnmatch.fnmatchcase(n, "*.conf") and n != skip)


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


def problems(paths: BoxPaths) -> list[str]:
    """Why Caddy must not load caddy/sites as it is: each address naming a
    reserved host, or what could not be checked. Empty when fine."""
    try:
        reserved = held(paths)
    except ReservedHostsUnreadable as e:
        return [f"{str(e).rstrip('.')}, so the site files cannot be checked against them"]
    if not reserved:
        return []
    load = _loader(paths)
    try:
        tokens = [t for name in site_files(paths)
                  for t in lex(_read(paths.caddy_sites / name), f"{SITES_MOUNT}/{name}")]
        found = addresses(expand(tokens, load))
        return [f"{token.origin} has the site address {token.text}, for {holder.what}"
                for token in found
                if (holder := reserved.get(normalise(host_of(token.text)))) is not None]
    except Unverifiable as e:
        return [str(e)]


def refusal(paths: BoxPaths) -> str | None:
    """The whole refusal message, or None."""
    found = problems(paths)
    if not found:
        return None
    return ("Caddy was not reloaded: a file in caddy/sites/ (deploy's) names a host the "
            "platform reserves, which Caddy would answer before the UI's own sites. " + "; ".join(found)
            + ". Remove that file as supervisor (paths are as Caddy sees them, under "
            f"{paths.caddy_sites}), then retry")
