# SPDX-License-Identifier: Apache-2.0
"""Warn when the boundary between the UI's Caddy sites and deploy's has
drifted (ui_sites): caddy/ui-sites not root:root 0755, the UI's file not
root's or still (or again) in caddy/sites, caddy/sites not root's and
sticky, the Caddyfile without the UI sites' import, or Caddy without the
read-only mount. A warning, never an error: an error would roll back a
release in upgrade probation, which fixes none of these."""
import json
import os
import stat

from boxmunge import ui_sites
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_nofollow import read_text_nofollow_or_none

NAME = "ui-sites"


def _owner_mode(path):
    st = os.lstat(path)
    return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), stat.S_ISLNK(st.st_mode)


def drift(paths):
    """What has drifted, as sentences; empty when nothing has."""
    found = []
    root, sites, new, old = ui_sites.OWNER, paths.caddy_sites, ui_sites.site(paths), ui_sites.legacy(paths)
    try:
        uid, gid, mode, link = _owner_mode(paths.caddy_ui_sites)
        if link or (uid, gid) != root or mode != 0o755:
            found.append(f"{paths.caddy_ui_sites} is not root:root 0755 (only root may change the UI's "
                         f"sites); as supervisor: sudo chown root:root {paths.caddy_ui_sites} && sudo chmod "
                         f"755 {paths.caddy_ui_sites}")
    except FileNotFoundError:
        found.append(f"{paths.caddy_ui_sites} is missing; run install.sh again")
    try:
        uid, _, mode, link = _owner_mode(sites)
        if link or uid != root[0] or mode != 0o1775:
            found.append(f"{sites} is not root's with mode 1775 (sticky), so deploy could replace site "
                         f"files it does not own; as supervisor: sudo chmod 1775 {sites}")
    except FileNotFoundError:
        found.append(f"{sites} is missing; run install.sh again")
    if os.path.lexists(new):
        uid, gid, mode, link = _owner_mode(new)
        if link or (uid, gid) != root or mode != ui_sites.MODE:
            found.append(f"{new} is not root's 0644; run plugin heal over SSH to write it again")
        if os.path.lexists(old):
            found.append(f"{old} duplicates the UI's sites (only deploy writes there); remove it as supervisor")
        caddyfile = read_text_nofollow_or_none(paths.caddyfile) or ""
        if ui_sites.IMPORT not in (line.strip() for line in caddyfile.split("\n")):
            found.append(f"{paths.caddyfile} does not import the UI's sites; run plugin heal over SSH")
        found += _mount(paths)
    elif os.path.lexists(old):
        found.append(f"the UI's sites are still in {old}; run plugin heal over SSH to move them to "
                     f"{paths.caddy_ui_sites}")
    return found


def _mount(paths):
    try:
        ui_sites._require_mount(paths)
    except ValueError as e:
        return [str(e).rstrip(".")]
    except (OSError, json.JSONDecodeError) as e:
        return [f"Caddy's mounts could not be read ({e})"]
    return []


def check_ui_sites(paths):
    try:
        found = drift(paths)
    except Exception as e:  # warn-only: an error would roll back a release in probation
        return HealthCheck(name=NAME, status="warn",
                           detail=f"The UI's Caddy sites could not be checked: {type(e).__name__}: {e}.")
    if not found:
        return HealthCheck(name=NAME, status="ok", detail="The UI's Caddy sites are root's, and caddy/sites is sticky.")
    return HealthCheck(name=NAME, status="warn", detail="; ".join(found) + ".")
