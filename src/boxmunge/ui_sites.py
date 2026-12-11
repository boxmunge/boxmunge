# SPDX-License-Identifier: Apache-2.0
"""The UI's Caddy sites, in a directory only root can change.

caddy/sites is deploy's: deploys write every project's site file there. The
UI's sites (the sign-in host and each plugin's dashboard host, ui_caddy)
live in caddy/ui-sites instead: root:root 0755, the file root's 0644 (the
remapped Caddy reads both as an "other" user). Caddy reads the directory
through its own read-only bind mount (caddy/compose.yml), and the Caddyfile
imports it before the project sites. So project site files, which deploy
writes, can neither change nor remove these sites.

publish() writes the file as root, then validates and reloads Caddy; a file
Caddy rejects is put back to what Caddy last accepted (removed, if there was
none), so it never blocks a later reload. A file an earlier 0.13 build left
in caddy/sites is moved here with no moment at which both or neither are on
disk (_migrate). Every function here runs under caddy_config_lock.
"""
import json
import os
import stat
import sys

from boxmunge.docker import CaddyConfigRejected, caddy_reload_locked
from boxmunge.fileutil import atomic_write_bytes, durable_unlink
from boxmunge.fs_nofollow import open_regular_nofollow, read_text_nofollow_or_none, unlink_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.plugin_artifact import docker

NAME = "boxmunge-ui.conf"
MOUNT = "/etc/caddy/ui-sites"
IMPORT = f"import {MOUNT}/*.conf"
PROJECT_IMPORT = "import /etc/caddy/sites/*.conf"
MODE = 0o644
# The owner (uid, gid) of the directory and the file: root on a box.
OWNER = (0, 0)
_LIMIT = 1024 * 1024


def site(paths):
    return paths.caddy_ui_sites / NAME


def legacy(paths):
    """Where an earlier 0.13 build wrote the file: deploy's caddy/sites."""
    return paths.caddy_sites / NAME


def written(paths):
    """Whether the UI's sites were ever written (either place)."""
    return os.path.lexists(site(paths)) or os.path.lexists(legacy(paths))


def publish(paths, content):
    """Write the UI's sites as root, reload Caddy, and put the file back as
    Caddy last accepted it if Caddy rejects the new one (re-raised).
    Identical content with correct permissions skips the write, but always
    reloads so an interrupted publish is completed by the next one."""
    _check_directory(paths)
    _check_sites_directory(paths)
    _require_mount(paths)
    _ensure_import(paths)
    new, old = site(paths), legacy(paths)
    previous = _read(new)
    if os.path.lexists(old):
        if previous is None:
            _migrate(paths, content, *_read_with_stat(old))
            return
        # The file is already here, so this one was put there since: only
        # deploy writes caddy/sites. Caddy would refuse the duplicate sites.
        unlink_nofollow(old)
        print(f"WARNING: removed {old}; the UI's sites are in {new}.", file=sys.stderr)
    safe_file = False
    if previous is not None:
        st = os.stat(new, follow_symlinks=False)
        safe_file = (st.st_uid, st.st_gid) == OWNER and stat.S_IMODE(st.st_mode) == MODE
    if previous != content or not safe_file:
        _write(new, content)
    try:
        caddy_reload_locked(paths.caddy, force=True)
    except CaddyConfigRejected:
        if previous is None:
            durable_unlink(new)
        else:
            _write(new, previous)
        raise


def remove(paths):
    """Remove the UI's sites from both places; True when there were any."""
    found = written(paths)
    if os.path.lexists(site(paths)):
        durable_unlink(site(paths))
    unlink_nofollow(legacy(paths), missing_ok=True)
    return found


def _check_directory(paths):
    try:
        fd = open_dir_path(paths.caddy_ui_sites)
    except FileNotFoundError:
        fd = None
    if fd is None:
        raise ValueError(f"{paths.caddy_ui_sites} is missing. Run install.sh again, or create it as "
                         f"supervisor: sudo install -d -m 755 -o root -g root {paths.caddy_ui_sites}")
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    # Exactly 0755: remapped Caddy reads it as an "other" user, and a
    # directory it cannot list is only a warning to Caddy (an import glob
    # matching nothing), which would drop the sites without an error.
    if (st.st_uid, st.st_gid) != OWNER or stat.S_IMODE(st.st_mode) != 0o755:
        raise ValueError(f"{paths.caddy_ui_sites} must be root's alone (root:root, mode 0755): "
                         f"only root may change the UI's sites. Fix it as supervisor: sudo chown "
                         f"root:root {paths.caddy_ui_sites} && sudo chmod 755 {paths.caddy_ui_sites}")


def _check_sites_directory(paths):
    """caddy/sites root's and sticky (1775): deploy cannot rename over or
    remove the root-owned file the move puts there, nor a copy root
    removes or restores."""
    try:
        fd = open_dir_path(paths.caddy_sites)
    except FileNotFoundError:
        raise ValueError(f"{paths.caddy_sites} is missing. Run install.sh again.") from None
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    if st.st_uid != OWNER[0] or stat.S_IMODE(st.st_mode) != 0o1775:
        raise ValueError(f"{paths.caddy_sites} must be root's with mode 1775 (sticky), so deploy changes "
                         f"only its own site files. Run install.sh again, or as supervisor: sudo chown "
                         f"root {paths.caddy_sites} && sudo chmod 1775 {paths.caddy_sites}")


def _caddy_mounts():
    return json.loads(docker("inspect", "boxmunge-caddy", "--format", "{{json .Mounts}}"))


def _require_mount(paths):
    """Caddy reads the directory: a file written where it cannot see would
    leave the sign-in and dashboard hosts without their sites."""
    wanted = os.path.realpath(paths.caddy_ui_sites)
    for mount in _caddy_mounts() or []:
        if (mount.get("Destination") == MOUNT and mount.get("RW") is False
                and os.path.realpath(mount.get("Source", "")) == wanted):
            return
    raise ValueError(f"Caddy does not mount {paths.caddy_ui_sites} read-only at {MOUNT}, so it "
                     "would not serve the UI's sites. Recreate Caddy from its Compose files as "
                     "supervisor: sudo docker compose -f /opt/boxmunge/caddy/compose.yml -f "
                     "/opt/boxmunge/caddy/compose.override.yml up -d, then retry plugin heal.")


def _ensure_import(paths):
    """The Caddyfile imports the directory, on its own line before the
    project sites' import. Written in place: Caddy bind-mounts the file
    itself, which a rename would detach. A Caddyfile without the project
    import is not the shape install writes, and is refused."""
    text = read_text_nofollow_or_none(paths.caddyfile, limit=_LIMIT)
    if text is None:
        raise ValueError(f"{paths.caddyfile} is missing. Run install.sh again.")
    lines = text.split("\n")
    if IMPORT in (line.strip() for line in lines):
        return False
    try:
        at = [line.strip() for line in lines].index(PROJECT_IMPORT)
    except ValueError:
        raise ValueError(f"{paths.caddyfile} has no '{PROJECT_IMPORT}' line, so boxmunge cannot add "
                         f"the UI's import. Add '{IMPORT}' on its own line after the global options "
                         "block as supervisor, then retry plugin heal.") from None
    lines.insert(at, IMPORT)
    with open(paths.caddyfile, "r+", encoding="utf-8") as f:
        f.write("\n".join(lines))
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    return True


def _read(path):
    return read_text_nofollow_or_none(path, limit=_LIMIT)


def _read_with_stat(path):
    """(the text of the regular file at `path`, its stat), from one open
    that follows no link: caddy/sites is deploy's."""
    with os.fdopen(open_regular_nofollow(path, os.O_RDONLY), "rb") as f:
        st = os.fstat(f.fileno())
        data = f.read(_LIMIT + 1)
    if len(data) > _LIMIT:
        raise ValueError(f"{path} is larger than {_LIMIT} bytes. Remove it as supervisor, then retry plugin heal.")
    return data.decode("utf-8"), st


def _write(path, content):
    atomic_write_bytes(path, content.encode("utf-8"), MODE, owner=OWNER, refuse_link=True)


def _temp(ui_fd, content, owner=None, mode=MODE):
    """A new file holding `content` in the root-only directory, with that
    owner (OWNER unless given) and mode before it is renamed anywhere:
    (its name there, its inode)."""
    name = f".{NAME}.{os.urandom(6).hex()}.tmp"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=ui_fd)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content.encode("utf-8"))
            f.flush()
            os.fchown(f.fileno(), *(owner or OWNER))
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            return name, os.fstat(f.fileno()).st_ino
    except BaseException:
        os.unlink(name, dir_fd=ui_fd)
        raise


def _migrate(paths, content, old_content, old_st):
    """Move the file from caddy/sites here. Caddy reads its config from disk
    only to validate, reload or start, and at no moment are both files on
    disk (Caddy refuses duplicate sites) or neither (the hosts would lose
    their sites); each step is one rename:
    1. a new root-owned file with the new content replaces the old one;
    2. Caddy validates and loads it there; rejected, the old content goes back;
    3. that same file is renamed into caddy/ui-sites.
    """
    old = legacy(paths)
    ui_fd, sites_fd = open_dir_path(paths.caddy_ui_sites), open_dir_path(paths.caddy_sites)
    try:
        tmp, ino = _temp(ui_fd, content)
        os.rename(tmp, NAME, src_dir_fd=ui_fd, dst_dir_fd=sites_fd)
        os.fsync(sites_fd)
        try:
            caddy_reload_locked(paths.caddy, force=True)
        except CaddyConfigRejected:
            back, _ = _temp(ui_fd, old_content, (old_st.st_uid, old_st.st_gid),
                            stat.S_IMODE(old_st.st_mode))
            os.rename(back, NAME, src_dir_fd=ui_fd, dst_dir_fd=sites_fd)
            os.fsync(sites_fd)
            raise
        os.rename(NAME, NAME, src_dir_fd=sites_fd, dst_dir_fd=ui_fd)
        os.fsync(ui_fd)
        os.fsync(sites_fd)
        moved = os.stat(NAME, dir_fd=ui_fd, follow_symlinks=False)
    finally:
        os.close(ui_fd)
        os.close(sites_fd)
    if moved.st_ino != ino or not stat.S_ISREG(moved.st_mode):
        # Replaced in caddy/sites between the load and the move: what Caddy
        # loaded is written here again, and nothing else is kept.
        _write(site(paths), content)
        print(f"WARNING: {old} was replaced while it moved to {site(paths)}; "
              "the UI's sites were written again.", file=sys.stderr)
        caddy_reload_locked(paths.caddy, force=True)   # what is on disk is what Caddy runs
