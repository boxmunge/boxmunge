# SPDX-License-Identifier: Apache-2.0
"""A private ownership record binds a plugin to the directory it created."""
import json
import os
import stat

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.plugin_host import write

OWNER = 0


def runtime(paths, name):
    return paths.config / "plugin-runtime" / name


def marker(paths, name):
    return runtime(paths, name) / "project-owner.json"


def record(paths, name):
    file = marker(paths, name)
    fd = open_regular_nofollow(file, os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if st.st_uid != OWNER or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 1024:
            raise ValueError("Plugin ownership record has an unexpected owner, mode or size. Inspect it as supervisor.")
        doc = json.loads(stream.read(1025))
    if (not isinstance(doc, dict) or set(doc) != {"version", "project", "device", "inode"}
            or type(doc["version"]) is not int or doc["version"] != 1 or doc["project"] != name
            or type(doc["device"]) is not int or type(doc["inode"]) is not int):
        raise ValueError("Plugin ownership record is invalid. Inspect it as supervisor.")
    return doc


def require(paths, name, fd=None):
    doc = record(paths, name)
    own_fd = fd is None
    fd = open_dir_path(paths.project_dir(name)) if own_fd else fd
    try:
        st = os.fstat(fd)
        if (doc["device"], doc["inode"]) != (st.st_dev, st.st_ino):
            raise ValueError("This project directory is not the one created for the plugin. Inspect it as supervisor; it was left untouched.")
    finally:
        if own_fd:
            os.close(fd)
    return doc


def created(paths, name, fd):
    st = os.fstat(fd)
    write(marker(paths, name), json.dumps({"version": 1, "project": name, "device": st.st_dev, "inode": st.st_ino}), uid=OWNER)
