# SPDX-License-Identifier: Apache-2.0
"""UI state that teardown removes and user-namespace changes must precede."""
import os

from boxmunge.fs_walk import open_dir_path
from boxmunge.paths import PLUGIN_PROJECT_STAGE


def route(paths):
    return paths.caddy_sites / "boxmunge-ui.conf"


def files(paths):
    return (route(paths), *(paths.config / name for name in (
        "ui.json", "ui-admission.key", "ui-admission.pub", "ui-proof.key", "ui-proxy.key", "plugins.yml")))


def directories(paths):
    return (paths.config / "ui-state", paths.root / "gate" / "runtime",
            paths.projects / PLUGIN_PROJECT_STAGE)


def present(paths):
    """Existing UI paths, including dangling symlinks and partial setup."""
    return tuple(path for path in (*files(paths), *directories(paths)) if os.path.lexists(path))


def app_key_names(paths):
    """Every entry blocks teardown or migration, including partial keys."""
    directory = paths.config / "app-keys"
    try:
        fd = open_dir_path(directory)
    except FileNotFoundError:
        if os.path.lexists(directory):
            raise
        return []
    try:
        return sorted(os.listdir(fd))
    finally:
        os.close(fd)
