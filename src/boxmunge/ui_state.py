# SPDX-License-Identifier: Apache-2.0
"""UI state removed by teardown."""
import os

from boxmunge.fs_walk import open_dir_path
from boxmunge.paths import PLUGIN_PROJECT_STAGE


def files(paths):
    """The UI's config files. Its Caddy sites are ui_sites' to remove."""
    return tuple(paths.config / name for name in (
        "ui.json", "ui-admission.key", "ui-admission.pub", "ui-proof.key", "ui-proxy.key", "plugins.yml",
        "ui-claim.json"))


def directories(paths):
    return (paths.config / "ui-state", paths.root / "gate" / "runtime",
            paths.projects / PLUGIN_PROJECT_STAGE)


def app_key_names(paths):
    """Every entry blocks teardown, including partial keys."""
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
