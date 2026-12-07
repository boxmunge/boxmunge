# SPDX-License-Identifier: Apache-2.0
"""The next step a Docker patch alert ends with (docker_patch_outcome). Kept
apart so that the one place of the patch run's reports that reads the
host_patching setting (whether a later window will run again, or only
`docker-patch --now`) is small and listed in tests/test_host_patching.py."""
from __future__ import annotations

from boxmunge.config import ConfigError, load_config
from boxmunge.host_patching import docker_patching
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line


def _mode(paths: BoxPaths) -> tuple[str, str]:
    """("window", ""), ("manual", "") or ("unknown", a sentence saying why host_patching
    cannot be used). Never raises: the alert is still built (notify loads the whole
    config itself, and logs "Alert not sent" when that cannot be read)."""
    try:
        setting = docker_patching(load_config(paths, reads=("host_patching",)))
    except (ConfigError, ValueError) as e:
        return "unknown", (f" The host_patching setting in boxmunge.yml could not be used "
                           f"({line(str(e), 200)}), so it is not known whether boxmunge "
                           f"will try again.")
    return ("manual" if setting.manual else "window"), ""


_STATUS = "sudo boxmunge-server docker-patch --status"
_NOW = "sudo boxmunge-server docker-patch --now"


def next_step(paths: BoxPaths, kind: str) -> str:
    mode, unread = _mode(paths)
    window = mode == "window"
    if kind == "untouched":
        return ("This run did not change any Docker package. Fix the cause above, then "
                + ("boxmunge tries again in the next maintenance window; or run it now: "
                   if window else "run it: ") + _NOW + ". See the state with: " + _STATUS
                + "." + unread)
    if kind == "changed":
        return ("This run changed Docker packages and could not confirm that everything runs "
                "well on them. boxmunge does not undo this by itself"
                + ("; the next window patches again only if a newer version is available or "
                   "the packages were rolled back" if window else "")
                + ". Check the projects with: boxmunge status. See the Docker state with: "
                + _STATUS + ". If the message above gives a command, it is the way back."
                + unread)
    return ("Docker is back on its previous packages, and the projects were restarted and "
            "checked running again. "
            + ("boxmunge tries the patch again in the next maintenance window; see what is "
               "pending with: " if window else
               "To try again run: " + _NOW + ". See what is pending with: ") + _STATUS
            + "." + unread)
