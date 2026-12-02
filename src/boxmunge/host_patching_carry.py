# SPDX-License-Identifier: Apache-2.0
"""Carry a box's --no-auto-updates over to Docker patching, at the upgrade.

A box installed with --no-auto-updates has no /etc/apt/apt.conf.d/
20auto-upgrades: that file is how the host records the choice. Its
boxmunge.yml predates host_patching, so the default (patching in the window)
would apply. The upgrade's apply writes the same block a fresh install with
that flag gets instead, saying where it came from; `health` then warns while
a Docker update is pending. A boxmunge.yml that has a host_patching block
already is the operator's word, and is left alone.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

import yaml

from boxmunge.config import ConfigError, yaml_position
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.os_updates import AUTO_UPGRADES_CONF
from boxmunge.paths import BoxPaths

BLOCK = """
# Carried over by the 0.12 upgrade from --no-auto-updates (this box has no
# /etc/apt/apt.conf.d/20auto-upgrades), so boxmunge does not patch Docker
# Engine, containerd and runc either; health warns while an update is pending.
# Remove this block to have them patched nightly in the window (OPERATIONS.md,
# "Docker patching").
host_patching:
  docker: manual
  accept_unpatched_docker: true
"""


def carry_over_no_auto_updates(paths: BoxPaths, conf: Path | None = None) -> bool:
    """Write the held block when the box has no automatic updates (no
    `conf`, AUTO_UPGRADES_CONF by default) and no host_patching block yet;
    True when it was written. Raises ConfigError."""
    if os.path.lexists(conf or AUTO_UPGRADES_CONF):
        return False
    try:
        text = read_text_nofollow(paths.config_file)
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Config is not valid YAML: {paths.config_file}"
                          f"{yaml_position(e)}") from e
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"Cannot read config {paths.config_file}: {e}") from e
    if not isinstance(doc, dict):
        raise ConfigError(f"Config is not a YAML mapping: {paths.config_file}")
    if "host_patching" in doc:
        return False
    st = os.lstat(paths.config_file)
    atomic_write_bytes(paths.config_file, (text.rstrip("\n") + "\n" + BLOCK).encode(),
                       mode=stat.S_IMODE(st.st_mode), owner=(st.st_uid, st.st_gid))
    return True
