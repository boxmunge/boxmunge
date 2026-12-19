# SPDX-License-Identifier: Apache-2.0
"""Set or clear the off-site remote: the one code path for `backup-remote
set` and the dashboard's setup helper.

`apply` proves the remote first (offsite_probe), and only then writes the
rclone section and boxmunge.yml's keys, each atomically with the file's
owner and mode kept. A failed probe writes nothing. The caller supplies
what differs between a terminal and the dashboard: whether to replace a
remote set now (`confirm`), whether to go on into a path that already
holds entries (`occupied`), and what to say before the probe (`announce`).
Nothing here prints but the write and probe warnings, on stderr.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Callable, NoReturn

from boxmunge.config import ConfigError, check_text, load_config
from boxmunge.log import log_error, log_operation
from boxmunge.offsite_config_edit import EditError, with_remote
from boxmunge.offsite_probe import Occupied, ProbeDeclined, ProbeError, probe
from boxmunge.offsite_remote import (
    DEFAULT_NAME, RemoteSpec, is_inline, mask, remove_section, replace_section, sections,
    split_remote,
)
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import LIFECYCLE_EXTERNAL
from boxmunge.settings_files import Refused, held, stat_and_text, write

COMPONENT = "backup-remote"
HAND_EDIT = "OPERATIONS.md, 'Setting up off-site backup by hand'"


@dataclass(frozen=True)
class Applied:
    replaced: bool
    left_behind: str | None


def describe(spec: RemoteSpec) -> str:
    retention = (f"snapshots older than {spec.max_age} are deleted by backup-sync"
                 if spec.max_age else "the bucket's own lifecycle rule expires snapshots")
    return f"{spec.backup_remote} ({spec.backend}, key ID {mask(spec.key_id)}); {retention}"


def replacing(paths: BoxPaths, current: str, spec: RemoteSpec, conf_text: str) -> list[str]:
    """What setting `spec` replaces, one line each; empty when nothing."""
    lines = []
    if current and current != spec.backup_remote:
        shown = "an inline rclone connection string" if is_inline(current) else current
        lines.append(f"backup_remote is {shown} (snapshots already there are not moved)")
    old = sections(conf_text).get(spec.name)
    if old is not None:
        lines.append(f"{paths.rclone_config} has a [{spec.name}] section "
                     f"(type {old.get('type', 'unset')}); it is replaced")
    return lines


def _checked_yml(paths: BoxPaths, yml_text: str, values: dict) -> str:
    try:
        new_yml = with_remote(yml_text, values)
    except EditError as e:
        raise Refused(f"{paths.config_file} cannot be edited safely: {e}. Change the remote "
                      f"by hand ({HAND_EDIT})") from e
    try:
        check_text(yml_text, paths.config_file)
    except ConfigError as e:
        raise Refused(f"{paths.config_file} already has a problem, so nothing was changed. "
                      f"Fix it first, then try again: {e}") from e
    try:
        check_text(new_yml, paths.config_file)
    except ConfigError as e:
        raise Refused(f"{paths.config_file} would not be valid with this change, so "
                      f"nothing was changed: {e}") from e
    return new_yml


def apply(paths: BoxPaths, spec: RemoteSpec, *, confirm: Callable[[list[str]], bool],
          occupied: Callable[[str], Occupied], announce: Callable[[], None] = lambda: None,
          expect_version: str | None = None, wait: bool = True,
          deadline: float | None = None) -> Applied | None:
    """Probe the remote and, only when it passes, write both files, under
    the settings lock. None when `confirm` declined. Raises Refused."""
    with held(paths, expect_version, wait=wait):
        conf_st, conf_text = stat_and_text(paths.rclone_config)
        yml_st, yml_text = stat_and_text(paths.config_file)
        current = load_config(paths).get("backup_remote") or ""
        new_yml = _checked_yml(paths, yml_text, {
            "backup_remote": spec.backup_remote, "backup_remote_max_age": spec.max_age,
            "backup_remote_lifecycle": LIFECYCLE_EXTERNAL if spec.lifecycle_external else None})
        replaced = replacing(paths, current, spec, conf_text)
        if replaced and not confirm(replaced):
            return None
        announce()
        try:
            result = probe(paths, spec, occupied(current), deadline=deadline)
        except ProbeDeclined as e:
            raise Refused(f"nothing was changed: {e}") from e
        except ProbeError as e:
            log_error(COMPONENT, f"remote {spec.backup_remote} failed its probe; nothing "
                                 f"changed: {e}", paths)
            raise Refused(f"the remote failed its check, so nothing was changed: {e}") from e
        new_conf = replace_section(conf_text, spec.name, spec.section())
        write(paths.rclone_config, conf_st, new_conf, stat.S_IMODE(conf_st.st_mode) & 0o640)
        try:
            write(paths.config_file, yml_st, new_yml, stat.S_IMODE(yml_st.st_mode))
        except OSError as e:
            _put_back(paths, conf_st, conf_text, e)
    log_operation(COMPONENT, f"off-site remote set: {describe(spec)}", paths, detail={
        "remote": spec.backup_remote, "backend": spec.backend,
        "replaced": bool(replaced), "max_age": spec.max_age,
        "lifecycle_external": spec.lifecycle_external})
    return Applied(replaced=bool(replaced), left_behind=result.left_behind)


def clear(paths: BoxPaths, *, expect_version: str | None = None,
          wait: bool = True) -> bool:
    """Unset backup_remote and its retention keys. The rclone section goes
    too when it is boxmunge's own ([offsite]); a hand-written one is kept.
    Snapshots already off-site stay. Returns whether a section was removed."""
    with held(paths, expect_version, wait=wait):
        conf_st, conf_text = stat_and_text(paths.rclone_config)
        yml_st, yml_text = stat_and_text(paths.config_file)
        current = load_config(paths).get("backup_remote") or ""
        new_yml = _checked_yml(paths, yml_text, {
            "backup_remote": "", "backup_remote_max_age": None, "backup_remote_lifecycle": None})
        name = "" if is_inline(current) else split_remote(current)[0]
        drop = name == DEFAULT_NAME and name in sections(conf_text)
        if drop:
            write(paths.rclone_config, conf_st, remove_section(conf_text, name),
                  stat.S_IMODE(conf_st.st_mode) & 0o640)
        try:
            write(paths.config_file, yml_st, new_yml, stat.S_IMODE(yml_st.st_mode))
        except OSError as e:
            if drop:
                _put_back(paths, conf_st, conf_text, e)
            raise Refused(f"{paths.config_file} could not be written ({e}); nothing "
                          f"changed") from e
    log_operation(COMPONENT, "off-site remote cleared", paths,
                  detail={"was_set": bool(current), "section_removed": drop})
    return drop


def _put_back(paths: BoxPaths, conf_st: os.stat_result, conf_text: str,
              cause: OSError) -> NoReturn:
    """boxmunge.yml was not written: rclone.conf goes back to what it was."""
    try:
        write(paths.rclone_config, conf_st, conf_text, stat.S_IMODE(conf_st.st_mode))
    except OSError as e:
        raise Refused(f"{paths.config_file} could not be written ({cause}), and "
                      f"{paths.rclone_config}, already changed, could not be put back "
                      f"({e}). Check both files by hand") from e
    raise Refused(f"{paths.config_file} could not be written ({cause}); "
                  f"{paths.rclone_config} was put back as it was. Nothing changed") from cause
