# SPDX-License-Identifier: Apache-2.0
"""Migration-side guard for plugin, UI and app-key state."""
from __future__ import annotations

import os
import stat

import yaml

from pathlib import Path

from boxmunge.paths import BoxPaths
from boxmunge.userns.preflight_checks import Report


_PLUGIN_BYTES = 1024 * 1024
# 0.13's paths.PLUGIN_PROJECT_STAGE, where plugin installs stage a project.
_PLUGIN_PROJECT_STAGE = ".boxmunge-plugin-provision"


def _plugin_registrations(path: Path):
    # config/ is root's; pin the entry without following a link and never
    # block on a FIFO. Inspect and read the same descriptor, within a bound.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("not a regular file with one link")
        data = stream.read(_PLUGIN_BYTES + 1)
    if len(data) > _PLUGIN_BYTES:
        raise ValueError(f"larger than {_PLUGIN_BYTES} bytes")
    return yaml.safe_load(data.decode("utf-8"))


def ui_state(paths: BoxPaths, report: Report) -> None:
    """Report each kind of state separately, including unreadable state."""
    plugins = paths.config / "plugins.yml"
    if os.path.lexists(plugins):
        try:
            doc = _plugin_registrations(plugins)
            # Schema metadata alone is harmless; any registrations or grants
            # (including an unfamiliar future shape) close the rollback window.
            if isinstance(doc, dict):
                registries = {"plugins", "registrations", "grants"}
                active = (bool(set(doc) - registries - {"version"})
                          or any(doc.get(k) for k in registries))
            elif doc is None or isinstance(doc, list):
                active = bool(doc)
            else:
                raise ValueError("registrations must be a mapping or list")
            if active:
                _refuse(report, str(plugins))
        except (OSError, ValueError, TypeError, yaml.YAMLError) as e:
            _refuse(report, f"{plugins} (cannot inspect: {e})")
    # Everything 0.13's ui teardown removes (boxmunge.ui_state there): a
    # partial setup leaves keys or runtime state without ui.json.
    for leftover in (*(paths.config / name for name in (
            "ui.json", "ui-admission.key", "ui-admission.pub", "ui-proof.key", "ui-proxy.key",
            "ui-state")),
            paths.caddy_sites / "boxmunge-ui.conf", paths.root / "gate" / "runtime",
            paths.projects / _PLUGIN_PROJECT_STAGE):
        if os.path.lexists(leftover):
            _refuse(report, str(leftover))
    keys = paths.config / "app-keys"
    if os.path.lexists(keys):
        try:
            if keys.is_symlink() or not keys.is_dir() or any(keys.iterdir()):
                _refuse(report, str(keys))
        except OSError as e:
            _refuse(report, f"{keys} (cannot inspect: {e})")


def _refuse(report: Report, what: str) -> None:
    report.refusals.append(
        f"{what} exists; the migration and its rollback run only on a box with no plugins, "
        "UI or app keys. Remove them (plugin remove, ui app-keys remove, ui teardown) first.")


def require_no_ui_state(paths: BoxPaths) -> None:
    from boxmunge.userns.preflight import PreflightRefused
    report = Report()
    ui_state(paths, report)
    if not report.ok:
        raise PreflightRefused(report)
