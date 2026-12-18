# SPDX-License-Identifier: Apache-2.0
"""The dashboard starter follows the running release.

`ui enable` installs boxmunge's signed dashboard-starter at the running
release's version. A platform upgrade, or a rollback, changes that version;
this brings an installed starter whose publisher pin and image repository are
the platform's (ui_enable.existing_starter) to it, through ui enable's own
install path. Only the plugin is reinstalled: DNS, the auth host, consent and
grants are left as they are, and its host and data are kept.

Two callers, both root: the upgrade's apply on the new release's code
(`update`; a rollback re-applies the older release, which brings the starter
back to that version), and root's five-minute health tick (`tick`), which
retries a failed attempt once RETRY has passed. A failure never fails the
upgrade: it is recorded in root's upgrade-root/, logged, and named with its
retry time by the dashboard-version health check.
"""
from __future__ import annotations

import contextlib
import io
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from boxmunge import ui_enable
from boxmunge.lock_file import LockBusy, root_lock_bounded
from boxmunge.log import log_operation, log_warning
from boxmunge.root_record import RecordError, read_json, write_json

COMPONENT = "dashboard-update"
RETRY = timedelta(hours=1)
_WHAT = "the dashboard update record"


def record_path(paths):
    return paths.upgrade_root / "starter-update.json"


@dataclass(frozen=True)
class Outcome:
    status: str          # updated, current, skipped or failed
    line: str | None     # the caller's one output line, if any; a failure's is the log's echo


def read_record(paths) -> dict:
    """The last failed attempt ({version, from, why, at, next}), or {}.
    Raises RecordError, or PermissionError when not run as root."""
    doc = read_json(paths, record_path(paths), _WHAT)
    if doc and not (all(isinstance(doc.get(k), str) for k in ("version", "from", "why", "at", "next"))
                    and set(doc) == {"version", "from", "why", "at", "next"}):
        raise RecordError(f"{record_path(paths)} is not {{version, from, why, at, next}}")
    if doc:
        _utc(doc["next"])
    return doc


def _utc(text: str) -> datetime:
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        raise RecordError(f"{text!r} is not an ISO time") from None
    if stamp.tzinfo is None:
        raise RecordError(f"{text!r} has no time zone")
    return stamp


def _clear(paths) -> None:
    """Empty the record (as backup_adopt does), only when it holds one."""
    try:
        if not read_record(paths):
            return
    except RecordError:
        pass   # a record that cannot be read is replaced by an empty one
    write_json(paths, record_path(paths), {}, _WHAT)


def _ui_plugins(paths) -> list[str]:
    """Names of every installed ui-role plugin."""
    if not (paths.config / "plugins.yml").exists():
        return []
    return sorted(name for name, entry in ui_enable.PluginStore(paths).entries().items()
                  if (entry["release"] or {}).get("role") == "ui")


def _reason(exc: BaseException) -> str:
    from boxmunge.starter_registry import RegistryProbeError
    text = ui_enable._clause(exc) or type(exc).__name__
    if isinstance(exc, RegistryProbeError):
        if exc.unavailable:
            return f"this release's dashboard image is not published yet ({text})"
        if exc.unreachable:
            return f"this box cannot reach {', '.join(exc.unreachable)} ({text})"
    return text


def update(paths, now: datetime | None = None) -> Outcome:
    """Bring the platform-pinned starter to the running release's version.
    Never raises for a failed install: it is recorded, logged, and given
    back as a one-line Outcome. The caller holds upgrade.lock (the shim does,
    for the apply)."""
    pin = ui_enable.DASHBOARD_STARTER_PIN
    if pin is None:
        ui = _ui_plugins(paths)
        return Outcome("skipped", f"INFO: Dashboard {', '.join(ui)} left as it is: this build is a "
                                  f"development version with no published dashboard image." if ui else None)
    existing = ui_enable.existing_starter(paths, pin)
    if existing is None:
        _clear(paths)
        ui = _ui_plugins(paths)
        return Outcome("skipped", f"INFO: Dashboard {', '.join(ui)} left as it is: it is not the "
                                  f"dashboard boxmunge publishes, so upgrades do not update it." if ui else None)
    if ui_enable.is_current(existing, pin):
        _clear(paths)
        return Outcome("current", None)
    previous = existing["release"].get("version") or "unknown"
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output):
            ui_enable.probe_starter_registry(pin.version)
            ui_enable.install_starter(paths, pin, existing["host"])
    except Exception as exc:  # noqa: BLE001 -- a dashboard update must never fail an upgrade
        return _failed(paths, pin, previous, _reason(exc), output.getvalue(), now)
    _clear(paths)
    change = (f"updated from {previous} to {pin.version}" if previous != pin.version
              else f"reinstalled at {pin.version}; its last update had not finished")
    # The install's audit record logs it; the caller prints this one line.
    return Outcome("updated", f"Dashboard {change}.")


def _failed(paths, pin, previous, why, output, now) -> Outcome:
    at = now or datetime.now(timezone.utc)
    retry = at + RETRY
    try:
        write_json(paths, record_path(paths), {"version": pin.version, "from": previous, "why": why,
                                               "at": at.isoformat(), "next": retry.isoformat()}, _WHAT)
    except (OSError, RecordError) as exc:
        # The health tick still retries: no record means it is due.
        why = f"{why}; the retry record could not be written either ({ui_enable._clause(exc)})"
    # The log echoes this to stderr: it is the failure's one output line.
    span = f"from {previous} to {pin.version}" if previous != pin.version else f"to {pin.version}"
    log_warning(COMPONENT, f"Dashboard update {span} failed: {why}. The "
                f"platform upgrade goes on; boxmunge retries it automatically from {retry:%H:%M} UTC.",
                paths, detail={"output": output[-4000:]} if output else None)
    return Outcome("failed", None)


def tick(paths, now: datetime | None = None) -> None:
    """Root's health tick: update the starter when it differs from the
    running release and no failed attempt is waiting out RETRY. Waits,
    silently, while an upgrade holds upgrade.lock or the platform is not
    stable (probation): the health check says the update is pending."""
    pin = ui_enable.DASHBOARD_STARTER_PIN
    if pin is None:
        return
    existing = ui_enable.existing_starter(paths, pin)
    if existing is None or ui_enable.is_current(existing, pin):
        _clear(paths)
        return
    now = now or datetime.now(timezone.utc)
    try:
        record = read_record(paths)
    except RecordError:
        record = {}  # rewritten by this attempt
    if record and record["version"] == pin.version and now < _utc(record["next"]):
        return
    from boxmunge.plugin_store import require_stable_platform
    try:
        require_stable_platform(paths)
    except ValueError:
        return
    try:
        with root_lock_bounded(paths, paths.upgrade_lock, time.monotonic()):
            outcome = update(paths, now)
    except LockBusy:
        return
    if outcome.status == "updated":
        log_operation(COMPONENT, outcome.line, paths)
