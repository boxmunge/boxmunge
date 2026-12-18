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
retry time by the dashboard-version health check. A failure after the new
version was registered has withdrawn the old dashboard, so the previous
version is put back at once through the same install path.
"""
from __future__ import annotations

import contextlib
import io
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from boxmunge import ui_enable
from boxmunge.lock_file import LockBusy, root_lock_bounded
from boxmunge.log import log_operation, log_warning
from boxmunge.root_record import RecordError, read_json, write_json
from boxmunge.state import StateError, read_state, write_state

COMPONENT = "dashboard-update"
RETRY = timedelta(hours=1)
_WHAT = "the dashboard update record"
# Said wherever a retry time is given for a dashboard that still runs: the
# tick does not update a running dashboard while an upgrade is on probation.
AFTER_PROBATION = "and once the upgrade's health checks have finished"


def record_path(paths):
    return paths.upgrade_root / "starter-update.json"


def spacing_path(paths):
    """Fallback for retry spacing alone when root's record cannot be
    written. In deploy-writable state/, so trusted for nothing else, and
    honoured for at most RETRY from now."""
    return paths.state / "starter-update-spacing.json"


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
        parse_utc(doc["next"])
    return doc


def parse_utc(text: str) -> datetime:
    try:
        stamp = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        raise RecordError(f"{text!r} is not an ISO time") from None
    if stamp.tzinfo is None:
        raise RecordError(f"{text!r} has no time zone")
    return stamp


def _clear(paths) -> None:
    """Empty the record and the spacing marker (as backup_adopt empties its
    record), each only when it holds something. A record that cannot be read
    is replaced by an empty one; one that cannot be written is left to the
    next attempt."""
    try:
        try:
            held = bool(read_record(paths))
        except RecordError:
            held = True
        if held:
            write_json(paths, record_path(paths), {}, _WHAT)
    except (OSError, RecordError):
        pass
    try:
        if read_state(spacing_path(paths)):
            write_state(spacing_path(paths), {})
    except (OSError, StateError):
        pass


def _spaced_until(paths, now: datetime) -> datetime | None:
    """The spacing marker's next attempt, if it is within RETRY of now."""
    try:
        when = parse_utc(read_state(spacing_path(paths)).get("next"))
    except (OSError, StateError, RecordError):
        return None
    return when if now < when <= now + RETRY else None


def _ui_plugins(paths) -> list[str]:
    """Names of every installed ui-role plugin."""
    if not (paths.config / "plugins.yml").exists():
        return []
    return sorted(name for name, entry in ui_enable.PluginStore(paths).entries().items()
                  if (entry["release"] or {}).get("role") == "ui")


def _reason(exc: BaseException) -> str:
    from boxmunge.plugin_lifecycle import InstallFailed
    from boxmunge.starter_registry import RegistryProbeError
    if isinstance(exc, InstallFailed) and exc.__cause__ is not None:
        # Its message adds the manual ways on; this update retries by itself.
        exc = exc.__cause__
    text = ui_enable._clause(exc) or type(exc).__name__
    if isinstance(exc, RegistryProbeError):
        if exc.unavailable:
            return f"this release's dashboard image is not published yet ({text})"
        if exc.unreachable:
            return f"this box cannot reach {', '.join(exc.unreachable)} ({text})"
    return text


def update(paths, now: datetime | None = None, *, repair_failed: bool = False) -> Outcome:
    """Bring the platform-pinned starter to the running release's version.
    Never raises for a failed install: it is recorded, logged, and given
    back as an Outcome. The caller holds upgrade.lock (the shim does, for
    the apply). repair_failed: the tick's retry of a failed install during
    probation (PluginManager.install)."""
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
            ui_enable.install_starter(paths, pin, existing["host"], repair_failed=repair_failed)
    except Exception as exc:  # noqa: BLE001 -- a dashboard update must never fail an upgrade
        why = _reason(exc)
        if existing["phase"] == "active" and previous != pin.version:
            why += _restore(paths, pin, existing, previous, output)
        return _failed(paths, pin, previous, why, output.getvalue(), now)
    _clear(paths)
    change = (f"updated from {previous} to {pin.version}" if previous != pin.version
              else f"reinstalled at {pin.version}; its last update had not finished")
    # The install's audit record logs it; the caller prints this one line.
    return Outcome("updated", f"Dashboard {change}.")


def _restore(paths, pin, existing, previous, output) -> str:
    """After a failed update of a running dashboard: when the failure came
    after the new version was registered (the old one is withdrawn), put
    `previous` back with the same publisher pin. Returns what happened, to
    add to the failure's reason."""
    after = ui_enable.existing_starter(paths, pin)
    if after is None or after["phase"] == "active":
        return ""   # nothing was withdrawn: the previous version still runs
    try:
        with contextlib.redirect_stdout(output):
            ui_enable.install_starter(paths, replace(pin, version=previous), existing["host"])
    except Exception as exc:  # noqa: BLE001 -- reported in the failure's line and record
        return (f"; putting {previous} back failed too ({_reason(exc)}), so the dashboard is down "
                f"until a retry succeeds")
    return f"; {previous} was put back and keeps running"


def _failed(paths, pin, previous, why, output, now) -> Outcome:
    at = now or datetime.now(timezone.utc)
    retry = at + RETRY
    try:
        write_json(paths, record_path(paths), {"version": pin.version, "from": previous, "why": why,
                                               "at": at.isoformat(), "next": retry.isoformat()}, _WHAT)
    except (OSError, RecordError) as exc:
        why = f"{why}; the retry record could not be written either ({ui_enable._clause(exc)})"
        _space(paths, retry)
    after = ui_enable.existing_starter(paths, pin)
    running = after is not None and after["phase"] == "active"
    span = f"from {previous} to {pin.version}" if previous != pin.version else f"to {pin.version}"
    # The log echoes this to stderr: it is the failure's one output line.
    log_warning(COMPONENT, f"Dashboard update {span} failed: {why}. The platform upgrade goes on; "
                f"boxmunge retries it automatically from {retry:%H:%M} UTC"
                f"{' ' + AFTER_PROBATION if running else ''}.",
                paths, detail={"output": output[-4000:]} if output else None)
    return Outcome("failed", None)


def _space(paths, retry: datetime) -> None:
    """The spacing marker, when root's record cannot be written; if the
    marker cannot be written either, every tick retries, logged once a day."""
    try:
        write_state(spacing_path(paths), {"next": retry.isoformat()})
    except OSError as exc:
        from boxmunge.commands.check_all import _first_today
        cause = "dashboard update retry spacing unavailable"
        if _first_today(paths, cause):
            log_warning(COMPONENT, f"{cause} ({ui_enable._clause(exc)}): each health tick retries "
                        f"the update until it succeeds", paths)


def tick(paths, now: datetime | None = None) -> None:
    """Root's health tick: update the starter when it differs from the
    running release and no failed attempt is waiting out RETRY. Waits,
    silently, while an upgrade holds upgrade.lock, and while the platform is
    not stable (probation) unless the starter's last install failed: that one
    is down already, so a retry cannot make things worse."""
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
    if record and record["version"] == pin.version and now < parse_utc(record["next"]):
        return
    if not record and _spaced_until(paths, now):
        return
    repair_failed = existing["phase"] == "failed"
    if not repair_failed:
        from boxmunge.plugin_store import require_stable_platform
        try:
            require_stable_platform(paths)
        except ValueError:
            return
    try:
        with root_lock_bounded(paths, paths.upgrade_lock, time.monotonic()):
            outcome = update(paths, now, repair_failed=repair_failed)
    except LockBusy:
        return
    if outcome.status == "updated":
        log_operation(COMPONENT, outcome.line, paths)
