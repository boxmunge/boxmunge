# SPDX-License-Identifier: Apache-2.0
"""B-01: every reader of a deploy-writable state/ file goes through
fs_nofollow.read_text_nofollow. Root runs these (the health timer's
check-all, the scan, auto-update), and deploy can put anything at the
names: a FIFO must be refused without blocking, a symlink must not be read
through, and a file past the size cap must not be read into memory.

Each reader is given a valid record at its own name first (the baseline);
the same record behind a symlink must then not give the same answer, and a
FIFO there must not block. A link whose target is gone is not "no record":
each reader refuses it, or does what it does with a record it cannot read
(see `dangling` on each row), never what it does when nothing is there
(fs_nofollow.read_text_nofollow_or_none is the one existence rule).

test_root_reader_inventory.py keeps the rows complete: every call of a
read helper in src/ is exercised by a row here or named there."""
from __future__ import annotations

import json
import logging
import os
import shutil
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from boxmunge.api import admission, ceremonies, login_challenges, passkeys, plans, sessions, plugin_grants, ui_keys
from boxmunge.api.registry import Registry

from boxmunge import (
    bind_mounts, bind_sources, compose_up_steps, data_dirs, fs_nofollow, fs_walk, image_pins,
    overlay_stamp, overlay_users, pause, release, release_txn, run_as, staged_release,
    upgrade_state, user_drift,
)
from boxmunge import ui_config
from boxmunge import plugin_host, app_keys
from boxmunge.api import job_writer, ui_digest, root_state, wall_sessions
from boxmunge.api import plugin_wall
from boxmunge.api.job_events import EventLog
from boxmunge.api.job_retention import JOB_RETAIN_COUNT, prune
from boxmunge.api.jobs import JobStore
from boxmunge.api.worker_identity import WorkerIdentity
from boxmunge.backup_evidence import project_evidence, sync_evidence
from boxmunge.bind_sources import read_record
from boxmunge.blocked_update import read_blocked_state
from boxmunge.commands.security_scan_inputs import project_suppressions_path
from boxmunge.container_update_targets import TargetStateError, read_target_state
from boxmunge.cve import (
    autofix_record, breaker, exploited, fix_grace, kev, kev_corrections, kev_enisa, kev_source_history,
    kev_watch_state, kev_withdrawals, quarantine, scan_cache, scan_state, suppression_record,
    suppressions,
)
from boxmunge import prerelease_notice
from boxmunge.discovery_freshness import stale_discovery_warning
from boxmunge.health_checks.backup_freshness import check_backup_freshness
from boxmunge.health_checks.container_updates import check_container_updates
from boxmunge.health_checks.jobs_runner import check_jobs_runner
from boxmunge.notify import _unconfigured_logged_recently
from boxmunge.os_update_alert import read_os_update_state
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import read_registry, unfinished_removals
from boxmunge.project_alerts import alert_state, alert_once
from boxmunge import blocklisted_update, manual_update, release_track, start_alerts
from boxmunge.state import StateError, read_state
from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.inflight import read_inflight
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain import trust_notices
from tests.api.fakes import registry_results

P = "myapp"
NOW = datetime.now(timezone.utc)
ISO = NOW.isoformat()


Outcome = tuple[str, Any]   # ("value", v) or ("raised", type name)


def _refused(outcome: Outcome, _paths: BoxPaths) -> bool:
    return outcome[0] == "raised"


class _Logged(logging.Handler):
    """Every boxmunge log message of the running test, as emitted. Read
    from here, not from the shared log file, whose handler drops a write it
    cannot make under load rather than fail its caller."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())

    def has(self, text: str) -> bool:
        return any(text in m for m in self.messages)


_LOGGED = _Logged()


@pytest.fixture(autouse=True)
def _capture_log_messages():
    _LOGGED.messages.clear()
    logger = logging.getLogger("boxmunge")
    logger.addHandler(_LOGGED)
    try:
        yield
    finally:
        logger.removeHandler(_LOGGED)


def _logged_unreadable(outcome: Outcome, _paths: BoxPaths, value: Any) -> bool:
    """An alert throttle: a record it cannot read means "not alerted yet"
    (the alert goes out and the record is rewritten), said in the log."""
    return outcome == ("value", value) and _LOGGED.has("unreadable")


@dataclass(frozen=True)
class Reader:
    name: str
    path: Callable[[BoxPaths], Path]
    record: Any                       # what a valid file there holds: text, or JSON of it
    read: Callable[[BoxPaths], Any]   # the reader, as root calls it
    # Whether its outcome with a dangling link at the name is the specified one.
    dangling: Callable[[Outcome, BoxPaths], bool] = _refused


def _live_ref(paths: BoxPaths) -> Any:
    """With no live.json, the deploy record names the release (projects
    deployed before .releases/); a dangling live.json must not fall to it."""
    _write(paths.project_deploy_state(P), {"current_ref": "v0"})
    return release.live_ref(paths, P)


def _previous_release(paths: BoxPaths) -> Any:
    release.previous_dir(paths, P).mkdir(parents=True, exist_ok=True)
    return release.load_previous_release(paths, P)


def _backup_freshness(paths: BoxPaths) -> str:
    """The check reads the records of deployed projects only."""
    paths.project_dir(P).mkdir(parents=True, exist_ok=True)
    paths.project_manifest(P).write_text("project: myapp\n")
    return check_backup_freshness(paths).detail


JOB_ID = "01J" + "A" * 23
JOB = {"id": JOB_ID, "action": "project.deploy", "principal": "plugin:webui", "project": P,
       "state": "succeeded", "created_at": "2026-10-14T01:00:00Z",
       "started_at": "2026-10-14T01:00:05Z", "finished_at": "2026-10-14T01:01:30Z",
       "error": None, "result": None, "params": "{}", "worker": None}
JOB_EVENT = json.dumps({"seq": 1, "ts": "2026-10-14T01:00:06Z", "type": "log", "message": "m"}) + "\n"


QUEUED_JOB = {**JOB, "state": "queued", "started_at": None, "finished_at": None}


def _claim(paths: BoxPaths) -> Any:
    return job_writer.claim(paths, JOB_ID, WorkerIdentity("boot", 1, 1), NOW)


def _jobs(paths: BoxPaths) -> JobStore:
    return JobStore(paths, result_schemas=registry_results)


def _prune_oldest(paths: BoxPaths) -> list[str]:
    """The job at the row's name is the oldest of 201 finished jobs, so it is
    pruned if (and only if) its record is read. The record is put back, as the
    harness moves it around after a read."""
    for n in range(JOB_RETAIN_COUNT):
        job_id = f"01J{n:023d}"
        stamp = (NOW - timedelta(minutes=n)).isoformat()
        (paths.jobs_dir / f"{job_id}.json").write_text(
            json.dumps({"id": job_id, "state": "succeeded", "finished_at": stamp}))
    name = paths.jobs_dir / f"{JOB_ID}.json"
    kept = name.read_text() if name.is_file() and not name.is_symlink() else None
    deleted = prune(paths, NOW)
    if kept is not None and not name.exists():
        name.write_text(kept)
    return deleted


def _jobs_runner(paths: BoxPaths) -> str:
    """The check's detail, with the path unit active (systemctl is faked)."""
    active = {"boxmunge-jobs.path": {"ActiveState": "active", "Result": "success"}}
    return check_jobs_runner(paths, show=lambda: active, now=NOW).detail


def _event_log_resumed(paths: BoxPaths) -> int:
    """The worker reopening a job's event log numbers on from its last line."""
    log = EventLog(paths, JOB_ID)
    try:
        return log.log("m")
    finally:
        log.close()


def _alerted(paths: BoxPaths) -> bool:
    sent: list[str] = []
    import boxmunge.project_alerts as pa
    real = pa.notify
    pa.notify = lambda *a, **k: sent.append("x") or True  # type: ignore[assignment]
    try:
        alert_once(paths, P, "production-down", {"k": 1}, title="t", message="m", component="c")
    finally:
        pa.notify = real  # type: ignore[assignment]
    return bool(sent)


_PIN_REF = f"boxmunge.invalid/{P}/web:autofix-aaaaaaaaaaaa"
_PINS = {"version": 1, "pins": [{"service": "web", "ref": _PIN_REF,
                                 "image_id": "sha256:" + "a" * 64, "reason": "autofix"}]}


_PATCHES = {"version": 1, "records": [{
    "project": P, "service": "web", "base_ref": "nginx:1.27", "base_digest": "sha256:" + "b" * 64,
    "patched_ref": _PIN_REF, "patched_image_id": "sha256:" + "a" * 64,
    "packages": [{"name": "openssl", "before": "1", "after": "2"}], "cves": ["CVE-1"],
    "created_at": "2026-10-14T01:00:00+00:00", "trigger": "urgent"}]}


def _pinned_start(paths: BoxPaths) -> Any:
    """What a production start of web finds wrong with its pinned image."""
    pins = paths.project_image_pins(P)
    if os.path.lexists(pins):
        pins.unlink()  # the inventory leaves a link at every row's name
    _write(pins, _PINS)
    return image_pins.pinned_image_problem(paths, P, paths.project_compose_override(P),
                                           {"web"}, switching=False)


_LEDGER = {"version": 1, "target": P, "bases": {}, "untracked": {}, "services": {"db": {
    "ref": "postgres:16-alpine", "repository": "docker.io/library/postgres",
    "approved": {"digest": "sha256:" + "a" * 64, "how": "deploy", "at": "2026-12-01T03:10:00Z"},
    "image_id": "sha256:" + "b" * 64,
    "seen": [{"digest": "sha256:" + "a" * 64, "first_seen": "2026-12-01T03:10:00Z",
              "last_seen": "2026-12-01T03:10:00Z"}],
    "last_failed": None, "verified": None}}}
_SLOT_DIGESTS = {"version": 1, "pull": True, "digests": {
    "version": 1, "bases": {}, "written": [], "untracked": {}, "unpinned": [], "local": [],
    "images": {"db": {
        "ref": "postgres:16-alpine", "repository": "docker.io/library/postgres",
        "digest": "sha256:" + "a" * 64, "image_id": "sha256:" + "b" * 64}}}}
_INFLIGHT = {"version": 1, "target": P, "started_at": "2026-12-01T03:10:00Z", "services": {
    "db": {"digest": "sha256:" + "c" * 64, "how": "cooldown", "approved": _LEDGER["services"]["db"]["approved"],
           "image_id": "sha256:" + "b" * 64, "last_failed": None, "failed": False}}}
_DECISIONS = {"version": 1, "decisions": [{
    "id": JOB_ID, "kind": "pin", "project": P, "service": "db",
    "repository": "docker.io/library/postgres", "digest": "sha256:" + "a" * 64,
    "identity": None, "reason": "r", "attestation": None, "actor": "operator",
    "created_at": "2026-12-01T03:10:00Z", "name": None}]}


_ADMISSION_JOB = {"id": "01J00000000000000000000000", "action": "project.backup",
                  "principal": "plugin:dashboard", "params": "{}"}


READERS = [
    Reader("app public key metadata", lambda p: p.state / "app-public-keys" / P / "keys.json", {},
           lambda p: app_keys.AppKeys(p, owner=os.getuid())._read(p.state / "app-public-keys" / P / "keys.json")),
    Reader("plugin Caddy network model", lambda p: p.caddy / "compose.yml",
           {"services": {"caddy": {"networks": ["boxmunge-proxy"]}}},
           lambda p: plugin_host._read_caddy(p.caddy / "compose.yml", owner=os.getuid())),
    Reader("UI approval digest", lambda p: root_state.path(p, "ui-digest.json"),
           {"version": 1, "approvals": {}}, lambda p: ui_digest.read(p)),
    Reader("UI configuration", lambda p: p.config / "ui.json",
           {"version": 1, "auth_host": "auth.example.com"}, lambda p: ui_config.read(p, owner=os.getuid())),
    Reader("UI public key", lambda p: p.config / "ui-admission.pub", "p" * 32,
           lambda p: ui_keys.key_bytes(p.config / "ui-admission.pub", owner=os.getuid())),
    Reader("status screen sessions", lambda p: root_state.path(p, "ui-walls.json"),
           {"version": 1, "walls": {}, "codes": {}},
           lambda p: wall_sessions.WallSessions(p, credential_active=lambda _: True)._read()),
    Reader("status screen support", lambda p: plugin_wall.path(p, P),
           {"state": "on"}, lambda p: plugin_wall.read(p, P)),
    Reader("browser sessions", lambda p: root_state.path(p, "ui-sessions.json"),
           {"version": 1, "sessions": {}, "codes": {}, "nonces": {}},
           lambda p: sessions.Sessions(p, bytes(32), credential_active=lambda _: True)._read()),
    Reader("plugin registrations", lambda p: p.config / "plugins.yml",
           {"version": 1, "plugins": {}}, lambda p: plugin_grants.PluginGrants(p, owner=os.getuid()).read()),
    Reader("private login MAC key", lambda p: root_state.path(p, "ui-login-key.json"),
           {"version": 1, "key": "a" * 64}, lambda p: login_challenges.Logins(
               p, "auth.example.com", None, lambda: 0)),
    Reader("used login challenges", lambda p: root_state.path(p, "ui-login-used.json"),
           {"version": 1, "used": {}}, lambda p: login_challenges.Logins(
               p, "auth.example.com", None, lambda: 0)._used()),
    Reader("ceremony store", lambda p: root_state.path(p, "ui-ceremonies.json"),
           {"version": 1, "records": {}}, lambda p: ceremonies.Ceremonies(
               p, "auth.box.example.com", Registry(), authorize_resource=lambda *args: None)._read()),
    Reader("passkey store", lambda p: root_state.path(p, "passkeys.json"),
           {"version": 1, "credentials": []}, lambda p: passkeys.PasskeyStore(p)._read()),
    Reader("plan state file", lambda p: p.project_deploy_state(P), {},
           lambda p: plans.file_hash(p.project_deploy_state(P))),
    Reader("job admission", lambda p: p.jobs_dir / "01J00000000000000000000000.admission.json",
           admission.document(_ADMISSION_JOB, {}), lambda p: admission.read(p, _ADMISSION_JOB)),
    Reader("read_state", lambda p: p.project_deploy_state(P), {"current_ref": "v1"},
           lambda p: read_state(p.project_deploy_state(P))),
    Reader("quarantine", lambda p: p.project_quarantine_state(P), {"cve": "CVE-1"},
           lambda p: quarantine.read_quarantine_state(P, p)),
    # A problem either way; the dangling link's names it as unreadable.
    Reader("scan_problem", lambda p: p.project_scan_state(P), {"scanned_at": ISO},
           lambda p: scan_state.scan_problem(p.project_scan_state(P), P, NOW),
           dangling=lambda o, _p: o[0] == "value" and "unreadable" in o[1]),
    Reader("read_scan_state", lambda p: p.project_scan_state(P), {"scanned_at": ISO},
           lambda p: scan_state.read_scan_state(p.project_scan_state(P))),
    Reader("pause", lambda p: p.project_paused_state(P), {"paused_at": ISO},
           lambda p: pause.read_paused_state(P, p)),
    Reader("release live.json", lambda p: p.project_releases(P) / "live.json", {"ref": "v1"},
           _live_ref),
    Reader("release previous.json", lambda p: p.project_releases(P) / "previous.json",
           {"ref": "v0", "data_snapshot": "", "replaced_at": ISO, "replaced_by": "v1"},
           _previous_release),
    Reader("suppressions", lambda p: project_suppressions_path(p, P), {"suppressions": []},
           lambda p: suppressions.load_suppressions(project_suppressions_path(p, P))),
    Reader("suppressions history",
           lambda p: suppressions.history_path_for(project_suppressions_path(p, P)),
           {"removed": []},
           lambda p: suppressions._load_history(
               suppressions.history_path_for(project_suppressions_path(p, P)))),
    Reader("breaker.read_held", breaker.breaker_path, {"held": {P: ["CVE-1"]}},
           breaker.read_held),
    Reader("breaker.alert_pending", breaker.breaker_path, {"held": {}, "alert_pending": True},
           breaker.alert_pending),
    # Specified: a cache it cannot read is an empty, stale catalog that
    # says why (scans report it), not a missing one.
    Reader("kev", lambda p: p.kev_catalog, {"cve_ids": ["CVE-1"], "fetched_at": ISO},
           lambda p: (kev.load_kev(p).cve_ids, kev.load_kev(p).unreadable is not None),
           dangling=lambda o, _p: o == ("value", (frozenset(), True))),
    Reader("kev_withdrawals", lambda p: p.kev_withdrawn,
           {"withdrawn": {"CVE-1": {"source": "cisa", "at": ISO}}},
           kev_withdrawals.load_withdrawals),
    Reader("fix_grace", lambda p: p.project_fix_grace(P),
           {"entries": [{"cve_id": "CVE-1", "package": "openssl", "first_seen": ISO,
                         "warned_at": None}]},
           lambda p: fix_grace.FixGrace.load(p, P).first_seen(("CVE-1", "openssl"))),
    Reader("autofix_record", lambda p: p.project_autofix_records(P), _PATCHES,
           lambda p: autofix_record.read_records(p, P)),
    Reader("autofix_marker", lambda p: p.project_autofix_marker(P),
           {"started_at": ISO, "cves": ["CVE-1"], "downtime": False},
           lambda p: autofix_record.read_autofixing(p, P)),
    Reader("autofix_queue", lambda p: p.project_autofix_queue(P),
           {"detected_at": ISO, "queued_at": ISO, "downtime": False,
            "findings": [{"cve_id": "CVE-1", "package": "openssl", "image_ref": "web:1"}]},
           lambda p: autofix_record.read_queue_entry(p, P)),
    Reader("autofix_journal", lambda p: p.project_autofix_journal(P),
           {"started_at": ISO, "release_ref": "v1", "pins_before": [], "records_before": [],
            "built": [{"service": "web", "ref": _PIN_REF, "image_id": "sha256:" + "a" * 64,
                       "reason": "autofix"}], "services": ["web"], "one_shots": []},
           lambda p: autofix_record.read_journal(p, P)),
    Reader("autofix_failed", lambda p: p.project_autofix_failed(P),
           {"urgent": {"at": ISO, "last_tried": ISO, "cves": ["CVE-1"],
                       "images": ["web@sha256:" + "b" * 64], "fixes": ["CVE-1 openssl 3.0.9"],
                       "failed_step": "build", "kind": "transient",
                       "reason": "the mirror is unreachable"}},
           lambda p: autofix_record.read_failed(p, P)),
    Reader("image_pins", lambda p: p.project_image_pins(P), _PINS,
           lambda p: image_pins.read_pins(p, P)),
    # The overlay a pinned start runs; one it cannot read is the refusal.
    Reader("image_pins overlay", lambda p: p.project_compose_override(P),
           f"services:\n  web:\n    image: {_PIN_REF}\n", _pinned_start,
           dangling=lambda o, _p: o[0] == "value" and o[1].startswith("cannot read")),
    # The overlay's stamp (health's overlay-regen, regen_pending).
    Reader("overlay stamp", lambda p: p.project_compose_override(P),
           "# boxmunge overlay generation 1, written by 0.12.1 (generated)\nservices: {}\n",
           lambda p: overlay_stamp.read_stamp(p, P)),
    Reader("kev_corrections", lambda p: p.kev_refresh,
           {"sources": {"https://eu.example/dump": {"missing": {}, "failed": {
               "at": ISO, "why": "HTTP 503", "refused": False, "advice": "", "cause": ""}, "told": None}}},
           lambda p: kev_corrections.last_failure(p, "https://eu.example/dump").why),
    Reader("kev_source_history", lambda p: p.kev_sources,
           {"sources": {"https://cisa.example/kev.json":
                        {"released_at": ISO, "disagreed_runs": 0}}},
           kev_source_history.load_history),
    # Optional caches: absent is "never fetched" (not read here); a record
    # the reader cannot use is a fault, so a dangling link is refused.
    Reader("kev_enisa", lambda p: p.kev_enisa,
           {"fetched_at": ISO, "etag": None, "last_modified": None,
            "entries": {"CVE-1": ["eukev_kev"]}},
           exploited.read_enisa_cache),
    Reader("kev_enisa_refresh", lambda p: p.kev_enisa,
           {"fetched_at": ISO, "etag": None, "last_modified": None,
            "entries": {"CVE-1": ["eukev_kev"]}},
           lambda p: kev_enisa._cached(p)["entries"]),
    Reader("kev_vulncheck", lambda p: p.kev_vulncheck,
           {"fetched_at": ISO, "entries": ["CVE-1"]},
           exploited.read_vulncheck_cache),
    # The deploy guard's Trivy results: a record it cannot read is a fault, never a miss.
    Reader("scan_cache", lambda p: p.scan_cache_dir / ("a" * 64 + ".json"),
           {"digest": "sha256:" + "a" * 64, "trivy": "2:db", "scanned_at": ISO,
            "lang_types": [], "findings": []},
           lambda p: scan_cache.ScanCache(p).get("sha256:" + "a" * 64, "2:db").scanned_at),
    Reader("kev_watch", lambda p: p.kev_watch,
           {"seen_at": ISO, "cve_ids": ["CVE-1"], "failing": {}}, kev_watch_state.read_watch),
    Reader("suppression_notices", lambda p: p.suppression_notices,
           {"warned": [{"cve_id": "CVE-1", "scope": "host", "project": "",
                        "until": "2026-12-01", "warned_at": ISO}],
            "pending_host_expiries": [{"cve_id": "CVE-2", "until": "2026-11-30",
                                       "detected_at": ISO}]},
           suppression_record.read_record),
    Reader("blocked_update", lambda p: p.platform_update_state,
           {"checked_at": ISO, "current_version": "0.1.0", "blocked": None, "alerted": None},
           read_blocked_state),
    Reader("blocklisted_update", lambda p: p.blocklisted_update_state,
           {"checked_at": ISO, "skipped": None},
           lambda p: blocklisted_update.blocklisted_warning(p, "0.1.0")),
    # Root-only upgrade-root/: an alert throttle, and root's blocklist record.
    Reader("blocklisted alert", lambda p: p.blocklisted_alert, {"version": "0.1.0", "at": ISO},
           blocklisted_update._last_alert, dangling=lambda o, p: _logged_unreadable(o, p, None)),
    Reader("blocklist record", lambda p: p.blocklist_record,
           {"0.1.0": {"reason": "r", "failed_at": ISO}},
           lambda p: upgrade_state.recorded_blocklisting(p, "0.1.0")),
    Reader("os_update", lambda p: p.os_update_state,
           {"checked_at": ISO, "problems": [], "alerted": None}, read_os_update_state),
    Reader("manual_update", lambda p: p.platform_manual_update,
           {"version": "0.12.0", "alerted_at": ISO}, manual_update.read_manual),
    Reader("release_track", lambda p: p.platform_update_track,
           {"reason": {"breaking_release": "0.13.0"}, "version": "0.13.8", "exhausted": True,
            "notified_at": ISO}, release_track.read_track),
    Reader("discovery", lambda p: p.update_discovery_state,
           {"answered_at": "2000-01-01T00:00:00+00:00", "failing_since": None,
            "last_error": None},
           lambda p: stale_discovery_warning(p, now=NOW)),
    Reader("container_update_target", lambda p: p.container_update_target_state("t"),
           {"last_status": "ok"}, lambda p: read_target_state(p, "t")),
    Reader("health container_updates", lambda p: p.container_update_target_state("t"),
           {"last_status": "failed", "last_check": ISO},
           lambda p: check_container_updates(p).detail,
           dangling=lambda o, _p: o[0] == "value" and o[1].startswith("unreadable state")),
    Reader("bind_sources", lambda p: p.project_bind_record(P),
           {"version": 2, "sources": {}, "control": {}}, lambda p: read_record(p.project_bind_record(P), redo="redeploy")),
    Reader("notify unconfigured", lambda p: p.alerts_unconfigured_state, {"logged_at": ISO},
           lambda p: _unconfigured_logged_recently(p, NOW),
           dangling=lambda o, p: _logged_unreadable(o, p, False)),
    # Deliberately quiet: any record it cannot use means "alert again", and
    # the refused start it throttles is logged and alerted on its own.
    Reader("start_alerts", lambda p: p.state / "start-refused" / f"{P}.json",
           {start_alerts.hashlib.sha256(b"r").hexdigest()[:16]: ISO},
           lambda p: start_alerts.alerted_recently(p, P, "r", NOW),
           dangling=lambda o, _p: o == ("value", False)),
    # forget drops an episode's record; one it cannot read has nothing to drop.
    Reader("start_alerts forget", lambda p: p.state / "start-refused" / f"{P}.json",
           {start_alerts.hashlib.sha256(b"r").hexdigest()[:16]: ISO},
           lambda p: start_alerts.forget(p, P, "r"),
           dangling=lambda o, _p: o == ("value", False)),
    Reader("prerelease_notice", lambda p: p.prerelease_alert_state, {"version": "0.12.0-rc.1"},
           prerelease_notice._alerted, dangling=lambda o, p: _logged_unreadable(o, p, None)),
    Reader("project_alerts", lambda p: alert_state(p, P, "production-down"), {"key": {"k": 1}},
           _alerted, dangling=lambda o, p: _logged_unreadable(o, p, True)),
    # Text, one name per line. A dangling link must not read as "no registry
    # yet", which would rebuild it from the project directories.
    Reader("project registry", lambda p: p.state / "projects.txt", f"{P}\n",
           lambda p: sorted(read_registry(p).names)),
    Reader("backup evidence", lambda p: p.project_backup_state(P),
           {"snapshot": "myapp-s.tar.gz.age", "snapshot_at": ISO},
           lambda p: project_evidence(p, P)),
    Reader("job record", lambda p: p.jobs_dir / f"{JOB_ID}.json", JOB,
           lambda p: _jobs(p).get(JOB_ID)),
    # An unreadable record is kept and logged, never pruned as if it were old.
    Reader("job retention", lambda p: p.jobs_dir / f"{JOB_ID}.json", JOB, _prune_oldest,
           dangling=lambda o, p: o == ("value", []) and _LOGGED.has(str(p.jobs_dir))),
    Reader("job events", lambda p: p.jobs_dir / f"{JOB_ID}.events.jsonl", JOB_EVENT,
           lambda p: _jobs(p).events(JOB_ID)),
    Reader("job event log", lambda p: p.jobs_dir / f"{JOB_ID}.events.jsonl", JOB_EVENT,
           _event_log_resumed),
    Reader("queued job record (claim)", lambda p: p.jobs_queue / f"{JOB_ID}.json", QUEUED_JOB,
           _claim),
    # A queued job that waits too long warns naming it; one it cannot read
    # warns that it cannot be read.
    Reader("health jobs_runner", lambda p: p.jobs_queue / f"{JOB_ID}.json", QUEUED_JOB,
           _jobs_runner,
           dangling=lambda o, _p: o[0] == "value" and "cannot be read" in o[1]),
    Reader("backup sync evidence", lambda p: p.backup_sync_state, {"synced_at": ISO},
           sync_evidence),
    Reader("supply-chain ledger", lambda p: p.supply_chain_ledger(P), _LEDGER,
           lambda p: read_ledger(p, P)),
    Reader("supply-chain decisions", lambda p: p.supply_chain_decisions(P), _DECISIONS,
           lambda p: read_decisions(p, P)),
    Reader("slot image digests", lambda p: staged_release.slot_dir(p, P) / "image-digests.json",
           _SLOT_DIGESTS, lambda p: staged_release.load_slot_digests(staged_release.slot_dir(p, P))),
    Reader("supply-chain in-flight update", lambda p: p.supply_chain_inflight(P), _INFLIGHT,
           lambda p: read_inflight(p, P)),
    Reader("supply-chain trust notices", lambda p: p.supply_chain_notices(P),
           {"version": 1, "notices": []}, trust_notices.pending),
    Reader("health backup_freshness", lambda p: p.project_backup_state(P),
           {"snapshot": "myapp-s.tar.gz.age", "snapshot_at": ISO}, _backup_freshness,
           dangling=lambda o, _p: o[0] == "value" and "Cannot read state file" in o[1]),
]


def _outcome(fn: Callable[[], Any], fifo: Path | None = None, seconds: float = 5.0) -> Any:
    """("value", v) or ("raised", type name); a call still blocked after
    `seconds` is released by opening the FIFO for writing and fails."""
    out: dict[str, Any] = {}

    def run() -> None:
        try:
            out["v"] = ("value", fn())
        except (AttributeError, NameError) as e:  # the row names what is not there
            out["v"] = ("broken", repr(e))
        except Exception as e:  # noqa: BLE001 - the outcome is compared
            out["v"] = ("raised", type(e).__name__)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        assert fifo is not None
        os.close(os.open(fifo, os.O_RDWR | os.O_NONBLOCK))
        worker.join(seconds)
        pytest.fail(f"the reader blocked on the FIFO at {fifo}")
    if out["v"][0] == "broken":
        pytest.fail(f"the call is broken, which is not a reader's refusal: {out['v'][1]}")
    return out["v"]


def _write(path: Path, record: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(record if isinstance(record, str) else json.dumps(record))
    if path.parent.name == "ui-state" or path.parent.name == "walls-support":
        path.chmod(0o600)


@pytest.fixture(params=READERS, ids=[r.name for r in READERS])
def reader(request) -> Reader:
    return request.param


def test_the_baseline_record_is_read(paths, reader) -> None:
    """Guards the other tests: a valid record at the name gives an answer."""
    _write(reader.path(paths), reader.record)
    assert _outcome(lambda: reader.read(paths))[0] == "value"


def test_a_symlink_at_the_name_is_not_read_through(paths, tmp_path, reader) -> None:
    path = reader.path(paths)
    _write(path, reader.record)
    baseline = _outcome(lambda: reader.read(paths))
    target = tmp_path / "planted.json"
    os.replace(path, target)
    path.symlink_to(target)
    assert _outcome(lambda: reader.read(paths)) != baseline


def test_a_fifo_at_the_name_does_not_block(paths, reader) -> None:
    path = reader.path(paths)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(path)
    _outcome(lambda: reader.read(paths), fifo=path)


def test_a_dangling_link_at_the_name_is_not_read_as_no_record(paths, tmp_path, reader) -> None:
    link = reader.path(paths)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(tmp_path / "gone.json")
    outcome = _outcome(lambda: reader.read(paths))
    assert reader.dangling(outcome, paths), outcome


# Readers whose records are long to build: only the dangling link is
# checked here, and each must refuse it.
DANGLING_ONLY: list[tuple[str, Callable[[BoxPaths], Path], Callable[[BoxPaths], Any]]] = [
    ("install.json", lambda p: release_txn.txn_path(p, P),
     lambda p: release_txn.load_txn(p, P)),
    ("slot meta.json", lambda p: staged_release.slot_dir(p, P) / "meta.json",
     lambda p: staged_release.load_slot(p, P)),
    ("data dirs record", lambda p: data_dirs.record_path(p.project_dir(P)),
     lambda p: data_dirs._load_record(p.project_dir(P))),
    ("users record", lambda p: p.project_users_record(P), lambda p: run_as.read_users(p, P)),
    ("user drift", lambda p: p.project_user_drift(P), lambda p: user_drift.held_back(p, P)),
    ("upgrade probation", lambda p: p.probation, upgrade_state.read_probation),
    ("bind record control", lambda p: p.project_bind_record(P),
     lambda p: bind_sources.control_file_unchanged(p.project_dir(P), p.project_bind_record(P),
                                                   "compose.yml")),
    ("overlay users", lambda p: p.project_compose_override(P),
     lambda p: overlay_users._overlay_users(p.project_compose_override(P))),
    ("overlay build names", lambda p: p.project_compose_override(P),
     lambda p: compose_up_steps.restore_build_names(p, P, P, p.project_compose_override(P), "t")),
    ("compose binds", lambda p: p.project_compose(P),
     lambda p: bind_mounts.bind_mounted_dirs(p.project_compose(P), p.project_dir(P),
                                             nofollow=True)),
]


@pytest.mark.parametrize("path, read", [(path, read) for _n, path, read in DANGLING_ONLY],
                         ids=[n for n, *_ in DANGLING_ONLY])
def test_a_dangling_link_is_refused(paths, tmp_path, path, read) -> None:
    link = path(paths)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(tmp_path / "gone.json")
    assert _outcome(lambda: read(paths))[0] == "raised"


# Whether a project is in a state is whether there is anything at its
# record's name: a link there, dangling or not, is a record (reading it
# then refuses), never "not paused" or "never deployed".
PRESENCE: list[tuple[str, Callable[[BoxPaths], Path], Callable[[BoxPaths], Any], Any]] = [
    ("is_paused", lambda p: p.project_paused_state(P), lambda p: pause.is_paused(P, p), True),
    ("is_quarantined", lambda p: p.project_quarantine_state(P),
     lambda p: quarantine.is_quarantined(P, p), True),
    ("unfinished_removals", lambda p: p.project_deploy_state(P),
     lambda p: unfinished_removals({P}, p), [P]),
]


@pytest.mark.parametrize("path, probe, present", [row[1:] for row in PRESENCE],
                         ids=[row[0] for row in PRESENCE])
def test_a_dangling_link_counts_as_a_record(paths, tmp_path, path, probe, present) -> None:
    link = path(paths)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(tmp_path / "gone.json")
    assert probe(paths) == present


def test_a_dangling_users_record_refuses_starting_old_containers(paths, tmp_path) -> None:
    """The users-record check of a `docker start` runs when anything is at
    the record's name: a dangling link must not skip it."""
    from boxmunge.compose_guard import ComposeRefused, check_containers_start
    paths.project_dir(P).mkdir(parents=True)
    paths.project_users_record(P).symlink_to(tmp_path / "gone.json")
    with patch("boxmunge.docker_containers.container_bind_sources", return_value=[]), \
            patch("boxmunge.compose_guard.bind_sources.read_record",
                  return_value={"sources": {}, "control": {}}), \
            patch("boxmunge.docker_containers.project_containers", return_value=[]), \
            patch("boxmunge.docker_containers.container_users", return_value={}), \
            patch("boxmunge.alert_channels.pushover.send_notification", return_value=True):
        with pytest.raises(ComposeRefused, match="users record"):
            check_containers_start(paths, P, [f"{P}-web-1"], component="stage")


def test_only_nothing_at_the_name_reads_as_none(tmp_path) -> None:
    assert fs_nofollow.read_text_nofollow_or_none(tmp_path / "absent") is None
    assert fs_nofollow.read_text_nofollow_or_none(tmp_path / "no-dir" / "absent") is None
    (tmp_path / "here").write_text("x")
    assert fs_nofollow.read_text_nofollow_or_none(tmp_path / "here") == "x"
    (tmp_path / "dangling").symlink_to(tmp_path / "gone")
    with pytest.raises(OSError, match="symlink"):
        fs_nofollow.read_text_nofollow_or_none(tmp_path / "dangling")


def test_a_file_past_the_cap_is_refused(tmp_path, monkeypatch) -> None:
    path = tmp_path / "big.json"
    path.write_text("x" * 11)
    assert fs_nofollow.read_text_nofollow(path, limit=11) == "x" * 11
    with pytest.raises(OSError, match="larger than 10 bytes"):
        fs_nofollow.read_text_nofollow(path, limit=10)


def test_a_container_update_record_past_the_cap_is_refused(paths, monkeypatch) -> None:
    """Read beneath the directory's descriptor, the record keeps the cap."""
    _write(paths.container_update_target_state("t"), {"last_status": "ok", "pad": "x" * 64})
    monkeypatch.setattr(fs_nofollow, "READ_LIMIT_BYTES", 32)
    with pytest.raises(TargetStateError, match="larger than 32 bytes"):
        read_target_state(paths, "t")
    assert "larger than 32 bytes" in check_container_updates(paths).detail


def test_read_state_reports_a_link_as_a_state_error(paths, tmp_path) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    path = paths.project_deploy_state(P)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    with pytest.raises(StateError, match="symlink"):
        read_state(path)


def test_read_state_of_a_missing_file_is_the_default(paths) -> None:
    assert read_state(paths.project_deploy_state(P), {"a": 1}) == {"a": 1}


def test_a_refused_start_is_recorded_over_a_link(paths, tmp_path) -> None:
    """start_alerts.record rewrites its throttle: a link at the name is
    replaced by the record, never written or read through."""
    path = paths.state / "start-refused" / f"{P}.json"
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path / "gone.json")
    start_alerts.record(paths, P, "r", NOW)
    assert not path.is_symlink() and not (tmp_path / "gone.json").exists()
    assert start_alerts.alerted_recently(paths, P, "r", NOW)



# A link swapped in for a directory on the way (state/health, projects/<p>),
# not for the name itself. fs_nofollow follows a link only in a directory
# that only root or the caller's own user can change (_trusted_dir); these
# tests run as an ordinary user, whose own tmp directories that rule
# trusts, so `as_root` holds them to root's rule: only uid 0's.

@pytest.fixture
def as_root(monkeypatch) -> None:
    monkeypatch.setattr(fs_walk, "_trusted_dir",
                        lambda st: st.st_uid == 0 and not st.st_mode & 0o022)


def _swap_top_dir(paths: BoxPaths, path: Path, tmp_path: Path) -> bool:
    """Move the directory below state/ or projects/ that holds ``path`` out
    of the tree and leave a link to it in its place, as deploy can. False
    for a file directly in state/ (its directory is in root's /opt/boxmunge)."""
    rel = path.relative_to(paths.root).parts
    if len(rel) < 3:
        return False
    top = paths.root / rel[0] / rel[1]
    moved = tmp_path / "moved"
    os.replace(top, moved)
    top.symlink_to(moved)
    return True


def _link(directory: Path, outside: Path) -> None:
    """Put a link to ``outside`` where ``directory`` is (or would be)."""
    directory.parent.mkdir(parents=True, exist_ok=True)
    if directory.is_dir() and not directory.is_symlink():
        shutil.rmtree(directory)
    directory.symlink_to(outside)


def test_a_link_for_a_directory_on_the_way_is_not_read_through(
        paths, tmp_path, reader, as_root) -> None:
    path = reader.path(paths)
    _write(path, reader.record)
    baseline = _outcome(lambda: reader.read(paths))
    if not _swap_top_dir(paths, path, tmp_path):
        pytest.skip("a file directly in state/")
    assert _outcome(lambda: reader.read(paths)) != baseline


@pytest.mark.parametrize("name", ["health", "deploy", "scans", "kev", "cve", "start-refused",
                                  "project-alerts", "secrets-locks", "backup",
                                  "container-updates", "supply-chain", "autofix"])
def test_no_write_goes_through_a_linked_state_directory(paths, tmp_path, as_root, name) -> None:
    """atomic_write_text into each deploy-writable state/ directory: one
    swapped for a link is refused, and nothing is made where it points."""
    from boxmunge.fileutil import atomic_write_text
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(paths.state / name, outside)
    for target in (paths.state / name / "x.json", paths.state / name / "sub" / "x.json"):
        with pytest.raises(OSError):
            atomic_write_text(target, "{}")
    assert list(outside.iterdir()) == []


def test_a_root_writer_of_state_refuses_a_linked_directory(paths, tmp_path, as_root) -> None:
    from boxmunge.state import write_state
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(paths.deploy_state, outside)
    with pytest.raises(OSError):
        write_state(paths.project_deploy_state(P), {"current_ref": "v1"})
    assert list(outside.iterdir()) == []


def test_an_unlink_does_not_go_through_a_linked_directory(paths, tmp_path, as_root) -> None:
    """Clearing an alert throttle, a quarantine or a pause removes a name in
    state/; with its directory swapped for a link, the file it points at stays."""
    from boxmunge.project_alerts import clear_alert
    outside = tmp_path / "outside"
    outside.mkdir()
    kept = [outside / "production-down", paths.project_quarantine_state(P),
            paths.project_paused_state(P)]
    kept = [outside / f.name for f in kept]
    for f in kept:
        f.write_text("keep")
    _link(paths.state / "project-alerts" / P, outside)
    _link(paths.deploy_state, outside)
    for clear in (lambda: clear_alert(paths, P, "production-down"),
                  lambda: quarantine.clear_quarantine_state(P, paths),
                  lambda: pause.clear_paused_state(P, paths)):
        with pytest.raises(OSError):
            clear()
    assert all(f.read_text() == "keep" for f in kept)


def test_mkdir_p_deploy_does_not_go_through_a_link(paths, tmp_path, as_root) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(paths.state / "kev", outside)
    with pytest.raises(OSError):
        fs_nofollow.mkdir_p_deploy(paths.state / "kev" / "made")
    assert list(outside.iterdir()) == []


def test_a_link_in_a_directory_only_this_user_can_change_is_followed(paths, tmp_path) -> None:
    """Without `as_root`, the caller's own directories are trusted: a link
    its own user made (the deploy shell's, in its own tree) is followed."""
    from boxmunge.fileutil import atomic_write_text
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(paths.health_state, outside)
    atomic_write_text(paths.state / "health" / "x.json", "{}")
    assert (outside / "x.json").read_text() == "{}"
