# SPDX-License-Identifier: Apache-2.0
"""Scheduled jobs: systemctl show parsed into root's record, and shown by
schedule.get only from a record root wrote, fresh and of this shape."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import root_health, root_records
from boxmunge.api.actions.schedule import SCHEDULE
from boxmunge.api.schema import validate
from boxmunge.scheduled_jobs import JOBS, LEFT_OUT, fixture, record, systemd
from boxmunge.traffic_shield import UNEXPECTED, UNREADABLE

REPO = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
AT = int(T0.timestamp())


@pytest.fixture(autouse=True)
def _trust_this_uid(monkeypatch):
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())


def usec(moment: datetime) -> str:
    """A timer's USec time as systemctl prints it under TZ=UTC and LC_ALL=C."""
    return moment.strftime("%a %Y-%m-%d %H:%M:%S UTC")


def block(unit: str, **props: str) -> str:
    base = {"Id": unit, "LoadState": "loaded", "ActiveState": "inactive", "Result": "success",
            "ExecMainStatus": "0", "InactiveExitTimestamp": "", "InactiveEnterTimestamp": "",
            "NextElapseUSecRealtime": "", "LastTriggerUSec": ""}
    return "\n".join(f"{k}={v}" for k, v in {**base, **props}.items())


def show(**overrides: dict[str, str]) -> str:
    """A whole `systemctl show` answer: every job's timer waiting with a next
    run, its service idle and never run, but for `overrides` (unit -> props)."""
    blocks = []
    for job in JOBS:
        blocks.append(block(job.timer, **{"ActiveState": "active", "NextElapseUSecRealtime": usec(T0 + timedelta(hours=1)),
                                          **overrides.get(job.timer, {})}))
        blocks.append(block(job.service, **overrides.get(job.service, {})))
    return "\n\n".join(blocks) + "\n"


def built(text: str) -> dict:
    return record.build(lambda: systemd.parse(text), T0)


def entry(doc: dict, unit: str) -> dict:
    return next(j for j in doc["jobs"] if j["unit"] == unit)


def test_every_boxmunge_timer_is_a_job_or_left_out_on_purpose():
    shipped = {p.name for p in (REPO / "systemd").glob("boxmunge-*.timer")}
    assert shipped == {j.timer for j in JOBS if j.kind == "boxmunge"} | set(LEFT_OUT)


def test_a_running_job_a_failed_one_and_one_that_ran_fine():
    doc = built(show(**{
        "boxmunge-backup.service": {"ActiveState": "activating", "InactiveExitTimestamp": f"@{AT - 600}"},
        "boxmunge-backup-sync.service": {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "2",
                                         "InactiveExitTimestamp": f"@{AT - 7200}",
                                         "InactiveEnterTimestamp": f"@{AT - 7100}"},
        "boxmunge-kev-watch.service": {"InactiveExitTimestamp": f"@{AT - 900}", "InactiveEnterTimestamp": f"@{AT - 880}"},
    }))
    assert doc["unavailable"] is None
    running = entry(doc, "boxmunge-backup.service")
    assert running["state"] == "running" and running["started_at"] == (T0 - timedelta(minutes=10)).isoformat()
    assert running["last"] is None
    failed = entry(doc, "boxmunge-backup-sync.service")["last"]
    assert failed == {"started_at": (T0 - timedelta(hours=2)).isoformat(),
                      "ended_at": (T0 - timedelta(seconds=7100)).isoformat(),
                      "ok": False, "result": "exit_code", "exit_status": 2}
    fine = entry(doc, "boxmunge-kev-watch.service")
    assert fine["state"] == "scheduled" and fine["last"]["ok"] is True
    assert fine["next_at"] == (T0 + timedelta(hours=1)).isoformat()
    assert entry(doc, "boxmunge-backup.service")["label"] == "Nightly backups"


def test_os_timers_that_are_not_installed_are_left_out_but_ours_say_missing():
    doc = built(show(**{"dailyaidecheck.timer": {"LoadState": "not-found"},
                        "boxmunge-userns-commit.timer": {"LoadState": "not-found"},
                        "boxmunge-audit-rotate.timer": {"ActiveState": "inactive", "NextElapseUSecRealtime": ""}}))
    units = {j["unit"] for j in doc["jobs"]}
    assert "dailyaidecheck.service" not in units
    assert entry(doc, "boxmunge-userns-commit.service")["state"] == "missing"
    assert entry(doc, "boxmunge-audit-rotate.service")["state"] == "off"


def test_an_unknown_result_is_other_not_echoed():
    doc = built(show(**{"boxmunge-backup.service": {"ActiveState": "failed", "Result": "something-new",
                                                     "InactiveExitTimestamp": f"@{AT - 60}"}}))
    assert entry(doc, "boxmunge-backup.service")["last"]["result"] == "other"


@pytest.mark.parametrize("text", [
    "Id=a.timer\nno equals sign\n",
    "LoadState=loaded\n",                                   # no Id
    "Id=a.timer\nId=b.timer\n",                             # a key twice
    "Id=a.timer\n\nId=a.timer\n",                           # a unit twice
])
def test_malformed_systemctl_output_is_refused(text):
    with pytest.raises(ValueError):
        systemd.parse(text)


def test_a_time_in_another_form_marks_the_record_unexpected_not_guessed():
    doc = built(show(**{"boxmunge-backup.timer": {"NextElapseUSecRealtime": f"@{AT + 60}"}}))
    assert doc["jobs"] == [] and doc["unavailable"] == UNEXPECTED


def test_unreadable_systemd_is_written_with_its_reason_and_raised(paths):
    def fail():
        raise root_records.SourceError(UNREADABLE, "systemctl is not installed")
    with pytest.raises(record.RecordProblem, match="not installed"):
        record.tick(paths, now=T0, read=fail)
    view = record.view(paths, T0, lambda *a: None)
    assert view["jobs"] == [] and view["unavailable"] == UNREADABLE


def test_a_missing_unit_block_is_unexpected(monkeypatch):
    monkeypatch.setattr(root_records, "run", lambda *a, **k: "Id=boxmunge-backup.timer\n")
    with pytest.raises(root_records.SourceError) as e:
        systemd.read()
    assert e.value.reason == UNEXPECTED


def test_the_view_lists_running_first_then_by_next_run_and_validates(paths):
    text = show(**{"boxmunge-log-retention.service": {"ActiveState": "activating",
                                                       "InactiveExitTimestamp": f"@{AT - 30}"},
                   "boxmunge-kev-watch.timer": {"NextElapseUSecRealtime": usec(T0 + timedelta(minutes=1))}})
    record.tick(paths, now=T0, read=lambda: systemd.parse(text))
    assert (paths.scheduled_jobs.stat().st_mode & 0o777) == 0o600
    view = record.view(paths, T0 + timedelta(minutes=1), lambda *a: None)
    assert validate(SCHEDULE, view) == []
    assert [j["unit"] for j in view["jobs"][:2]] == ["boxmunge-log-retention.service", "boxmunge-kev-watch.service"]
    assert view["as_of"] == "2026-12-21T12:00:00Z" and view["unavailable"] is None
    assert view["jobs"][1]["next_at"] == "2026-12-21T12:01:00Z"


def test_the_view_says_stale_missing_untrusted_and_future(paths):
    warned = []
    warn = lambda key, detail: warned.append(key)   # noqa: E731
    assert record.view(paths, T0, warn) == {"as_of": None, "jobs": [], "unavailable": "schedule not recorded yet"}
    record.tick(paths, now=T0, read=lambda: systemd.parse(show()))
    stale = record.view(paths, T0 + timedelta(minutes=20), warn)
    assert stale["unavailable"] == "schedule record stale" and stale["jobs"]   # the last answer, said to be old
    assert record.view(paths, T0 - timedelta(minutes=5), warn)["unavailable"] == "schedule record dated in the future"
    paths.scheduled_jobs.chmod(0o666)
    assert record.view(paths, T0, warn)["unavailable"] == "schedule record not trusted"
    assert warned


@pytest.mark.parametrize("damage", [
    lambda d: d.update(version=2),
    lambda d: d["jobs"][0].update(state="sleeping"),
    lambda d: d["jobs"][0].update(next_at="tomorrow"),
    lambda d: d["jobs"][0].update(last={"ok": "yes"}),
    lambda d: d["jobs"][0].pop("label"),
    lambda d: d.update(unavailable="who knows"),
])
def test_a_record_of_another_shape_is_unexpected(paths, damage):
    record.tick(paths, now=T0, read=lambda: systemd.parse(show(**{
        "boxmunge-backup.service": {"InactiveExitTimestamp": f"@{AT - 60}"}})))
    doc = json.loads(paths.scheduled_jobs.read_text())
    doc["jobs"].sort(key=lambda j: j["unit"] != "boxmunge-backup.service")
    damage(doc)
    root_records.write(paths.scheduled_jobs, doc)
    assert record.view(paths, T0, lambda *a: None)["unavailable"] == UNEXPECTED


def test_the_fixture_answer_matches_the_schema():
    assert validate(SCHEDULE, fixture.schedule(AT)) == []


# Exactly what systemctl show --timestamp=unix printed on a Debian 13 box: the
# timer's USec times are not unix stamps, the *Timestamp ones are.
REAL = """Id=boxmunge-backup.timer
LoadState=loaded
ActiveState=active
NextElapseUSecRealtime=Tue 2026-12-22 02:01:08 UTC
LastTriggerUSec=Mon 2026-12-21 02:45:35 UTC

Id=boxmunge-backup.service
LoadState=loaded
ActiveState=inactive
Result=success
ExecMainStatus=0
ActiveEnterTimestamp=@1797566434
InactiveExitTimestamp=@1797566434
InactiveEnterTimestamp=

Id=dailyaidecheck.timer
LoadState=not-found
ActiveState=inactive
NextElapseUSecRealtime=
LastTriggerUSec=
"""


def test_the_real_debian_13_output_parses():
    units = systemd.parse(REAL)
    jobs = {j.timer: j for j in JOBS}
    entry = systemd.job_state(jobs["boxmunge-backup.timer"], units)
    assert entry["next_at"] == "2026-12-22T02:01:08+00:00"
    assert entry["last_trigger_at"] == "2026-12-21T02:45:35+00:00"
    assert entry["last"]["started_at"] == datetime.fromtimestamp(1797566434, timezone.utc).isoformat()
    assert entry["last"]["ended_at"] is None
    assert systemd.job_state(jobs["dailyaidecheck.timer"], {**units, "dailyaidecheck.service": {}}) is None


@pytest.mark.parametrize("value", ["@1797566434", "2026-12-22 02:01:08", "Tue 2026-12-22 02:01:08 BST"])
def test_a_usec_time_in_another_form_is_refused(value):
    with pytest.raises(ValueError):
        systemd.usec(value)


def test_systemctl_runs_in_utc_and_the_c_locale(monkeypatch):
    seen = {}

    def run(program, args, **kw):
        seen.update(kw)
        return REAL
    monkeypatch.setattr(root_records, "run", run)
    with pytest.raises(root_records.SourceError):   # REAL holds only three units
        systemd.read()
    assert seen["env"] == {"TZ": "UTC", "LC_ALL": "C"}
