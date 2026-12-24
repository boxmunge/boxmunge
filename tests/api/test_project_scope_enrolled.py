# SPDX-License-Identifier: Apache-2.0
"""A project key sees jobs and log entries only from its project's enrolment
on: a name used before may have been another project's."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.access.ids import format_time
from boxmunge.api import job_writer
from boxmunge.api.live_state.reads import cached_read
from boxmunge.api.result import ErrorCode
from boxmunge.log import log_operation
from tests.access_helpers import SHOP, WORKLOAD, make_document, make_id
from tests.api.test_project_scope import OPERATOR, OWNER_SSH, agent, invoker, refused, source

ENROLLED = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)
SHOP_AGAIN = make_id("pj", 7)
MISSING = "01J" + "Z" * 23


def _document(project_id=SHOP, enrolled=ENROLLED):
    document = make_document()
    document["projects"]["shop"] |= {"id": project_id, "enrolled_at": format_time(enrolled)}
    for grant in document["grants"][:2]:
        grant["project"] = project_id
    document["principals"][WORKLOAD]["project"] = project_id
    document["pairings"][0]["consumer"]["project"] = project_id
    return document


def _caller(paths, principal=None, document=None, *revoked):
    document = document or _document()
    api = invoker(paths, source(document, *revoked))
    who = principal or agent(document)
    return lambda name, params=None: api.invoke(name, params or {}, who).data


def _job(paths, n, when):
    job_id = f"01J{n:023d}"
    record = job_writer.new_record(job_id, "project.backup", {"project": "shop"}, OPERATOR.id, "shop", when)
    assert job_writer.publish(paths, record)
    return job_id


def _entry(paths, msg, ts):
    with paths.log_file.open("a") as log:
        log.write(json.dumps({"ts": ts, "level": "info", "component": "deploy", "project": "shop",
                              "msg": msg}) + "\n")


@pytest.fixture
def box(fixture_paths):
    """The fixture box without its own history."""
    for path in [*fixture_paths.jobs_dir.glob("*.json"), *fixture_paths.jobs_queue.glob("*.json")]:
        path.unlink()
    for path in fixture_paths.log_file.parent.glob(f"{fixture_paths.log_file.name}*"):
        path.unlink()
    assert cached_read(fixture_paths, "jobs") is None
    return fixture_paths


def test_a_reused_name_does_not_show_the_earlier_projects_history(box):
    old = _job(box, 1, ENROLLED - timedelta(days=3))
    new = _job(box, 2, ENROLLED + timedelta(days=3))
    _entry(box, "old", "2026-02-20T00:00:00.000000Z")
    _entry(box, "new", "2026-03-20T00:00:00.000000Z")
    mine = _caller(box, None, _document(SHOP_AGAIN), {"kind": "project", "id": SHOP, "reason": "deleted"})
    for params in ({}, {"project": "shop"}):
        assert [job["id"] for job in mine("jobs.list", params)["jobs"]] == [new]
        assert [entry["msg"] for entry in mine("oplog.query", params)["entries"]] == ["new"]
    for name in ("job.get", "job.events"):
        assert mine(name, {"id": new})["id"] == new
        errors = {id: refused(mine, name, {"id": id}) for id in (old, MISSING)}
        assert {error.code for error in errors.values()} == {ErrorCode.NOT_FOUND}
        assert len({error.message.replace(id, "ID") for id, error in errors.items()}) == 1


def test_a_row_from_the_moment_of_enrolment_is_shown(box):
    before = _job(box, 1, ENROLLED - timedelta(microseconds=1))
    at = _job(box, 2, ENROLLED)
    _entry(box, "before", "2026-03-01T11:59:59.999999Z")
    _entry(box, "at", "2026-03-01T12:00:00.000000Z")
    mine = _caller(box)
    assert [job["id"] for job in mine("jobs.list")["jobs"]] == [at]
    assert mine("job.get", {"id": at})["id"] == at
    assert refused(mine, "job.get", {"id": before}).code is ErrorCode.NOT_FOUND
    assert [entry["msg"] for entry in mine("oplog.query")["entries"]] == ["at"]


def test_rows_from_the_same_second_as_the_stamp_are_shown(box):
    # enrolled_at drops the fraction of its second, so what project-add
    # writes after the enrolment is never earlier than the stamp.
    enrolled = ENROLLED + timedelta(milliseconds=400)
    jobs = [_job(box, n, ENROLLED + timedelta(milliseconds=ms)) for n, ms in ((1, 400), (2, 900))]
    _entry(box, "whole second", "2026-03-01T12:00:00Z")
    _entry(box, "at once", "2026-03-01T12:00:00.400000Z")
    _entry(box, "just after", "2026-03-01T12:00:00.400001Z")
    mine = _caller(box, None, _document(enrolled=enrolled))
    assert [job["id"] for job in mine("jobs.list")["jobs"]] == jobs[::-1]
    assert {entry["msg"] for entry in mine("oplog.query")["entries"]} == {
        "whole second", "at once", "just after"}


def test_an_entry_logged_after_the_stamp_is_shown(box):
    document = _document(enrolled=datetime.now(timezone.utc))
    log_operation("project-add", "Project registered", box, project="shop")
    assert [entry["msg"] for entry in _caller(box, None, document)("oplog.query")["entries"]] == [
        "Project registered"]


def test_times_are_compared_as_times_not_as_text(box):
    # As text, "12:00:00.5Z" sorts before "12:00:00Z", and an offset sorts by its own clock.
    fraction = _job(box, 1, ENROLLED + timedelta(milliseconds=500))
    _entry(box, "before", "2026-03-01T13:30:00+02:00")
    _entry(box, "after", "2026-03-01T10:30:00-02:00")
    mine = _caller(box)
    assert [job["id"] for job in mine("jobs.list")["jobs"]] == [fraction]
    assert [entry["msg"] for entry in mine("oplog.query")["entries"]] == ["after"]


def test_earlier_rows_do_not_use_up_a_limit(box):
    for n in range(1, 6):
        _job(box, n, ENROLLED - timedelta(days=n))
        _entry(box, f"old {n}", f"2026-02-{n:02d}T00:00:00Z")
    new = [_job(box, 10 + n, ENROLLED + timedelta(days=n)) for n in (1, 2)]
    for n in (1, 2):
        _entry(box, f"new {n}", f"2026-03-{n + 1:02d}T00:00:00Z")
    mine = _caller(box)
    assert [job["id"] for job in mine("jobs.list", {"limit": 2})["jobs"]] == new[::-1]
    assert [job["id"] for job in mine("jobs.list", {"limit": 5})["jobs"]] == new[::-1]
    for tail in (2, 5):
        assert [e["msg"] for e in mine("oplog.query", {"tail": tail})["entries"]] == ["new 1", "new 2"]


def test_a_job_whose_time_cannot_be_read_answers_as_a_missing_one(box):
    job = _job(box, 1, ENROLLED)
    path = box.jobs_queue / f"{job}.json"
    path.write_text(path.read_text().replace("2026-03-01T", "2026-13-01T"))
    mine = _caller(box)
    texts = {refused(mine, "job.get", {"id": id}).message.replace(id, "ID") for id in (job, MISSING)}
    assert len(texts) == 1
    assert refused(mine, "jobs.list").code is ErrorCode.FAILED


def test_the_owner_sees_the_whole_history(box):
    jobs = [_job(box, 1, ENROLLED - timedelta(days=3)), _job(box, 2, ENROLLED)]
    _entry(box, "old", "2026-02-20T00:00:00Z")
    for who in (OWNER_SSH, OPERATOR):
        owner = _caller(box, who)
        assert [job["id"] for job in owner("jobs.list")["jobs"]] == jobs[::-1]
        assert owner("job.get", {"id": jobs[0]})["id"] == jobs[0]
        assert [entry["msg"] for entry in owner("oplog.query")["entries"]] == ["old"]


def test_backups_from_before_the_enrolment_are_listed(fixture_paths):
    document = _document()
    document["projects"]["shop"]["enrolled_at"] = "2099-01-01T00:00:00Z"
    mine, owner = _caller(fixture_paths, None, document), _caller(fixture_paths, OPERATOR)
    listed = mine("backups.list", {"project": "shop"})
    assert listed["snapshots"] and listed == owner("backups.list", {"project": "shop"})
