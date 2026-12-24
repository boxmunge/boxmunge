# SPDX-License-Identifier: Apache-2.0
"""Finished job records without the identity fields, for an older release."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timezone

import pytest

from boxmunge.api import job_downgrade, job_writer
from boxmunge.api.job_downgrade import strip_identity_fields
from boxmunge.api.jobs import IDENTITY_FIELDS, JOB_ID_PATTERN, JOB_STATES
from boxmunge.api.schema import (
    NULLABLE_STRING, RESULT_OF_ACTION, STRING, enum, nullable, obj, validate,
)
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP
from boxmunge.api.worker_identity import WORKER_SCHEMA, WorkerIdentity

NOW = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)
WORKER = WorkerIdentity("11111111-2222-3333-4444-555555555555", 4242, 987654)
IDS = ["01J" + letter * 23 for letter in "ABC"]
IDENTITY = {"via": "ssh", "credential": "cr_01jf0000000000000000000002", "client": "ci"}
RESULT = obj({"ref": STRING})

# JOB_SCHEMA as 0.14.0 has it: a copy, so later changes here do not move it.
SCHEMA_0140 = obj({
    "id": {"type": "string", "pattern": JOB_ID_PATTERN},
    "action": STRING, "principal": STRING, "project": NULLABLE_STRING,
    "state": enum(*JOB_STATES), "params": STRING, "worker": nullable(WORKER_SCHEMA),
    "created_at": TIMESTAMP, "started_at": NULLABLE_TIMESTAMP, "finished_at": NULLABLE_TIMESTAMP,
    "error": nullable(obj({"code": STRING, "message": STRING})), "result": RESULT_OF_ACTION,
})


def _problems(record) -> list[str]:
    return validate(SCHEMA_0140, record, result_schemas=lambda action: RESULT)


def _queue(paths, job_id, identity=IDENTITY):
    record = job_writer.new_record(job_id, "project.deploy", {"project": "shop"}, "pr_x", "shop", NOW)
    assert job_writer.publish(paths, record | identity)
    return paths.jobs_queue / f"{job_id}.json"


def _finish(paths, job_id, identity=IDENTITY):
    _queue(paths, job_id, identity)
    job_writer.claim(paths, job_id, WORKER, NOW)
    job_writer.finish(paths, job_id, state="succeeded", error=None, result={"ref": "v2"}, now=NOW,
                      result_schemas=lambda action: RESULT)
    return paths.jobs_dir / f"{job_id}.json"


def test_a_finished_record_loses_only_the_identity_fields(paths):
    path = _finish(paths, IDS[0])
    before = json.loads(path.read_text())
    assert _problems(before)                # what the older release says of it today
    assert strip_identity_fields(paths) == 1
    after = json.loads(path.read_text())
    assert _problems(after) == []
    assert after == {k: v for k, v in before.items() if k not in IDENTITY_FIELDS}
    assert stat.S_IMODE(path.stat().st_mode) == 0o640 and path.stat().st_nlink == 1
    assert not list(paths.jobs_dir.glob(".*.tmp"))


@pytest.mark.parametrize("field", IDENTITY_FIELDS)
def test_one_field_alone_is_enough(paths, field):
    path = _finish(paths, IDS[0], {field: IDENTITY[field]})
    assert strip_identity_fields(paths) == 1
    assert _problems(json.loads(path.read_text())) == []


def test_a_second_run_changes_nothing(paths):
    path = _finish(paths, IDS[0])
    strip_identity_fields(paths)
    before = (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
    assert strip_identity_fields(paths) == 0
    assert (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns) == before


def test_a_record_without_the_fields_is_not_rewritten(paths):
    path = _finish(paths, IDS[0], {})
    path.write_text(json.dumps(json.loads(path.read_text()), indent=2))     # not the writer's layout
    before = (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
    assert strip_identity_fields(paths) == 0
    assert (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns) == before


@pytest.mark.parametrize("damage", ["{not json", "[]", '{"id": "x"}', "\udcff"])
def test_a_corrupt_neighbour_is_logged_and_skipped(paths, damage):
    first, bad, last = (_finish(paths, job_id) for job_id in IDS)
    bad.write_bytes(damage.encode("utf-8", "surrogateescape"))
    before = bad.read_bytes()
    assert strip_identity_fields(paths) == 2
    assert bad.read_bytes() == before and IDS[1] in paths.log_file.read_text()
    assert not _problems(json.loads(first.read_text())) and not _problems(json.loads(last.read_text()))


def test_a_linked_record_is_never_followed(paths, tmp_path):
    outside = _finish(paths, IDS[0]).rename(tmp_path / "outside.json")
    before = outside.read_bytes()
    (paths.jobs_dir / f"{IDS[0]}.json").symlink_to(outside)
    _finish(paths, IDS[1])
    assert strip_identity_fields(paths) == 1
    assert outside.read_bytes() == before


def test_an_unfinished_record_in_jobs_is_logged_and_left(paths):
    path = _queue(paths, IDS[0]).rename(paths.jobs_dir / f"{IDS[0]}.json")
    before = path.read_bytes()
    assert strip_identity_fields(paths) == 0
    assert path.read_bytes() == before and "not finished" in paths.log_file.read_text()


def test_the_queue_is_left_alone(paths):
    queued = _queue(paths, IDS[0])
    running = _queue(paths, IDS[1])
    job_writer.claim(paths, IDS[1], WORKER, NOW)
    before = [(p.read_bytes(), p.stat().st_ino) for p in (queued, running)]
    assert strip_identity_fields(paths) == 0
    assert [(p.read_bytes(), p.stat().st_ino) for p in (queued, running)] == before


def test_a_finish_cut_short_keeps_its_one_file_and_can_be_completed(paths):
    done = _finish(paths, IDS[0])
    queued = paths.jobs_queue / done.name
    os.link(done, queued)
    before = done.read_bytes()
    assert strip_identity_fields(paths) == 0
    assert done.read_bytes() == before and os.path.samefile(done, queued)
    job_writer.complete_finish(paths, IDS[0])
    assert strip_identity_fields(paths) == 1 and not queued.exists()


def test_a_run_that_stops_halfway_is_completed_by_the_next(paths, monkeypatch):
    records = [_finish(paths, job_id) for job_id in IDS]
    replace, calls = job_downgrade._replace, []

    def stop(paths, target, record):
        calls.append(target)
        if len(calls) == 2:
            job_writer._write_temp(paths, record)       # its temp, then the power goes
            raise KeyboardInterrupt
        replace(paths, target, record)
    monkeypatch.setattr(job_downgrade, "_replace", stop)
    with pytest.raises(KeyboardInterrupt):
        strip_identity_fields(paths)
    assert [bool(_problems(json.loads(p.read_text()))) for p in records] == [False, True, True]
    monkeypatch.setattr(job_downgrade, "_replace", replace)
    assert strip_identity_fields(paths) == 2
    assert not any(_problems(json.loads(p.read_text())) for p in records)
    assert not list(paths.jobs_dir.glob(".*.tmp"))


def test_a_box_without_jobs_has_nothing_to_change(paths):
    assert strip_identity_fields(paths) == 0
