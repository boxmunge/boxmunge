# SPDX-License-Identifier: Apache-2.0
"""Immutable evidence, hostile files, publication ordering and 0.12 downgrade."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

from boxmunge.api import admission, job_retention, job_writer
from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.jobs import JOB_SCHEMA, JobStore
from boxmunge.api.job_worker import run_job
from boxmunge.api.worker_identity import WorkerIdentity
from boxmunge.api.principal import Principal
from boxmunge.api.schema import validate
from boxmunge.state import StateError
from tests.api.fakes import StubHost, registry_results

ID = "01J00000000000000000000000"
NOW = datetime.now(timezone.utc)


def record(principal="plugin:dashboard"):
    return job_writer.new_record(ID, "project.backup", {"project": "myapp"},
                                 principal, "myapp", NOW)


def test_immutable_and_bound_to_exact_job(paths):
    original = record()
    evidence = admission.write(paths, original, {"state": "a", "targets": {}})
    path = admission.admission_path(paths, ID)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert admission.read(paths, original) == evidence
    with pytest.raises(FileExistsError):
        admission.write(paths, original, {"state": "b"})
    assert admission.read(paths, original) == evidence
    for field, changed in (("id", "01J00000000000000000000001"),
                           ("action", "project.pause"), ("principal", "plugin:other"),
                           ("params", '{"project":"other"}')):
        altered = {**original, field: changed}
        with pytest.raises(StateError, match="missing, unreadable or mismatched"):
            admission.read(paths, altered)


def test_a_rehashed_plan_cannot_avoid_job_binding(paths):
    original = record()
    evidence = admission.write(paths, original, {"state": "a"})
    evidence["plan"]["state"] = "b"
    admission.admission_path(paths, ID).write_text(json.dumps(evidence))
    with pytest.raises(StateError, match="binding mismatch"):
        admission.read(paths, original)


@pytest.mark.parametrize("kind", ["symlink", "dangling", "fifo", "hardlink", "directory"])
def test_hostile_admission_is_refused_without_reading_or_blocking(paths, tmp_path, kind):
    path = admission.admission_path(paths, ID)
    path.parent.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("private")
    if kind == "symlink":
        path.symlink_to(outside)
    elif kind == "dangling":
        path.symlink_to(tmp_path / "missing")
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "hardlink":
        os.link(outside, path)
    else:
        path.mkdir()
    with pytest.raises(StateError):
        admission.read(paths, record())
    with pytest.raises(FileExistsError):
        admission.write(paths, record(), {})
    assert outside.read_text() == "private"


def test_one_concurrent_publisher_wins(paths):
    def publish(_):
        try:
            admission.write(paths, record(), {"state": "a"})
            return True
        except FileExistsError:
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(publish, range(4))).count(True) == 1
    admission.read(paths, record())


def test_sidecar_synced_before_agent_job_publication(paths, monkeypatch):
    from boxmunge.api import invoke as invoke_module
    paths.project_dir("myapp").mkdir(parents=True)
    seen = []
    publish = job_writer.publish
    def checked(p, job):
        admission.read(p, job)
        seen.append(job["id"])
        return publish(p, job)
    monkeypatch.setattr(invoke_module, "publish", checked)
    invoker = Invoker(build_registry(), paths, StubHost(), AuditLog(paths.audit_log, create=True),
                      jobs=True)
    result = invoker.invoke("project.backup", {"project": "myapp"}, Principal.agent("test"))
    assert seen == [result.data["id"]]
    assert validate(JOB_SCHEMA, result.data) == []


def test_failed_sidecar_sync_never_publishes_a_job(paths, monkeypatch):
    from boxmunge.api import invoke as invoke_module
    from boxmunge.api.result import ActionError
    paths.project_dir("myapp").mkdir(parents=True)
    def failed(*args):
        raise OSError("injected admission fsync failure")
    monkeypatch.setattr(invoke_module, "write_admission", failed)
    invoker = Invoker(build_registry(), paths, StubHost(), AuditLog(paths.audit_log, create=True),
                      jobs=True)
    with pytest.raises(ActionError, match="not queued"):
        invoker.invoke("project.backup", {"project": "myapp"}, Principal.agent("test"))
    assert not list(paths.jobs_queue.glob("*.json"))


@pytest.mark.parametrize("kind", ["missing", "tampered"])
def test_current_worker_fails_closed_before_handler(paths, kind, monkeypatch):
    monkeypatch.setattr("boxmunge.api.job_worker.current",
                        lambda proc: WorkerIdentity("boot-1", os.getpid(), 1))
    job = record()
    if kind == "tampered":
        admission.write(paths, job, {})
        admission.admission_path(paths, ID).write_text("{}")
    job_writer.publish(paths, job)
    assert run_job(paths, ID, build_registry(), StubHost()) == 0
    finished = JobStore(paths, result_schemas=registry_results).get(ID)
    assert finished["state"] == "failed"
    assert "Admission" in finished["error"]["message"]
    assert "Nothing was run" in finished["error"]["message"]


def load_legacy(name):
    path = Path(__file__).resolve().parents[1] / "fixtures" / "api012" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"legacy012_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_012_reader_and_worker_accept_format_and_refuse_plugin_job(paths, monkeypatch):
    legacy_jobs, legacy_worker = load_legacy("jobs"), load_legacy("job_worker")
    monkeypatch.setattr(legacy_worker, "current",
                        lambda proc: WorkerIdentity("boot-1", os.getpid(), 1))
    job = record()
    admission.write(paths, job, {"state": "test"})
    assert validate(legacy_jobs.JOB_SCHEMA, job) == []
    job_writer.publish(paths, job)
    store = legacy_jobs.JobStore(paths, result_schemas=registry_results)
    assert store.get(ID)["state"] == "queued"
    assert legacy_worker.run_job(paths, ID, build_registry(), StubHost()) == 0
    result = store.get(ID)
    assert result["state"] == "failed"
    assert "only jobs published by an operator or an agent" in result["error"]["message"]
    assert "Nothing was run" in result["error"]["message"]
    assert admission.admission_path(paths, ID).is_file()


def test_retention_removes_orphan_sidecars_but_preserves_queued_evidence(paths):
    job = record()
    admission.write(paths, job, {})
    path = admission.admission_path(paths, ID)
    old = NOW - timedelta(days=15)
    os.utime(path, (old.timestamp(), old.timestamp()))
    job_retention.prune(paths, NOW)
    assert not path.exists()
    admission.write(paths, job, {})
    os.utime(path, (old.timestamp(), old.timestamp()))
    job_writer.publish(paths, job)
    job_retention.prune(paths, NOW)
    assert path.exists()
