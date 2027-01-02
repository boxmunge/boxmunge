# SPDX-License-Identifier: Apache-2.0
"""project.backup refuses backup: none before queueing and again before execution."""
from __future__ import annotations

import json
import os
from functools import partial
from types import SimpleNamespace

import pytest

from boxmunge.access import store
from boxmunge.api import job_worker
from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.worker_identity import WorkerIdentity
from tests.access_helpers import OWNER, OWNER_KEY, put_access
from tests.api.fakes import StubHost

MANIFEST = "id: shop\nsource: bundle\nproject: shop\nhosts: [shop.example.com]\nservices:\n  web:\n    port: 8080\n{backup}"


def _invoke(paths, principal=Principal.operator(), access=None):
    invoker = Invoker(build_registry(), paths, StubHost(),
                      AuditLog(paths.audit_log, create=True), jobs=True, access=access)
    return invoker.invoke("project.backup", {"project": "shop"}, principal)


def _shop(paths, backup: str) -> None:
    paths.project_dir("shop").mkdir(parents=True)
    paths.project_manifest("shop").write_text(MANIFEST.format(backup=backup))


def test_backup_none_is_refused_with_how_to_enable(paths):
    _shop(paths, "backup:\n  type: none\n")
    with pytest.raises(ActionError) as caught:
        _invoke(paths)
    assert caught.value.code is ErrorCode.INVALID_PARAMS
    message = str(caught.value)
    assert "shop's manifest sets backup: none" in message
    assert "dump_command" in message and "deploy" in message
    assert not paths.jobs_queue.exists() or not list(paths.jobs_queue.iterdir())


def test_backup_unset_is_refused_too(paths):
    _shop(paths, "")
    with pytest.raises(ActionError) as caught:
        _invoke(paths)
    assert caught.value.code is ErrorCode.INVALID_PARAMS


def test_configured_backup_is_queued(paths):
    _shop(paths, "backup:\n  type: filesystem\n  service: web\n  dump_command: tar c /data\n")
    _invoke(paths)
    assert list(paths.jobs_queue.iterdir())


def test_queued_backup_refuses_a_manifest_changed_to_none(paths, monkeypatch):
    _shop(paths, "backup:\n  type: filesystem\n  service: web\n  dump_command: tar c /data\n")
    put_access(paths)
    access = partial(store.load_view, paths)
    job_id = _invoke(paths, Principal.owner(OWNER, "ssh", OWNER_KEY), access).data["id"]
    paths.project_manifest("shop").write_text(
        MANIFEST.format(backup="backup:\n  type: none\n"))
    monkeypatch.setattr(job_worker, "current",
                        lambda _proc: WorkerIdentity("boot-1", os.getpid(), 777))
    calls = []

    def snapshot(*args, **kw):
        calls.append(args)
        return SimpleNamespace(rc=0, snapshot=None, skipped="backup: none")
    monkeypatch.setattr("boxmunge.api.actions.operate_runtime.snapshot_locked",
                        snapshot)

    assert job_worker.run_job(paths, job_id, build_registry(), StubHost(), access=access) == 0

    record = json.loads((paths.jobs_dir / f"{job_id}.json").read_text())
    assert record["state"] == "failed"
    assert record["error"]["code"] == "invalid_params"
    message = record["error"]["message"]
    assert "shop's manifest sets backup: none" in message
    assert "dump_command" in message and "deploy" in message
    assert "internal error" not in message
    assert calls == []
