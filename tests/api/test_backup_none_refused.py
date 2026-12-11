# SPDX-License-Identifier: Apache-2.0
"""project.backup on a project whose manifest sets backup: none is refused
as an invalid request, before any job is queued."""
from __future__ import annotations

import pytest

from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from tests.api.fakes import StubHost

MANIFEST = "id: shop\nsource: bundle\nproject: shop\nhosts: [shop.example.com]\nservices:\n  web:\n    port: 8080\n{backup}"


def _invoke(paths):
    invoker = Invoker(build_registry(), paths, StubHost(),
                      AuditLog(paths.audit_log, create=True), jobs=True)
    return invoker.invoke("project.backup", {"project": "shop"}, Principal.operator())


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
