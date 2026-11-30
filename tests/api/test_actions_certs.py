# SPDX-License-Identifier: Apache-2.0
"""project.certs_retry and the dns_pending parameter of the release actions."""
from __future__ import annotations

import pytest

from boxmunge import dns_preflight
from boxmunge.api.actions import build_registry, certs, operate_release
from boxmunge.api.job_capture import CoreFailed
from boxmunge.certs_retry import RetryOutcome
from tests.api.test_actions_operate_release import CORES, _run, _Slot
from tests.cert_helpers import live

REGISTRY = build_registry()


@pytest.mark.parametrize("name", ["project.stage", "project.promote", "project.deploy"])
def test_dns_pending_reaches_the_core(paths, monkeypatch, name) -> None:
    seen = []

    def core(*_a, **_k):
        seen.append(dns_preflight._CURRENT.get().given)
        return 0
    monkeypatch.setattr(operate_release, CORES[name], core)
    monkeypatch.setattr(operate_release, "load_slot", lambda p, n: _Slot())
    _run(paths, name, dns_pending=True)
    _run(paths, name)
    assert seen == [True, False]


def test_certs_retry_returns_each_host(paths) -> None:
    live(paths, "myapp", ["myapp.example.com"])
    data = _run(paths, "project.certs_retry")
    assert data["all_issued"] and data["hosts"][0]["host"] == "myapp.example.com"
    assert REGISTRY.get("project.certs_retry").cli == "certs"


def test_a_retry_that_leaves_a_host_without_a_certificate_fails_the_job(paths,
                                                                        monkeypatch) -> None:
    seen = []

    def failing(project, paths_):
        seen.append(dns_preflight._CURRENT.get().given)
        return RetryOutcome(1, [])
    monkeypatch.setattr(certs, "retry_locked", failing)
    with pytest.raises(CoreFailed) as e:
        _run(paths, "project.certs_retry", dns_pending=True)
    assert "certs retry" in str(e.value) and seen == [True]
