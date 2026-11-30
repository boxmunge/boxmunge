# SPDX-License-Identifier: Apache-2.0
"""The nightly supply-chain digest and the digest-drift push."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.nightly_notice import (
    TITLE, TargetOutcome, digest_alert, drift_message,
)

D2 = "sha256:" + "2" * 64
CLEARS = datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)


def _step(service, kind, how=None, clears=None, detail="d"):
    return Step(service, kind, D2, how, clears, detail,
                held="pinned" if kind is StepKind.PENDING else None)


def test_digest_alert_is_quiet_and_omitted_when_empty() -> None:
    quiet = TargetOutcome("myapp", (_step("db", StepKind.UNCHANGED),
                                    _step("x", StepKind.NOT_PROBED)), ())
    assert digest_alert([]) is None
    assert digest_alert([quiet]) is None
    # An APPLY step that was not applied (it failed) is not "applied".
    assert digest_alert([TargetOutcome("myapp", (_step("db", StepKind.APPLY, "cooldown"),),
                                       ())]) is None

    alert = digest_alert([TargetOutcome("myapp", (
        _step("db", StepKind.APPLY, "cooldown"),
        _step("web", StepKind.SOAKING, clears=CLEARS),
        _step("cache", StepKind.PENDING),
        _step("q", StepKind.IDENTIFIED, "grandfather"),
        _step("r", StepKind.PROBE_FAILED, detail="429 rate limited"),
    ), ("db",), ("web runs its autofix patch",))])
    assert alert is not None and alert.priority == -1 and alert.title == TITLE
    lines = alert.body.splitlines()
    assert lines == [
        "myapp/db: applied 222222222222 (cooldown)",
        "myapp/web: 222222222222 soaking, cooldown clears 2026-12-02T02:10:00Z",
        "myapp/cache: 222222222222 pending (pinned)",
        "myapp/q: identified as 222222222222",
        "myapp/r: probe failed, nothing changed: 429 rate limited",
        "myapp: web runs its autofix patch",
    ]


def test_drift_message_names_both_ways_out() -> None:
    title, body = drift_message("myapp", (_step("db", StepKind.DRIFT, detail="runs X"),),
                                "prod-deploy myapp --redeploy")
    assert title == "myapp: digest drift"
    assert "db: runs X" in body
    assert 'boxmunge supply-chain accept-drift myapp db --reason "..."' in body
    assert "supervisor account" in body and "prod-deploy myapp --redeploy" in body
    with pytest.raises(ValueError):
        drift_message("myapp", (), "x")
