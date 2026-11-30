# SPDX-License-Identifier: Apache-2.0
"""The nightly supply-chain digest and the digest-drift push."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.nightly_notice import (
    TITLE, TargetOutcome, digest_alert, drift_message,
)

D2 = "sha256:" + "2" * 64
CLEARS = datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)


def _step(service, kind, how=None, clears=None, detail="d"):
    return Step(service, kind, D2, how, clears, detail)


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


def test_a_failed_signature_check_is_shown_on_its_line() -> None:
    alert = digest_alert([TargetOutcome("myapp", (
        Step("web", StepKind.SOAKING, D2, None, CLEARS, "d",
             "signature check failed: cosign verify x failed (exit 12): no matching"),),
        ())])
    assert alert is not None and alert.body == (
        "myapp/web: 222222222222 soaking, cooldown clears 2026-12-02T02:10:00Z; signature "
        "check failed: cosign verify x failed (exit 12): no matching")


TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"
LONG = "I checked: " + "the publisher's release workflow and signing docs. " * 10


def _add_trust(paths, project: str, created) -> None:
    from boxmunge.supply_chain.decisions import Decision, add_decision
    from boxmunge.supply_chain.verify import Identity
    add_decision(paths, project, Decision(
        id=TRUST_ID, kind="trust", project=project, service=None, repository=None,
        digest=None, identity=Identity("https://accounts.google.com", r"^ci@example\.com$",
                                       "ghcr.io/example/"),
        reason="ours", attestation=LONG.strip(), actor="agent:mcp(claude)",
        created_at=created, name="Example"))


def test_notice_reports_trust_once_with_untrust_command(paths) -> None:
    from boxmunge.supply_chain.nightly_notice import mark_trust_notices, trust_notices
    _add_trust(paths, "myapp", CLEARS)
    night = CLEARS + timedelta(hours=1)
    (line,) = trust_notices(paths, night)
    assert line == (
        f"agent:mcp(claude) trusted publisher Example (https://accounts.google.com, "
        rf"^ci@example\.com$) for myapp because: {LONG.strip()[:300]}.... "
        f"Undo: boxmunge supply-chain untrust myapp {TRUST_ID}")
    alert = digest_alert([], [line])
    assert alert is not None and alert.body == line
    mark_trust_notices(paths, night)
    assert trust_notices(paths, night + timedelta(days=1)) == []
    assert digest_alert([], []) is None


def test_trust_notice_state_in_the_future_is_refused(paths) -> None:
    from boxmunge.state import StateError
    from boxmunge.supply_chain.nightly_notice import mark_trust_notices, trust_notices
    mark_trust_notices(paths, CLEARS)
    with pytest.raises(StateError, match="in the future"):
        trust_notices(paths, CLEARS - timedelta(hours=1))
