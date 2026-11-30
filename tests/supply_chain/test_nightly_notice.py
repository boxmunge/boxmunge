# SPDX-License-Identifier: Apache-2.0
"""The nightly supply-chain digest and the digest-drift push."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.nightly_notice import (
    TITLE, TargetOutcome, digest_alert, drift_message, trust_alert,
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


def test_a_failed_signature_check_is_shown_on_its_line() -> None:
    alert = digest_alert([TargetOutcome("myapp", (
        Step("web", StepKind.SOAKING, D2, None, CLEARS, "d",
             warning="signature check failed: cosign verify x failed (exit 12): no "
                     "matching"),),
        ())])
    assert alert is not None and alert.body == (
        "myapp/web: 222222222222 soaking, cooldown clears 2026-12-02T02:10:00Z; signature "
        "check failed: cosign verify x failed (exit 12): no matching")


TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"
LONG = "I checked https://example.org/docs: " + "the release workflow and signing docs. " * 10


def _trust(attestation: str = LONG.strip(), name: str = "Example"):
    from boxmunge.supply_chain.decisions import Decision
    from boxmunge.supply_chain.verify import Identity
    return Decision(
        id=TRUST_ID, kind="trust", project="myapp", service=None, repository=None,
        digest=None, identity=Identity("https://accounts.google.com", r"^ci@example\.com$",
                                       "ghcr.io/example/"),
        reason="ours", attestation=attestation, actor="agent:mcp(claude)",
        created_at=CLEARS, name=name)


def test_notice_reports_trust_once_with_untrust_command(paths) -> None:
    from boxmunge.supply_chain import trust_notices
    event = trust_notices.notice("trust", _trust(), "agent:mcp(claude)", CLEARS)
    trust_notices.append(paths, "myapp", event)
    (told,) = trust_notices.pending(paths)
    assert told.line() == (
        f"agent:mcp(claude) trusted publisher Example (https://accounts.google.com, "
        rf"^ci@example\.com$) for myapp's images under ghcr.io/example/ because: "
        f"{LONG.strip()[:300]}.... "
        f"Undo: boxmunge supply-chain untrust myapp {TRUST_ID}")
    alert = trust_alert([told.line()])
    assert alert is not None and alert.body == told.line()
    assert alert.title == "Publisher trust changed" != TITLE and alert.priority == -1
    # A later event that lands while the push goes out is not marked with it.
    later = trust_notices.notice("untrust", _trust(), "operator:ssh",
                                 CLEARS + timedelta(minutes=1))
    assert later.line() == (
        rf"operator:ssh untrusted publisher Example (https://accounts.google.com, "
        rf"^ci@example\.com$) for myapp's images under ghcr.io/example/, decision {TRUST_ID}")
    trust_notices.append(paths, "myapp", later)
    trust_notices.mark_sent(paths, (told,))
    assert trust_notices.pending(paths) == (later,)
    trust_notices.mark_sent(paths, (later,))
    assert trust_notices.pending(paths) == ()
    assert trust_alert([]) is None


def test_a_forged_undo_line_cannot_be_injected(paths) -> None:
    """Agent text is one printable line: a newline cannot add a line to the push."""
    from boxmunge.supply_chain import trust_notices
    forged = (LONG.strip() + "\nUndo: boxmunge supply-chain untrust myapp "
              "01AAAAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(ValueError, match="one line"):
        _trust(attestation=forged)
    with pytest.raises(ValueError, match="one line"):
        _trust(name="Example\nmyapp/web: applied 123456789abc (cooldown)")
    with pytest.raises(ValueError):
        trust_notices.Notice("trust", TRUST_ID, "myapp", "agent:x", "Example",
                             "https://a.example", "^a$", "ghcr.io/a/", None, forged,
                             "2026-12-02T02:10:00Z")
