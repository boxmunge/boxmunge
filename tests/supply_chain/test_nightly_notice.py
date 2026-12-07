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
    groups = alert.body.split("\n\n")
    assert groups[0].endswith("Action may be needed: see Could not check and Held below.")
    # What needs the operator comes first, then what happened, then notes.
    assert [g.split(":")[0] for g in groups[1:-1]] == [
        "Could not check", "Held", "Updated", "Waiting", "First seen", "Other notes"]
    could, held, updated, waiting, first, notes = groups[1:-1]
    assert "`boxmunge container-update <project>`" in could
    assert could.endswith("- myapp/r: 429 rate limited")
    assert "`boxmunge supply-chain approve <project> <service>`" in held
    assert "`boxmunge supply-chain unpin" in held        # a pinned service is present
    assert held.endswith("- myapp/cache: 222222222222 (pinned)")
    assert updated.endswith("- myapp/db: now 222222222222 (its cooldown passed)")
    assert "no action needed" in waiting
    assert waiting.endswith("- myapp/web: 222222222222, until 2026-12-02T02:10:00Z")
    assert "Nothing was changed; no action needed." in first
    assert first.endswith("- myapp/q: 222222222222")
    assert notes == "Other notes:\n- myapp: web runs its autofix patch"
    assert groups[-1].startswith("Image codes are the first 12 characters")


def test_the_two_first_seen_services_of_the_incident() -> None:
    alert = digest_alert([TargetOutcome("join", (
        Step("backhaul", StepKind.IDENTIFIED, "sha256:e5538d0a8432" + "0" * 52,
             "grandfather", None, "d"),
        Step("front", StepKind.IDENTIFIED, "sha256:003a97808e78" + "0" * 52,
             "grandfather", None, "d")), (), ())])
    assert alert is not None and alert.body == (
        "What the nightly container update did to your approved images. No action needed.\n\n"
        "First seen: boxmunge recorded the images these services are running now as your "
        "approved baseline. Nothing was changed; no action needed.\n"
        "- join/backhaul: e5538d0a8432\n"
        "- join/front: 003a97808e78\n\n"
        "Image codes are the first 12 characters of each image's digest.")


def test_informational_nights_say_no_action_needed() -> None:
    for kind in (StepKind.IDENTIFIED, StepKind.SOAKING):
        alert = digest_alert([TargetOutcome("a", (_step("s", kind, clears=CLEARS),), ())])
        assert alert is not None and "No action needed." in alert.body.splitlines()[0]
        assert "Action may be needed" not in alert.body


def test_long_probe_errors_do_not_push_the_held_commands_out() -> None:
    from boxmunge.pushover import MESSAGE_LIMIT
    long = " ".join(["registry"] * 100)
    steps = (*(_step(f"r{i}", StepKind.PROBE_FAILED, detail=long) for i in range(3)),
             _step("cache", StepKind.PENDING))
    alert = digest_alert([TargetOutcome("a", steps, ())])
    assert alert is not None
    kept = alert.body[:MESSAGE_LIMIT - 40]
    assert kept.startswith("What the nightly container update did to your approved images. "
                           "Action may be needed")
    assert "`boxmunge supply-chain approve <project> <service>`" in kept
    assert "- a/r0: registry" in kept and "...\n" in kept


def test_held_and_not_yet_identified_is_not_told_to_approve() -> None:
    step = Step("db", StepKind.PENDING, D2, None, None, "d", held="pinned", unidentified=True)
    alert = digest_alert([TargetOutcome("a", (step,), ())])
    assert alert is not None
    assert "supply-chain approve" not in alert.body and "Action may be needed" not in alert.body
    assert "No action needed." in alert.body.splitlines()[0]
    assert "Held, not yet identified:" in alert.body
    assert "- a/db: 222222222222 (pinned)" in alert.body


def _base_notes() -> dict[str, list[str]]:
    """Real base notes, prefixed as container_update's hook does. The soaking,
    pending and probe lines and the multi-service hold come from the producing
    functions; the rebuilt / failed / window / not-judged / install lines are
    f-strings inline in rebuild_bases.rebuild_moved_bases and its hook, so are
    typed as they are there."""
    from boxmunge.supply_chain import rebuild
    base = lambda kind, **kw: Step("web", kind, D2, None, kw.get("clears"), "d",  # noqa: E731
                                   held=kw.get("held"), base="python:3.13")
    lines = rebuild.base_lines([base(StepKind.SOAKING, clears=CLEARS)])
    held = rebuild.base_lines([base(StepKind.PENDING, held="manual update stance")])
    failed = rebuild.base_lines([base(StepKind.PROBE_FAILED)])
    pair = [Step("a", StepKind.APPLY, D2, "cooldown", None, "d", base="python:3.13"),
            Step("b", StepKind.SOAKING, D2, None, CLEARS, "d", base="python:3.13")]
    held += list(rebuild.moved_bases(pair).held)
    moved = rebuild.moved_text({"web": {"python:3.13": D2}})
    return {
        "info": [*lines, f"rebuilt on {moved}", f"not rebuilt on {moved}: the nightly "
                 f"window closed"],
        "action": [*held, *failed, f"rebuild on {moved} failed; the push says why",
                   "bases not judged: OSError: boom",
                   "not rebuilt: an install is open (x)"],
    }


def _night(notes) -> str:
    alert = digest_alert([TargetOutcome("a", (), (), tuple(f"bases: {n}" for n in notes))])
    assert alert is not None
    return alert.body.splitlines()[0]


def test_each_base_note_is_classified_from_its_real_text() -> None:
    notes = _base_notes()
    for note in notes["info"]:
        assert _night([note]).endswith("No action needed."), note
    for note in notes["action"]:
        assert _night([note]).endswith("Action may be needed: see the notes below."), note
    # A mixed night is an action night.
    assert "Action may be needed" in _night([*notes["info"], notes["action"][0]])
    # The autofix note carries no prefix and needs nothing.
    autofix = digest_alert([TargetOutcome("a", (), (), ("web runs its autofix patch (x)",))])
    assert autofix is not None and "No action needed." in autofix.body.splitlines()[0]


def test_manual_stance_hold_has_no_unpin_hint() -> None:
    step = Step("db", StepKind.PENDING, D2, None, None, "d", held="manual update stance")
    alert = digest_alert([TargetOutcome("a", (step,), ())])
    assert alert is not None and "unpin" not in alert.body
    assert "- a/db: 222222222222 (manual update stance)" in alert.body


def test_a_group_lists_at_most_three_services_then_how_many_more() -> None:
    steps = tuple(_step(f"s{i}", StepKind.IDENTIFIED) for i in range(12))
    alert = digest_alert([TargetOutcome("a", steps, ())])
    assert alert is not None
    lines = alert.body.splitlines()
    assert sum(line.startswith("- a/s") for line in lines) == 3
    assert "- and 9 more" in lines


def test_on_a_busy_night_the_action_groups_survive_the_push_limit() -> None:
    from boxmunge.pushover import MESSAGE_LIMIT
    steps = tuple(_step(f"svc{i}", k, "cooldown", CLEARS, detail="x" * 60)
                  for k in (StepKind.APPLY, StepKind.SOAKING, StepKind.PENDING,
                            StepKind.IDENTIFIED, StepKind.PROBE_FAILED) for i in range(9))
    notes = tuple("web runs its autofix patch (built on sha256:" + "a" * 64 + "); upstream "
                  "sha256:" + "b" * 64 + " is approved, and the nightly autofix's upstream "
                  "catch-up moves it once that image is clean" for _ in range(4))
    alert = digest_alert([TargetOutcome("myapp", steps, tuple(s.service for s in steps), notes)])
    assert alert is not None
    # Pushover cuts the tail (pushover._fit): what may need action leads, so it stays.
    kept = alert.body[:MESSAGE_LIMIT - 40]
    assert "Could not check:" in kept and "Held:" in kept
    assert kept.count("\n- ") >= 6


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
    assert alert is not None
    waiting, signature = alert.body.split("\n\n")[1:3]
    assert waiting.endswith("- myapp/web: 222222222222, until 2026-12-02T02:10:00Z")
    assert signature.startswith("Signature check failed: ")
    assert signature.endswith("- myapp/web: signature check failed: cosign verify x failed "
                              "(exit 12): no matching")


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
