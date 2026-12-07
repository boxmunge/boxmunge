# SPDX-License-Identifier: Apache-2.0
"""The interface pruners import (api) and the audited lifecycle (actions)."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from boxmunge.api.audit import AuditError
from boxmunge.holds import actions, api, store
from boxmunge.holds.model import HoldError
from tests.test_holds.test_model_store import NOW, WHO


class FakeAudit:
    def __init__(self, fail_on: str | None = None) -> None:
        self.entries: list[tuple] = []
        self.fail_on = fail_on

    def __call__(self, action, outcome, params, message=None) -> None:
        if outcome == self.fail_on:
            raise AuditError("disk full (test)")
        self.entries.append((action, outcome, params))


def _start(paths, audit=None, **kw):
    args = dict(reason="abuse report 42", project=None, sources=("journal", "crowdsec"),
                who=WHO, now=NOW)
    return actions.start(paths, **{**args, **kw}, audit=audit or FakeAudit())


def test_lifecycle_start_renew_end_each_audited(paths) -> None:
    audit = FakeAudit()
    h = _start(paths, audit)
    assert api.is_held("journal", paths=paths) == h
    assert api.is_held("audit", paths=paths) is None
    renewed = actions.renew(paths, h.id, who=WHO, now=NOW + timedelta(days=80), audit=audit)
    assert renewed.renew_by() == NOW + timedelta(days=170)
    ended = actions.end(paths, h.id, who=WHO, now=NOW + timedelta(days=81), audit=audit)
    assert not ended.open and api.is_held("journal", paths=paths) is None
    assert store.load(paths) == (ended,)              # ended holds stay, as history
    assert [(a, o) for a, o, _ in audit.entries] == [
        (f"retention.hold_{k}", o) for k in ("start", "renew", "end")
        for o in ("accepted", "succeeded")]
    with pytest.raises(HoldError, match="ended"):
        actions.renew(paths, h.id, who=WHO, audit=audit)


def test_the_audit_log_names_no_reason_and_no_project(paths) -> None:
    """logs/audit.jsonl is the deploy user's: it gets a digest of them."""
    audit = FakeAudit()
    h = _start(paths, audit, project="secretproj", sources=("caddy",),
               reason="complaint about secretproj")
    text = json.dumps(audit.entries)
    assert "secretproj" not in text and "complaint" not in text
    params = audit.entries[0][2]
    assert params["id"] == h.id and params["scope"] == "project"
    assert params["sources"] == ["caddy"] and params["sudo_user"] == "alice"
    assert params["details_hmac"] == actions.details_digest(h)


def test_the_audit_digest_cannot_be_guessed_without_root_s_salt(paths) -> None:
    import hashlib
    a = _start(paths, project="p1", sources=("caddy",), reason="same")
    b = _start(paths, project="p1", sources=("caddy",), reason="same")
    plain = hashlib.sha256(json.dumps({"project": "p1", "reason": "same"},
                                      sort_keys=True).encode()).hexdigest()
    assert actions.details_digest(a) != actions.details_digest(b)
    assert plain not in (actions.details_digest(a), actions.details_digest(b))
    assert store.load(paths)[0].salt == a.salt          # kept in root's record only


@pytest.mark.parametrize("kind", ["start", "renew", "end"])
def test_an_audit_failure_leaves_the_record_unchanged(paths, kind) -> None:
    if kind != "start":
        h = _start(paths)
    before = store.record_path(paths).read_bytes() if kind != "start" else None
    with pytest.raises(actions.AuditFailed) as e:
        if kind == "start":
            _start(paths, FakeAudit(fail_on="accepted"))
        else:
            getattr(actions, kind)(paths, h.id, who=WHO, audit=FakeAudit(fail_on="accepted"))
    assert e.value.result is None
    if kind == "start":
        assert store.load(paths) == ()
    else:
        assert store.record_path(paths).read_bytes() == before


def test_an_outcome_that_cannot_be_audited_reports_the_change_made(paths) -> None:
    with pytest.raises(actions.AuditFailed) as e:
        _start(paths, FakeAudit(fail_on="succeeded"))
    assert e.value.result is not None and store.load(paths) == (e.value.result,)


def test_a_corrupt_record_refuses_a_start_before_anything_is_audited(paths) -> None:
    paths.upgrade_root.mkdir(mode=0o700)
    store.record_path(paths).write_text("garbage")
    audit = FakeAudit()
    with pytest.raises(store.HoldStateError):
        _start(paths, audit)
    assert audit.entries == []
    assert store.record_path(paths).read_text() == "garbage"


def test_project_holds_and_the_pruner_interface(paths) -> None:
    box = _start(paths, sources=("journal", "offsite"))
    proj = _start(paths, project="myapp", sources=("caddy", "offsite"))
    assert api.is_held("offsite", paths=paths) == box            # box-wide: any project
    assert api.is_held("offsite", "other", paths=paths) == box
    assert api.is_held("caddy", "myapp", paths=paths) == proj
    assert api.is_held("caddy", "other", paths=paths) is None
    assert api.is_held("caddy", paths=paths) is None              # box-wide asks box holds only
    assert api.held_projects("caddy", paths=paths) == frozenset({"myapp"})
    assert api.held_projects("journal", paths=paths) == frozenset()
    with pytest.raises(ValueError):
        api.is_held("bogus", paths=paths)
    with pytest.raises(HoldError):
        api.is_held("caddy", "../etc", paths=paths)


def test_the_interface_fails_safe_on_a_corrupt_record(paths) -> None:
    paths.upgrade_root.mkdir(mode=0o700)
    store.record_path(paths).write_text('{"version": 1, "holds": [{"id": 1}]}')
    with pytest.raises(api.HoldStateError):
        api.is_held("caddy", "myapp", paths=paths)
    with pytest.raises(api.HoldStateError):
        api.held_projects("offsite", paths=paths)


def test_unknown_or_hostile_ids_are_refused_before_anything(paths) -> None:
    _start(paths)
    for bad in ("../../holds.json", "01JF3Z8V4QK7W2M5N6P8R9S0TZ"):
        with pytest.raises(HoldError):
            actions.end(paths, bad, who=WHO, audit=FakeAudit())


def test_a_clock_stepped_back_never_writes_a_record_that_cannot_load(paths) -> None:
    h = _start(paths)
    renewed = actions.renew(paths, h.id, who=WHO, now=NOW - timedelta(days=3),
                            audit=FakeAudit())
    assert renewed.renewed_at == NOW
    ended = actions.end(paths, h.id, who=WHO, now=NOW - timedelta(days=5), audit=FakeAudit())
    assert ended.ended_at == NOW and store.load(paths) == (ended,)


def test_hold_list_json_never_shows_the_salt(paths) -> None:
    from boxmunge.holds import report
    h = _start(paths)
    doc = report.as_json(store.load(paths), NOW)
    assert "salt" not in doc["holds"][0] and h.salt not in json.dumps(doc)


def test_the_retention_view_line_names_holds_but_never_reasons(paths) -> None:
    from boxmunge.holds import report
    assert report.summary_line(paths, NOW) == "holds: none open"
    h = _start(paths, project="myapp", sources=("caddy",), reason="secret matter")
    line = report.summary_line(paths, NOW)
    assert h.id in line and "project myapp" in line and "secret" not in line
    assert "not enforced yet" not in line          # the scrubber consults caddy holds
    _start(paths, project="other", sources=("offsite",), reason="r")
    assert "not enforced yet for offsite" in report.summary_line(paths, NOW)
    store.record_path(paths).write_text("garbage")
    assert "cannot be read" in report.summary_line(paths, NOW)
