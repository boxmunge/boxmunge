# SPDX-License-Identifier: Apache-2.0
"""supply_chain.summary and supply_chain.project, and the tier fields of
security.project and security.summary."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.api.dev.fixture_host import FixtureHost
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, update_ledger
from tests.api.fakes import make_invoker

WEBUI = Principal.plugin("webui", Tier.OBSERVE)
A = "sha256:" + "a" * 64
NOW = datetime.now(timezone.utc)


def _call(paths, name, params=None):
    return make_invoker(paths, host=FixtureHost(paths)).invoke(name, params or {}, WEBUI).data


def _identify_shop(paths) -> None:
    entry = Entry(ref="nginx:1.27", repository="docker.io/library/nginx",
                  approved=Approval(A, "deploy", NOW - timedelta(days=1)), image_id=None,
                  seen=(Seen(A, NOW - timedelta(days=1), NOW - timedelta(days=1)),), last_failed=None, verified=None)
    update_ledger(paths, "shop", lambda _: Ledger("shop", {"web": entry}, {}))


def test_summary_lists_caddy_and_every_deployed_project(fixture_paths) -> None:
    _identify_shop(fixture_paths)
    summary = _call(fixture_paths, "supply_chain.summary")
    assert [t["target"] for t in summary["targets"]] == [
        "caddy", "billing", "blog", "shop", "wiki"]
    assert summary["counts"]["cooldown"] == 1 and summary["unreadable"] == []


def test_project_view(fixture_paths) -> None:
    _identify_shop(fixture_paths)
    shop = _call(fixture_paths, "supply_chain.project", {"project": "shop"})
    assert shop["target"] == "shop"
    assert [(s["service"], s["tier"]) for s in shop["services"]] == [
        ("web", "cooldown"), ("worker", "untrusted")]


def test_project_not_deployed(fixture_paths) -> None:
    with pytest.raises(ActionError) as excinfo:
        _call(fixture_paths, "supply_chain.project", {"project": "newapp"})
    assert excinfo.value.code is ErrorCode.CONFLICT


def test_security_project_includes_tier(fixture_paths) -> None:
    _identify_shop(fixture_paths)
    shop = _call(fixture_paths, "security.project", {"project": "shop"})
    assert [(s["service"], s["tier"], s["approved_digest"]) for s in shop["supply_chain"]] == [
        ("web", "cooldown", A), ("worker", "untrusted", None)]


def test_security_summary_counts_tiers(fixture_paths) -> None:
    _identify_shop(fixture_paths)
    counts = _call(fixture_paths, "security.summary")["tier_counts"]
    zero = {"verified": 0, "pinned": 0, "cooldown": 0, "built": 0, "untrusted": 0}
    assert counts == {**zero, "cooldown": 1, "untrusted": 6, "bases": zero}


def test_a_corrupt_ledger_is_unreadable_in_security_summary(fixture_paths) -> None:
    path = fixture_paths.supply_chain_ledger("shop")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")
    unreadable = _call(fixture_paths, "security.summary")["unreadable"]
    assert [u["project"] for u in unreadable] == ["shop"]


def test_a_broken_host_config_degrades_tiers_not_the_cve_summary(fixture_paths) -> None:
    fixture_paths.config_file.write_text("[")
    summary = _call(fixture_paths, "security.summary")
    assert summary["tier_counts"] is None and summary["projects_count"] == 5
    assert [u["project"] for u in summary["unreadable"]] == [None]
    sc = _call(fixture_paths, "supply_chain.summary")
    assert (sc["targets"], sc["counts"]) == ([], None)


def test_a_corrupt_caddy_ledger_is_unreadable_not_fatal(fixture_paths) -> None:
    path = fixture_paths.supply_chain_ledger("caddy")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")
    summary = _call(fixture_paths, "security.summary")
    assert [u["project"] for u in summary["unreadable"]] == ["caddy"]
    assert summary["tier_counts"] is not None


def test_security_project_reports_a_supply_chain_fault_beside_the_rest(fixture_paths) -> None:
    path = fixture_paths.supply_chain_ledger("billing")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")
    billing = _call(fixture_paths, "security.project", {"project": "billing"})
    assert billing["status"] == "quarantined" and billing["findings"]
    assert billing["supply_chain"] is None and str(path) in billing["supply_chain_error"]
