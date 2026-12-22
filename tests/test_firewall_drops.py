# SPDX-License-Identifier: Apache-2.0
"""Firewall drops: nft's counters parsed, folded into root's record across
resets, and shown to the shield only from a record root wrote."""
from __future__ import annotations

import copy
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import root_health
from boxmunge.api.actions.traffic import FIREWALL
from boxmunge.api.schema import validate
from boxmunge.commands import check_all
from boxmunge.firewall_drops import (
    FUTURE, NO_BOUNCER_TABLES, NO_UFW, NOT_RECORDED, STALE, UNTRUSTED, detail, nft, policy, record,
)
from boxmunge.traffic_shield import NO_PREVIOUS, UNEXPECTED, UNREADABLE

FIXTURE = Path(__file__).parent / "fixtures" / "firewall_drops" / "nft-ruleset.json"
T0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
STEP = timedelta(minutes=5)
# The fixture's drop and reject rules (see tests/fixtures/firewall_drops).
UFW_TOTAL = (3305 + 1210 + 77 + 240 + 503 + 4 + 9, 170532 + 72600 + 4620 + 14400 + 39234 + 320 + 540)
CROWDSEC_TOTAL = (6210 + 1204 + 14 + 3, 372600 + 72240 + 1120 + 240)


@pytest.fixture(autouse=True)
def _trust_this_uid(monkeypatch):
    """Tests run unprivileged: the record they write is owned by their uid."""
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(record, "read_boot_id", lambda: "boot-a")   # there is no /proc on every dev machine
    monkeypatch.setattr(policy, "read", lambda: {})   # UFW's default deny: tests/test_firewall_drops_policy.py


def ruleset() -> dict:
    return json.loads(FIXTURE.read_text())


def totals(counters: nft.Counters) -> tuple[int, int]:
    return (sum(p for p, _ in counters.rules.values()), sum(b for _, b in counters.rules.values()))


def bump(doc: dict, chain: str, packets: int, octets: int) -> dict:
    """`doc` with every counted rule of `chain` grown by the given amounts."""
    doc = copy.deepcopy(doc)
    for item in doc["nftables"]:
        rule = item.get("rule")
        if rule and rule["chain"] == chain:
            for e in rule["expr"]:
                if "counter" in e:
                    e["counter"]["packets"] += packets
                    e["counter"]["bytes"] += octets
    return doc


def where(item: dict) -> tuple[str | None, str | None]:
    """(table, chain) an nft JSON item belongs to."""
    (kind, body), = item.items()
    return (body.get("name") if kind == "table" else body.get("table"),
            body.get("name") if kind == "chain" else body.get("chain"))


def without(doc: dict, drop) -> dict:
    return {"nftables": [i for i in doc["nftables"] if "metainfo" in i or not drop(*where(i))]}


def set_counters(doc: dict, tables: set[str], packets: int, octets: int) -> dict:
    doc = copy.deepcopy(doc)
    for item in doc["nftables"]:
        rule = item.get("rule")
        if rule and rule["table"] in tables:
            for e in rule["expr"]:
                if "counter" in e:
                    e["counter"] = {"packets": packets, "bytes": octets}
    return doc


def reading(doc: dict):
    return lambda: nft.parse(doc)


def view(paths, now, warned=None):
    out = record.view(paths, now, lambda key, detail: (warned if warned is not None else []).append(detail))
    assert validate(FIREWALL, {**out, "detail": detail.empty()}) == []   # the watcher adds detail
    return out


# --- nft -----------------------------------------------------------------

def test_the_fixture_counts_ufw_and_the_bouncer_apart_and_never_docker():
    found = nft.parse(ruleset())
    assert totals(found["ufw"]) == UFW_TOTAL
    assert totals(found["crowdsec"]) == CROWDSEC_TOTAL
    assert found["ufw"].missing is None and found["crowdsec"].missing is None
    assert not any("DOCKER" in key for c in found.values() for key in c.rules)
    assert "ip/filter/ufw-user-limit/141" in found["ufw"].rules           # a native reject
    assert "ip6/filter/ufw6-user-limit/441" in found["ufw"].rules         # an xtables REJECT
    assert "ip/filter/ufw-user-limit/140" not in found["ufw"].rules       # LOG: not a drop


def test_a_ruleset_without_ufw_or_the_bouncer_tables_says_so():
    doc = without(ruleset(), lambda table, chain: table in {"crowdsec", "crowdsec6"}
                  or str(chain).startswith("ufw"))
    found = nft.parse(doc)
    assert found["ufw"].missing == NO_UFW and found["crowdsec"].missing == NO_BOUNCER_TABLES


@pytest.mark.parametrize("doc", [[], {"nftables": "x"},
                                 {"nftables": [{"rule": {"family": "ip", "table": "crowdsec", "chain": "c",
                                                         "handle": 1, "expr": [{"counter": {"packets": -1, "bytes": 0}},
                                                                               {"drop": None}]}}]}])
def test_another_shape_is_a_value_error(doc):
    with pytest.raises(ValueError):
        nft.parse(doc)


def test_nft_is_run_time_bound_and_terse(monkeypatch):
    seen = {}

    def fake(cmd, **kw):
        seen.update(cmd=cmd, **kw)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(ruleset()), "")
    monkeypatch.setattr("shutil.which", lambda name, path=None: "/usr/sbin/nft")
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded", fake)
    assert totals(nft.read()["crowdsec"]) == CROWDSEC_TOTAL
    assert seen["cmd"] == ["/usr/sbin/nft", "-j", "-t", "list", "ruleset"] and seen["timeout"] <= 10


def test_nft_timing_out_or_failing_is_unreadable(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, path=None: "/usr/sbin/nft")

    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded", slow)
    with pytest.raises(nft.NftError) as e:
        nft.read()
    assert e.value.reason == UNREADABLE
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "not json", ""))
    with pytest.raises(nft.NftError) as e:
        nft.read()
    assert e.value.reason == UNEXPECTED


# --- the record ----------------------------------------------------------

def test_first_tick_has_no_previous_then_drops_count_per_interval(paths):
    base = ruleset()
    record.tick(paths, now=T0, read=reading(base))
    first = view(paths, T0 + timedelta(seconds=10))
    assert {(u["source"], u["reason"]) for u in first["unavailable"]} == {
        ("ufw", NO_PREVIOUS), ("crowdsec", NO_PREVIOUS)}
    assert first["as_of"] == "2026-12-18T12:00:00Z"
    later = bump(bump(base, "crowdsec-input", 30, 1800), "ufw-before-input", 6, 360)
    record.tick(paths, now=T0 + STEP, read=reading(later))
    out = view(paths, T0 + STEP)
    assert out["unavailable"] == []
    # ufw-before-input's accepts grew too: only its drop (invalid packets) counts.
    assert out["ufw"] == {"packets_5m": 6, "bytes_5m": 360, "interval_s": 300, "per_min": 1.2,
                          "packets_24h": 6, "bytes_24h": 360, "covered_s": 300}
    assert out["crowdsec"]["packets_5m"] == 30 and out["crowdsec"]["per_min"] == 6.0


def test_a_reset_counts_from_zero_never_negative(paths):
    base = bump(ruleset(), "crowdsec-input", 1000, 60000)
    record.tick(paths, now=T0, read=reading(base))
    record.tick(paths, now=T0 + STEP, read=reading(bump(base, "crowdsec-input", 10, 600)))
    # A bouncer restart reloads the tables: same handles, counters back near zero.
    reloaded = set_counters(ruleset(), {"crowdsec", "crowdsec6"}, 2, 120)
    record.tick(paths, now=T0 + 2 * STEP, read=reading(reloaded))
    out = view(paths, T0 + 2 * STEP)
    assert out["crowdsec"]["packets_5m"] == 4 * 2 and out["crowdsec"]["bytes_5m"] == 4 * 120
    assert out["crowdsec"]["packets_24h"] == 10 + 8
    assert out["ufw"]["packets_5m"] == 0


def test_a_reboot_discards_the_baselines_so_the_first_reading_counts_nothing(paths):
    base = bump(ruleset(), "crowdsec-input", 1000, 60000)
    record.tick(paths, now=T0, read=reading(base), boot_id="boot-a")
    # After a reboot the counters restart and may already pass their old values.
    grown = bump(base, "crowdsec-input", 500, 30000)
    record.tick(paths, now=T0 + STEP, read=reading(grown), boot_id="boot-b")
    assert {(u["source"], u["reason"]) for u in view(paths, T0 + STEP)["unavailable"]} == {
        ("ufw", NO_PREVIOUS), ("crowdsec", NO_PREVIOUS)}
    record.tick(paths, now=T0 + 2 * STEP, read=reading(bump(grown, "crowdsec-input", 5, 300)), boot_id="boot-b")
    out = view(paths, T0 + 2 * STEP)
    assert out["unavailable"] == [] and out["crowdsec"]["packets_5m"] == 5
    assert record.load(paths, T0 + 2 * STEP)["boot_id"] == "boot-b"


def test_points_out_of_order_or_after_written_at_are_not_a_record(paths):
    record.tick(paths, now=T0, read=reading(ruleset()))
    record.tick(paths, now=T0 + STEP, read=reading(ruleset()))
    doc = json.loads(paths.firewall_drops.read_text())
    doc["points"].reverse()
    record.write(paths, doc)
    assert reasons(view(paths, T0 + STEP)) == {UNEXPECTED}
    doc["points"].reverse()
    doc["written_at"] = T0.isoformat()
    record.write(paths, doc)
    assert reasons(view(paths, T0 + STEP)) == {UNEXPECTED}


def test_a_rule_with_a_new_handle_is_counted_whole(paths):
    base = ruleset()
    record.tick(paths, now=T0, read=reading(base))
    reloaded = copy.deepcopy(base)
    for item in reloaded["nftables"]:
        rule = item.get("rule")
        if rule and rule["chain"] == "ufw-skip-to-policy-input":
            rule["handle"] = 9001
            rule["expr"][0]["counter"] = {"packets": 2, "bytes": 120}
    record.tick(paths, now=T0 + STEP, read=reading(reloaded))
    assert view(paths, T0 + STEP)["ufw"]["packets_5m"] == 2


def test_the_record_keeps_24_hours_bounded(paths):
    doc = ruleset()
    now = T0
    for i in range(24 * 12 + 30):
        now = T0 + i * STEP
        doc = bump(doc, "crowdsec-forward", 1, 60)
        record.tick(paths, now=now, read=reading(doc))
    kept = record.load(paths, now)
    assert len(kept["points"]) == 288
    out = view(paths, now)
    assert out["crowdsec"]["packets_24h"] == 288 and out["crowdsec"]["covered_s"] == 86400


def test_counters_a_day_old_are_no_previous(paths):
    base = ruleset()
    record.tick(paths, now=T0, read=reading(base))
    record.tick(paths, now=T0 + timedelta(days=2), read=reading(bump(base, "crowdsec-input", 9, 540)))
    assert {"source": "crowdsec", "reason": NO_PREVIOUS} in view(paths, T0 + timedelta(days=2))["unavailable"]


def test_a_failed_nft_read_keeps_counters_and_is_raised_after_writing(paths):
    base = ruleset()
    record.tick(paths, now=T0, read=reading(base))

    def broken():
        raise nft.NftError(UNREADABLE, "nft exited 1: netlink: Error")
    with pytest.raises(record.RecordProblem, match="nft could not be read"):
        record.tick(paths, now=T0 + STEP, read=broken)
    out = view(paths, T0 + STEP)
    assert {u["reason"] for u in out["unavailable"]} == {UNREADABLE} and out["ufw"]["packets_5m"] is None
    record.tick(paths, now=T0 + 2 * STEP, read=reading(bump(base, "crowdsec-input", 7, 420)))
    out = view(paths, T0 + 2 * STEP)
    assert out["crowdsec"]["packets_5m"] == 7 and out["crowdsec"]["interval_s"] == 600


def test_a_source_that_goes_away_restarts_without_a_previous(paths):
    base = ruleset()
    record.tick(paths, now=T0, read=reading(base))
    gone = without(base, lambda table, chain: table == "crowdsec6")
    record.tick(paths, now=T0 + STEP, read=reading(gone))
    out = view(paths, T0 + STEP)
    assert {"source": "crowdsec", "reason": NO_BOUNCER_TABLES} in out["unavailable"]
    record.tick(paths, now=T0 + 2 * STEP, read=reading(base))
    assert {"source": "crowdsec", "reason": NO_PREVIOUS} in view(paths, T0 + 2 * STEP)["unavailable"]


# --- trust ---------------------------------------------------------------

def reasons(out) -> set[str]:
    return {u["reason"] for u in out["unavailable"]}


def test_missing_record_is_not_recorded_yet(paths):
    out = view(paths, T0)
    assert reasons(out) == {NOT_RECORDED} and out["as_of"] is None


def test_a_record_deploy_could_write_is_not_trusted(paths, monkeypatch):
    record.tick(paths, now=T0, read=reading(ruleset()))
    paths.firewall_drops.chmod(0o664)
    warned = []
    assert reasons(view(paths, T0, warned)) == {UNTRUSTED} and "not root's alone" in warned[0]
    paths.firewall_drops.chmod(0o640)
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid() + 1)
    assert reasons(view(paths, T0)) == {UNTRUSTED}


def test_a_linked_record_is_not_trusted(paths, tmp_path):
    record.tick(paths, now=T0, read=reading(ruleset()))
    real = tmp_path / "elsewhere.json"
    paths.firewall_drops.rename(real)
    paths.firewall_drops.symlink_to(real)
    assert reasons(view(paths, T0)) == {UNTRUSTED}


def test_a_future_dated_record_is_refused_and_the_tick_starts_anew(paths):
    record.tick(paths, now=T0 + timedelta(hours=1), read=reading(ruleset()))
    assert reasons(view(paths, T0)) == {FUTURE}
    with pytest.raises(record.RecordProblem, match="starts anew"):
        record.tick(paths, now=T0, read=reading(ruleset()))
    assert reasons(view(paths, T0)) == {NO_PREVIOUS}


def test_a_stale_or_garbled_record_is_unavailable(paths):
    record.tick(paths, now=T0, read=reading(ruleset()))
    assert reasons(view(paths, T0 + timedelta(minutes=16))) == {STALE}
    doc = json.loads(paths.firewall_drops.read_text())
    doc["status"]["ufw"] = "something a deploy user wrote"
    record.write(paths, doc)
    assert reasons(view(paths, T0)) == {UNEXPECTED}


def test_the_record_is_root_only_0600_and_holds_no_address(paths):
    record.tick(paths, now=T0, read=reading(ruleset()))
    st = paths.firewall_drops.stat()
    assert oct(st.st_mode & 0o777) == "0o600" and (st.st_uid, st.st_gid) == (os.geteuid(), os.getegid())
    text = paths.firewall_drops.read_text()
    assert "198.51.100" not in text and "blacklists" not in text


# --- the tick ------------------------------------------------------------

def test_the_root_tick_records_drops_and_a_failure_never_fails_it(paths, monkeypatch):
    calls = []
    monkeypatch.setattr("boxmunge.firewall_drops.record.tick", lambda p: calls.append(p))
    check_all._record_firewall_drops(paths)
    assert calls == [paths]

    def broken(p):
        raise record.RecordProblem("nft could not be read (source unreadable): nft is not installed")
    monkeypatch.setattr("boxmunge.firewall_drops.record.tick", broken)
    logged = []
    monkeypatch.setattr(check_all, "log_error", lambda *a, **kw: logged.append(a[1]))
    check_all._record_firewall_drops(paths)
    check_all._record_firewall_drops(paths)
    assert logged == ["the firewall drop record failed: RecordProblem: nft could not be read "
                      "(source unreadable): nft is not installed"]          # once a day
