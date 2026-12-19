# SPDX-License-Identifier: Apache-2.0
"""UFW's default deny: the filter tables' INPUT and FORWARD policy counters
(`iptables-save -c`, `ip6tables-save -c`) parsed and added to UFW's drops."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from boxmunge import root_health
from boxmunge.firewall_drops import NO_UFW, nft, policy, record
from boxmunge.traffic_shield import TOO_LARGE, UNEXPECTED, UNREADABLE
from tests.test_firewall_drops import STEP, T0, UFW_TOTAL, reading, ruleset, view, without

FIXTURES = Path(__file__).parent / "fixtures" / "firewall_drops"
SAVED = {"ip": (FIXTURES / "iptables-save.txt").read_text(),
         "ip6": (FIXTURES / "ip6tables-save.txt").read_text()}
# The fixtures' DROP policies, as on a real Debian 13 box with UFW.
POLICY = {"ip/filter/INPUT/policy": (20924, 3661900), "ip/filter/FORWARD/policy": (0, 0),
          "ip6/filter/INPUT/policy": (105, 7659), "ip6/filter/FORWARD/policy": (0, 0)}


@pytest.fixture(autouse=True)
def _trust_this_uid(monkeypatch):
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(record, "read_boot_id", lambda: "boot-a")


def grown(counters: dict, key: str, packets: int, octets: int) -> dict:
    p, b = counters[key]
    return {**counters, key: (p + packets, b + octets)}


def fixed(counters: dict):
    return lambda: dict(counters)


# --- parsing ---------------------------------------------------------------

def test_the_fixtures_count_the_filter_tables_drop_policies_only():
    assert policy.parse(SAVED["ip"], "ip") == {k: v for k, v in POLICY.items() if k.startswith("ip/")}
    assert policy.parse(SAVED["ip6"], "ip6") == {k: v for k, v in POLICY.items() if k.startswith("ip6/")}
    # mangle's INPUT DROP, OUTPUT ACCEPT and the user chains' "-" are not UFW's default deny.


def test_an_accept_policy_is_not_counted():
    docker_forward = SAVED["ip"].replace(":FORWARD DROP [0:0]", ":FORWARD ACCEPT [812:48720]")
    assert "ip/filter/FORWARD/policy" not in policy.parse(docker_forward, "ip")
    open_input = SAVED["ip"].replace(":INPUT DROP [20924:3661900]", ":INPUT ACCEPT [20924:3661900]")
    assert "ip/filter/INPUT/policy" not in policy.parse(open_input, "ip")


def test_no_filter_table_counts_nothing():
    assert policy.parse("", "ip6") == {}


def test_a_filter_chain_header_that_does_not_parse_is_unexpected():
    with pytest.raises(nft.NftError) as e:
        policy.parse(SAVED["ip"].replace(":INPUT DROP [20924:3661900]", ":INPUT DROP 20924 3661900"), "ip")
    assert e.value.reason == UNEXPECTED


# --- running the tools -------------------------------------------------------

def test_the_tools_are_run_time_bound_capped_and_on_a_fixed_path(monkeypatch):
    seen, where = [], []

    def which(name, path=None):
        where.append(path)
        return f"/usr/sbin/{name}"

    def fake(cmd, **kw):
        seen.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, 0, SAVED["ip6" if "ip6" in cmd[0] else "ip"], "")
    monkeypatch.setattr(nft, "PATH", "/fixed/sbin:/fixed/bin")
    monkeypatch.setattr("shutil.which", which)
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded", fake)
    assert policy.read() == POLICY
    assert [cmd for cmd, _ in seen] == [["/usr/sbin/iptables-save", "-c"], ["/usr/sbin/ip6tables-save", "-c"]]
    assert all(kw["timeout"] <= 10 and kw["budget"] == policy.OUTPUT_CAP for _, kw in seen)
    assert set(where) == {"/fixed/sbin:/fixed/bin"}


def test_missing_tools_are_unreadable(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    with pytest.raises(nft.NftError) as e:
        policy.read()
    assert e.value.reason == UNREADABLE and "iptables-save is not installed" in str(e.value)


def test_a_failing_or_flooding_tool_says_why(monkeypatch):
    from boxmunge.bounded_run import OutputBudgetExceeded
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"/usr/sbin/{name}")
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "Permission denied"))
    with pytest.raises(nft.NftError) as e:
        policy.read()
    assert e.value.reason == UNREADABLE and "Permission denied" in str(e.value)

    def flood(cmd, **kw):
        raise OutputBudgetExceeded(cmd, "stdout", kw["budget"])
    monkeypatch.setattr("boxmunge.bounded_run.run_bounded", flood)
    with pytest.raises(nft.NftError) as e:
        policy.read()
    assert e.value.reason == TOO_LARGE


# --- folded into UFW's drops ---------------------------------------------------

def test_policy_drops_are_added_into_ufws_totals_across_ticks(paths):
    record.tick(paths, now=T0, read=reading(ruleset()), read_policy=fixed(POLICY))
    kept = record.load(paths, T0)["rules"]["ufw"]["counters"]
    assert kept["ip/filter/INPUT/policy"] == [20924, 3661900]
    assert sum(p for p, _ in kept.values()) == UFW_TOTAL[0] + 20924 + 105
    # 40 datagrams to a closed port: no UFW rule moves, the INPUT policy does.
    later = grown(grown(POLICY, "ip/filter/INPUT/policy", 40, 2400), "ip6/filter/INPUT/policy", 2, 160)
    record.tick(paths, now=T0 + STEP, read=reading(ruleset()), read_policy=fixed(later))
    out = view(paths, T0 + STEP)
    assert out["unavailable"] == []
    assert (out["ufw"]["packets_5m"], out["ufw"]["bytes_5m"]) == (42, 2560)
    record.tick(paths, now=T0 + 2 * STEP, read=reading(ruleset()),
                read_policy=fixed(grown(later, "ip/filter/INPUT/policy", 8, 480)))
    out = view(paths, T0 + 2 * STEP)
    assert out["ufw"]["packets_5m"] == 8 and out["ufw"]["packets_24h"] == 50
    assert out["crowdsec"]["packets_5m"] == 0


def test_a_policy_counter_that_went_down_counts_from_zero(paths):
    record.tick(paths, now=T0, read=reading(ruleset()), read_policy=fixed(POLICY))
    reset = {**POLICY, "ip/filter/INPUT/policy": (12, 720)}   # ufw reload: counters restart
    record.tick(paths, now=T0 + STEP, read=reading(ruleset()), read_policy=fixed(reset))
    out = view(paths, T0 + STEP)
    assert (out["ufw"]["packets_5m"], out["ufw"]["bytes_5m"]) == (12, 720)


def test_an_accept_policy_adds_nothing_to_ufw(paths):
    accept = SAVED["ip"].replace(":FORWARD DROP [0:0]", ":FORWARD ACCEPT [0:0]")
    record.tick(paths, now=T0, read=reading(ruleset()), read_policy=lambda: policy.parse(accept, "ip"))
    busy = SAVED["ip"].replace(":FORWARD DROP [0:0]", ":FORWARD ACCEPT [500:30000]")
    record.tick(paths, now=T0 + STEP, read=reading(ruleset()), read_policy=lambda: policy.parse(busy, "ip"))
    counters = record.load(paths, T0 + STEP)["rules"]["ufw"]["counters"]
    assert "ip/filter/FORWARD/policy" not in counters and "ip/filter/INPUT/policy" in counters
    assert view(paths, T0 + STEP)["ufw"]["packets_5m"] == 0


def test_unreadable_policy_makes_ufw_unavailable_and_is_raised_after_writing(paths, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    with pytest.raises(record.RecordProblem, match="iptables-save is not installed"):
        record.tick(paths, now=T0, read=reading(ruleset()))
    doc = json.loads(paths.firewall_drops.read_text())
    assert doc["status"] == {"ufw": UNREADABLE, "crowdsec": None}
    assert "ufw" not in doc["rules"] and "crowdsec" in doc["rules"]


def test_without_ufw_the_policy_is_not_read(paths):
    def never():
        raise AssertionError("read without UFW")
    no_ufw = without(ruleset(), lambda table, chain: str(chain).startswith("ufw"))
    record.tick(paths, now=T0, read=reading(no_ufw), read_policy=never)
    assert record.load(paths, T0)["status"]["ufw"] == NO_UFW
    record.tick(paths, now=T0 + timedelta(minutes=5), read=reading(no_ufw), read_policy=never)
