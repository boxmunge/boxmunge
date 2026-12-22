# SPDX-License-Identifier: Apache-2.0
"""The gate harness's parsing and evaluation (scripts/gate/gate_harness/parse.py),
fed excerpts of real 0.13.6 gate evidence (tests/fixtures/gate/).

Fixture origins (run0136 evidence): health-root-B.json is leg B's root health
text in health --json's shape; upgrade-*/install-* are transcript excerpts;
journald-*, aide-*, SHA256SUMS-B and release-view-B.json are verbatim
excerpts. edge-net-A.json, caddy-access-A.log, docker-port-A.txt and
crowdsec-collections-C.json are rebuilt in the commands' raw shapes from the
values the evidence quoted. boxmunge-log.jsonl holds the real rc.8/rc.9
upgrade lines plus Apply lines in upgrade_cmd's format.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "gate"))

from gate_harness import parse  # noqa: E402
from gate_harness.core import HarnessError  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "gate"


def fx(name: str) -> str:
    return (FIX / name).read_text()


# --- health ---

def test_leg_b_health_has_no_errors_and_names_its_warnings():
    h = parse.parse_health_json(fx("health-root-B.json"))
    assert h.named("error") == []
    assert "alerts" in h.named("warn") and "kev-watch" in h.named("warn")
    summary = parse.health_summary(h)
    assert summary.startswith(f"{len(h.rows)} rows, 0 ERR, 6 WARN")


def test_every_key_row_is_ok_on_leg_b():
    h = parse.parse_health_json(fx("health-root-B.json"))
    assert parse.key_row_problems(h) == []


def test_a_key_row_in_error_or_missing_is_named():
    doc = json.loads(fx("health-root-B.json"))
    doc["checks"] = [c for c in doc["checks"] if c["name"] != "ipv6-edge"]
    for c in doc["checks"]:
        if c["name"] == "caddy-ingress":
            c["status"], c["detail"] = "error", "Caddy is not attached to boxmunge-gate-ingress"
    h = parse.parse_health_json(json.dumps(doc))
    problems = parse.key_row_problems(h)
    assert "ipv6-edge missing" in problems
    assert any(p.startswith("caddy-ingress error: Caddy is not attached") for p in problems)
    assert "ERR: caddy-ingress" in parse.health_summary(h)


def test_ui_rows_skipped_because_the_ui_is_off_pass_but_other_skips_fail():
    """A fresh box has the UI off: gate and caddy-ingress are skip by design (leg C3)."""
    doc = json.loads(fx("health-root-B.json"))
    for c in doc["checks"]:
        if c["name"] in ("gate", "caddy-ingress"):
            c["status"], c["detail"] = "skip", "UI is not set up"
        if c["name"] == "aide":
            c["status"], c["detail"] = "skip", "AIDE is not installed"
    problems = parse.key_row_problems(parse.parse_health_json(json.dumps(doc)))
    assert not any(p.startswith(("gate", "caddy-ingress")) for p in problems)
    assert any(p.startswith("aide skip") for p in problems)


def test_a_ui_row_skipped_for_another_reason_still_fails():
    doc = json.loads(fx("health-root-B.json"))
    for c in doc["checks"]:
        if c["name"] == "gate":
            c["status"], c["detail"] = "skip", "could not read the gate record"
    problems = parse.key_row_problems(parse.parse_health_json(json.dumps(doc)))
    assert any(p.startswith("gate skip") for p in problems)


def test_health_output_that_is_not_json_is_a_harness_error():
    with pytest.raises(HarnessError):
        parse.parse_health_json("boxmunge health report:\n  OK docker")


# --- operational log ---

def test_the_log_record_finds_the_latest_apply_its_probation_and_end():
    entries, bad = parse.parse_log(fx("boxmunge-log.jsonl"))
    assert bad == 1
    rec = parse.upgrade_record(entries, "0.13.5-rc.9")
    assert rec.from_version == "0.13.5-rc.8"
    assert rec.probation_entered["detail"]["prev_slot"] == "b"
    assert rec.rollbacks == []
    assert rec.probation_end["msg"] == "Probation ended early: user interaction (backup)"


def test_the_log_record_sees_the_rc8_rollback():
    entries, _ = parse.parse_log(fx("boxmunge-log.jsonl"))
    rec = parse.upgrade_record(entries, "0.13.5-rc.8")
    assert [e["detail"]["stage"] for e in rec.rollbacks] == ["health_immediate"]
    assert rec.probation_entered is None


def test_no_apply_for_the_version_gives_an_empty_record():
    entries, _ = parse.parse_log(fx("boxmunge-log.jsonl"))
    rec = parse.upgrade_record(entries, "0.13.6-rc.1")
    assert rec.apply is None and rec.rollbacks == []


def test_tracebacks_in_the_log_are_found_after_the_start_only():
    entries, _ = parse.parse_log(fx("boxmunge-log.jsonl"))
    assert len(parse.tracebacks_in_log(entries, "2026-12-21T00:46:30")) == 1
    assert parse.tracebacks_in_log(entries, "2026-12-21T00:50:00") == []


# --- transcripts ---

def test_leg_b_upgrade_transcript_passes():
    tx = parse.parse_transcript(fx("upgrade-tty-B.txt"), "0.13.6-rc.1", "upgrade")
    assert tx.cosign
    assert tx.complete.endswith("Upgrade to 0.13.6-rc.1 complete, probation started")
    assert tx.dashboard == "Dashboard updated from 0.13.4 to 0.13.6-rc.1."
    assert tx.dashboard_failed is None and tx.rollback == [] and tx.incomplete == [] and tx.tracebacks == 0


def test_the_wrong_version_is_not_complete():
    tx = parse.parse_transcript(fx("upgrade-tty-B.txt"), "0.13.6-rc.2", "upgrade")
    assert tx.complete is None and tx.dashboard is None


def test_incomplete_install_text_is_caught():
    tx = parse.parse_transcript(fx("upgrade-incomplete-B.txt"), "0.13.6-rc.1", "upgrade")
    assert tx.incomplete[0].startswith("Install not marked complete")
    assert tx.incomplete[1] == "- CrowdSec's unused apache2 and nginx rules were not removed (see above)"


def test_a_partial_rollback_is_caught():
    tx = parse.parse_transcript(fx("upgrade-rollback-partial-A.txt"), "0.13.6-rc.1", "upgrade")
    assert any("ROLLBACK: 0.13.6-rc.1 failed at stage=apply" in ln for ln in tx.rollback)
    assert any("Rollback PARTIAL" in ln for ln in tx.rollback)
    assert tx.complete is None


def test_a_fresh_install_summary_is_complete():
    tx = parse.parse_transcript(fx("install-summary-C.txt"), "0.13.6-rc.1", "fresh")
    assert tx.complete == "boxmunge 0.13.6-rc.1 installed successfully"


def test_a_failed_dashboard_update_is_caught():
    text = ("  Dashboard update from 0.13.4 to 0.13.5 failed: this release's dashboard image is not "
            "published yet\n")
    tx = parse.parse_transcript(text, "0.13.5", "upgrade")
    assert tx.dashboard_failed.startswith("Dashboard update from 0.13.4 to 0.13.5 failed")


def test_ansi_and_carriage_returns_are_stripped():
    tx = parse.parse_transcript("\x1b[1mUpgrade to 1.2.3 complete, probation started\x1b[0m\r\n", "1.2.3", "upgrade")
    assert tx.complete == "Upgrade to 1.2.3 complete, probation started"


# --- network and firewall ---

def test_caddy_ports_on_leg_a_are_complete():
    found = parse.parse_docker_ports(fx("docker-port-A.txt"))
    assert parse.missing_ports(found, http3=True) == []


def test_a_missing_udp_publish_is_named():
    found = parse.parse_docker_ports(fx("docker-port-A.txt").replace("443/udp -> [::]:443\n", ""))
    assert parse.missing_ports(found, http3=True) == ["443/udp v6"]
    assert parse.missing_ports(found, http3=False) == []


def test_ufw_rules_on_leg_a():
    allow = parse.parse_ufw_allow(fx("ufw-status-A.txt"))
    assert {("443/udp", "v4"), ("443/udp", "v6"), ("443/tcp", "v6"), ("922/tcp", "v6")} <= allow


def test_edge_network_on_leg_a_is_dual_stack():
    problems, desc = parse.edge_network_problems(fx("edge-net-A.json"))
    assert problems == []
    assert "fd62:6d65:6467::/64" in desc and "caddy6=fd62:6d65:6467::2/64" in desc


def test_an_ipv4_only_edge_network_fails():
    doc = json.loads(fx("edge-net-A.json"))
    doc[0]["EnableIPv6"] = False
    doc[0]["IPAM"]["Config"] = doc[0]["IPAM"]["Config"][1:]
    doc[0]["Containers"] = {}
    problems, _ = parse.edge_network_problems(json.dumps(doc))
    assert problems == ["EnableIPv6 is false", "no IPv6 subnet", "boxmunge-caddy is not attached"]
    assert parse.edge_network_problems("[]")[0] == ["boxmunge-edge does not exist"]


def test_caddy_client_ips_by_user_agent_tag():
    seen = parse.caddy_client_ips(fx("caddy-access-A.log"), "a136-1797891601")
    assert [(r, c) for _, r, c in seen] == [("198.18.66.2", "198.18.66.2"), ("fd00:b6::2", "fd00:b6::2"),
                                            ("172.18.0.1", "172.18.0.1")]


# --- host settings ---

@pytest.mark.parametrize("text,mode", [("always madvise [never]\n", "never"),
                                       ("always [madvise] never\n", "madvise"),
                                       ("[always] madvise never\n", "always")])
def test_thp_mode(text, mode):
    assert parse.thp_mode(text) == mode


def test_operator_journal_caps_are_told_apart_from_the_dropin():
    dropin = "/etc/systemd/journald.conf.d/50-boxmunge-size.conf"
    files = {"/etc/systemd/journald.conf": "[Journal]\n#SystemMaxUse=\n",
             "/etc/systemd/journald.conf.d/10-gate0136-operator.conf": fx("journald-operator-B.conf"),
             dropin: fx("journald-dropin-C.conf")}
    assert parse.operator_journal_caps(files, dropin) == ["/etc/systemd/journald.conf.d/10-gate0136-operator.conf"]
    del files["/etc/systemd/journald.conf.d/10-gate0136-operator.conf"]
    assert parse.operator_journal_caps(files, dropin) == []


def test_aide_include_regex_rejects_the_dotted_name():
    import re
    regex = parse.aide_include_regex(fx("aide-conf-excerpt.conf"))
    assert regex == "^[a-zA-Z0-9_-]+$"
    assert re.fullmatch(regex.strip("^$"), "90_boxmunge")
    assert not re.fullmatch(regex.strip("^$"), "90_boxmunge.conf")


def test_aide_db_docker_entries_from_leg_c():
    counts = parse.aide_docker_entries(fx("aide-db-docker-C.txt").encode())
    assert counts == {"docker": 0, "containerd": 3}
    assert parse.aide_docker_entries(b"/var/lib/dockerish 0 1\n/etc/passwd 0\n") == {"docker": 0, "containerd": 0}


def test_aide_priority_dropin_from_leg_b():
    props = parse.systemd_props(fx("aide-priority-B.conf"))
    assert props["Nice"] == "19" and props["IOSchedulingClass"] == "idle" and props["MemoryHigh"] == "300M"


def test_crowdsec_collection_states():
    states = parse.collection_states(fx("crowdsec-collections-C.json"))
    assert states["crowdsecurity/caddy"] == "enabled"
    assert states["crowdsecurity/base-http-scenarios"] == "enabled,tainted"


@pytest.mark.parametrize("kib,expected", [(4015940, 2013265920), (2024176, 1006632960), (700000, 512 * 1024 * 1024)])
def test_build_memory_matches_legs_b_and_c(kib, expected):
    assert parse.expected_build_memory(kib) == expected


def test_mem_total_and_arch():
    assert parse.mem_total_kib("MemTotal:        4015940 kB\nMemFree: 1 kB\n") == 4015940
    assert parse.host_arch("x86_64\n") == "amd64" and parse.host_arch("aarch64") == "arm64"
    with pytest.raises(HarnessError):
        parse.host_arch("riscv64")
