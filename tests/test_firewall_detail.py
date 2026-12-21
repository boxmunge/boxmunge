# SPDX-License-Identifier: Apache-2.0
"""What the firewall drops: UFW's log lines and CrowdSec's bans counted into
root's record (ports and protocols, kinds; never an address), and shown in
shield.get's firewall.detail only from a record root wrote."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import root_health, root_records
from boxmunge.api.actions.traffic import FIREWALL_DETAIL
from boxmunge.api.schema import validate
from boxmunge.firewall_drops import detail, detail_sources
from boxmunge.traffic_shield import NO_CROWDSEC, TOO_LARGE, UNEXPECTED, UNREADABLE

T0 = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
UFW = ("[UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.{n} DST=198.51.100.1 LEN=40 TOS=0x00 "
       "PREC=0x00 TTL=242 ID=54321 PROTO={proto} SPT=43512 DPT={port} WINDOW=65535 RES=0x00 SYN URGP=0")
ICMP = "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1"


@pytest.fixture(autouse=True)
def _trust_this_uid(monkeypatch):
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())


def log(*pairs: tuple[str, int, int]) -> str:
    return "\n".join(UFW.format(n=i % 250, proto=p, port=port) for p, port, times in pairs
                     for i in range(times)) + "\n"


def test_ports_counts_proto_and_port_never_addresses():
    text = log(("UDP", 443, 7), ("TCP", 23, 3), ("TCP", 22, 3), ("TCP", 3389, 1), ("TCP", 8080, 2), ("TCP", 81, 1))
    text += ICMP + "\n" + "[UFW LIMIT BLOCK] IN=eth0 SRC=203.0.113.1 PROTO=TCP DPT=22\n" + "an unrelated kernel line\n"
    found = detail_sources.ports(text)
    assert found["logged"] == 19 and found["unparsed"] == 0
    assert found["top"] == [{"proto": "UDP", "port": 443, "count": 7}, {"proto": "TCP", "port": 22, "count": 4},
                            {"proto": "TCP", "port": 23, "count": 3}, {"proto": "TCP", "port": 8080, "count": 2},
                            {"proto": "ICMP", "port": None, "count": 1}]
    assert "203.0.113" not in json.dumps(found)


def test_a_ufw_line_without_proto_is_skipped_and_counted():
    found = detail_sources.ports(log(("TCP", 23, 2)) + "[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DPT=22\n")
    assert found == {"top": [{"proto": "TCP", "port": 23, "count": 2}], "logged": 2, "unparsed": 1}


def test_no_ufw_lines_today_is_empty_not_unreadable(monkeypatch, tmp_path):
    """journalctl --grep exits 1 when nothing matches; only that, with empty output, is "no lines"."""
    script = tmp_path / "journalctl"
    monkeypatch.setattr(root_records, "PATH", str(tmp_path))
    script.write_text("#!/bin/sh\nexit 1\n")
    script.chmod(0o755)
    assert detail_sources.read_ports() == {"top": [], "logged": 0, "unparsed": 0}
    script.write_text("#!/bin/sh\necho 'Failed to open journal' >&2\nexit 2\n")
    with pytest.raises(root_records.SourceError) as e:
        detail_sources.read_ports()
    assert e.value.reason == UNREADABLE
    script.write_text("#!/bin/sh\necho 'Failed to compile pattern' >&2\nexit 1\n")
    with pytest.raises(root_records.SourceError) as e:   # exit 1 with a complaint is a failure
        detail_sources.read_ports()
    assert e.value.reason == UNREADABLE
    script.write_text("#!/bin/sh\necho '[UFW BLOCK] PROTO=TCP DPT=22'\nexit 1\n")
    with pytest.raises(root_records.SourceError):     # output with exit 1 is not "nothing found"
        detail_sources.read_ports()
    script.write_text("#!/bin/sh\nexit 1\n")
    with pytest.raises(root_records.SourceError):     # other callers keep every non-zero exit a failure
        root_records.run("journalctl", [], timeout=5, max_bytes=100)


def make_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE decisions (id INTEGER PRIMARY KEY, scenario TEXT, origin TEXT, type TEXT, "
                 "until DATETIME, simulated BOOLEAN, value TEXT)")
    conn.executemany("INSERT INTO decisions (scenario, origin, type, until, simulated, value) VALUES (?,?,?,?,?,?)",
                     rows)
    conn.commit()
    conn.close()


def go_time(delta: timedelta) -> str:
    """A time as CrowdSec's Go SQLite driver writes it."""
    return (datetime.now(timezone.utc) + delta).strftime("%Y-%m-%d %H:%M:%S.123456789+00:00")


def test_bans_count_active_bans_by_kind_and_origin(tmp_path):
    later, past = go_time(timedelta(hours=4)), go_time(-timedelta(hours=1))
    rows = ([("crowdsecurity/http-probing", "CAPI", "ban", later, 0, "192.0.2.1")] * 5
            + [("crowdsecurity/ssh-bf", "CAPI", "ban", later, 0, "192.0.2.2")] * 3
            + [("crowdsecurity/ssh-bf", "crowdsec", "ban", later, 0, "192.0.2.3")] * 2
            + [("manual ban of 192.0.2.4", "cscli", "ban", later, 0, "192.0.2.4")]
            + [("crowdsecurity/ssh-bf", "crowdsec", "ban", past, 0, "192.0.2.5")]       # expired
            + [("crowdsecurity/ssh-bf", "crowdsec", "captcha", later, 0, "192.0.2.6")]  # not a ban
            + [("crowdsecurity/ssh-bf", "crowdsec", "ban", later, 1, "192.0.2.7")])     # simulated
    make_db(tmp_path / "cs.db", rows)
    found = detail_sources.read_bans(tmp_path / "cs.db")
    assert found == {"total": 11, "top": [
        {"scenario": "crowdsecurity/http-probing", "origin": "community", "count": 5},
        {"scenario": "crowdsecurity/ssh-bf", "origin": "community", "count": 3},
        {"scenario": "crowdsecurity/ssh-bf", "origin": "crowdsec", "count": 2},
        {"scenario": "manual", "origin": "manual", "count": 1}]}
    assert "192.0.2" not in json.dumps(found)


def test_a_ban_end_sqlite_cannot_read_is_refused_not_dropped(tmp_path):
    make_db(tmp_path / "cs.db", [("crowdsecurity/ssh-bf", "crowdsec", "ban", "next tuesday", 0, "x")])
    with pytest.raises(root_records.SourceError) as e:
        detail_sources.read_bans(tmp_path / "cs.db")
    assert e.value.reason == UNEXPECTED


def test_no_database_is_crowdsec_not_installed(tmp_path):
    with pytest.raises(root_records.SourceError) as e:
        detail_sources.read_bans(tmp_path / "absent.db")
    assert e.value.reason == NO_CROWDSEC
    (tmp_path / "bad.db").write_text("not sqlite")
    with pytest.raises(root_records.SourceError) as e:
        detail_sources.read_bans(tmp_path / "bad.db")
    assert e.value.reason == UNREADABLE


PORTS = {"top": [{"proto": "UDP", "port": 443, "count": 1630}], "logged": 1630, "unparsed": 0}
BANS = {"top": [{"scenario": "crowdsecurity/http-probing", "origin": "community", "count": 13272}], "total": 13272}


def test_the_record_refreshes_every_fifteen_minutes_and_the_view_labels_bans(paths):
    calls = []

    def readers():
        return {"ports": lambda: calls.append("ports") or PORTS, "bans": lambda: BANS}
    detail.tick(paths, now=T0, readers=readers())
    detail.tick(paths, now=T0 + timedelta(minutes=5), readers=readers())
    assert calls == ["ports"]
    detail.tick(paths, now=T0 + timedelta(minutes=15), readers=readers())
    assert calls == ["ports", "ports"]
    assert (paths.firewall_detail.stat().st_mode & 0o777) == 0o600
    view = detail.view(paths, T0 + timedelta(minutes=20), lambda *a: None)
    assert validate(FIREWALL_DETAIL, view) == []
    assert view["ports"] == PORTS and view["unavailable"] == []
    assert view["bans"]["top"][0]["label"] == "Probing for pages that don't exist"


def test_a_source_that_fails_is_written_with_its_reason_and_raised(paths):
    def big():
        raise root_records.SourceError(TOO_LARGE, "journalctl printed more than 16 MiB")
    with pytest.raises(detail.RecordProblem, match="16 MiB"):
        detail.tick(paths, now=T0, readers={"ports": big, "bans": lambda: BANS})
    view = detail.view(paths, T0, lambda *a: None)
    assert view["ports"] is None and view["bans"]["total"] == 13272
    assert view["unavailable"] == [{"source": "ports", "reason": TOO_LARGE}]


def test_no_crowdsec_is_said_but_not_logged(paths):
    def absent():
        raise root_records.SourceError(NO_CROWDSEC, "no database")
    detail.tick(paths, now=T0, readers={"ports": lambda: PORTS, "bans": absent})
    assert detail.view(paths, T0, lambda *a: None)["unavailable"] == [{"source": "bans", "reason": NO_CROWDSEC}]


def test_the_view_says_missing_stale_and_unexpected(paths):
    assert detail.view(paths, T0, lambda *a: None)["unavailable"][0]["reason"] == "firewall detail not recorded yet"
    detail.tick(paths, now=T0, readers={"ports": lambda: PORTS, "bans": lambda: BANS})
    stale = detail.view(paths, T0 + timedelta(hours=1), lambda *a: None)
    assert stale["unavailable"][0]["reason"] == "firewall detail record stale" and stale["ports"] is None
    doc = json.loads(paths.firewall_detail.read_text())
    doc["ports"]["top"][0]["port"] = 70000
    root_records.write(paths.firewall_detail, doc)
    assert detail.view(paths, T0, lambda *a: None)["unavailable"][0]["reason"] == UNEXPECTED
    # An unusable record is rewritten at the next tick, not kept until it ages out.
    detail.tick(paths, now=T0 + timedelta(minutes=1), readers={"ports": lambda: PORTS, "bans": lambda: BANS})
    assert detail.view(paths, T0 + timedelta(minutes=1), lambda *a: None)["unavailable"] == []
