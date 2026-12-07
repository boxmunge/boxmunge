"""boxmunge's CrowdSec policy, behaving on Debian 13's CrowdSec 1.4.

A debian:trixie container gets CrowdSec from bootstrap/crowdsec.sh and the
boxmunge Caddy parser as crowdsec-acquis.sh writes it; the real
crowdsec_policy.apply then runs against its /etc/crowdsec. A `source: file`
acquisition (type boxmunge-caddy) feeds Caddy-format access lines to the real
daemon: `cscli explain` on 1.4 cannot show overflows, decisions can. No
systemd in a container, so the systemctl shim stands in: `restart` starts the
daemon, `try-reload-or-restart` (what apply runs) and `reload` send it SIGHUP (the Debian unit's ExecReload does the same
through crowdsec's own reload). The real `systemctl` and the packaged
unit are NOT exercised here: the shim sends SIGHUP, and the unit's
ExecReload=/bin/kill -HUP was read from the unit file. Needs Docker and network access.
"""
from __future__ import annotations

import json
import re
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
TRIXIE = "debian:trixie"
OPERATOR = "192.0.2.99"   # in boxmunge.yml's crowdsec.allowlist
ATTACKER = "192.0.2.10"   # not in it
LOG = "/var/log/replay.log"
SCENARIO_401 = "LePresidente/http-generic-401-bf"
SCENARIO_UA = "crowdsecurity/http-bad-user-agent"

_SYSTEMCTL = """#!/bin/sh
echo "$@" >> /tmp/systemctl.calls
if [ "$1 $2" = "restart crowdsec" ]; then
    [ -f /run/cs.pid ] && kill "$(cat /run/cs.pid)" && sleep 2
    setsid crowdsec -c /etc/crowdsec/config.yaml >/tmp/cs.out 2>&1 &
    echo $! > /run/cs.pid
    sleep 6
elif [ "$1 $2" = "try-reload-or-restart crowdsec" ] || [ "$1 $2" = "reload crowdsec" ]; then
    kill -HUP "$(cat /run/cs.pid)" && sleep 6
fi
exit 0
"""
_ACQUIS = f"""
---
source: file
filenames: [{LOG}]
labels:
  type: boxmunge-caddy
"""
_CONFIG = f"""hostname: bmtest.example.com
admin_email: ops@example.com
crowdsec:
  allowlist: ["{OPERATOR}"]
"""
_APPLY = ("PYTHONPATH=/src python3 -c \"from pathlib import Path; "
          "from boxmunge.paths import BoxPaths; from boxmunge.crowdsec_policy import apply; "
          "print(apply(BoxPaths(Path('/root/bm'))))\"")
SCENARIO_FILE = "/etc/crowdsec/scenarios/http-generic-bf.yaml"
PROFILES = "/etc/crowdsec/profiles.yaml"


def _run(args: list[str], timeout: int = 900, check: bool = True, **kw) -> subprocess.CompletedProcess:
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, **kw)
    if check and result.returncode != 0:
        raise AssertionError(f"{args[:4]} exited {result.returncode}:\n{result.stdout}\n{result.stderr}")
    return result


def _sh(container: str, script: str, **kw) -> subprocess.CompletedProcess:
    return _run(["docker", "exec", container, "bash", "-c", script], **kw)


def _parser_text() -> str:
    text = (REPO / "bootstrap" / "crowdsec-acquis.sh").read_text()
    match = re.search(r"<<'YAML'\n(.*?)^YAML$", text, re.S | re.M)
    assert match, "write_parser's heredoc not found"
    return match.group(1)


def _lines(count: int, ip: str, status: int = 401, method: str = "POST",
           agent: str = "Mozilla/5.0") -> str:
    return "".join(json.dumps({
        "level": "info", "ts": time.time(), "logger": "http.log.access.log0", "msg": "handled request",
        "request": {"remote_ip": ip, "remote_port": "40000", "client_ip": ip, "proto": "HTTP/1.1",
                    "method": method, "host": "example.com", "uri": "/login"},
        "bytes_read": 0, "user_id": "", "duration": 0.0001, "size": 2, "status": status,
        "user_agent": agent}) + "\n" for _ in range(count))


def _replay(container: str, count: int, ip: str, **kw) -> None:
    _run(["docker", "exec", "-i", container, "sh", "-c", f"cat >> {LOG}"], input=_lines(count, ip, **kw))
    time.sleep(10)


def _alerts(container: str, ip: str) -> list[dict]:
    out = _sh(container, f"cscli alerts list --ip {ip} -o json 2>/dev/null").stdout.strip()
    return json.loads(out) if out and out != "null" else []


def _decisions(container: str, ip: str) -> list[dict]:
    """Active decisions for ip (1.4 lists alerts, each carrying its decisions)."""
    out = _sh(container, f"cscli decisions list --ip {ip} -o json 2>/dev/null").stdout.strip()
    found = []
    for alert in (json.loads(out) if out and out != "null" else []):
        found += alert.get("decisions") or []
    return found


def _seconds(duration: str) -> float:
    """cscli's Go duration, e.g. 9m51.9s or 3h59m22s."""
    parts = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", duration)
    assert parts, duration
    h, m, s = parts.groups()
    return int(h or 0) * 3600 + int(m or 0) * 60 + float(s or 0)


def _assert_threshold_is_30(container: str, ip: str) -> None:
    """20 lines in one append (over the stock 5, under 30) cause no overflow;
    20 more (over 30 in all) do."""
    _replay(container, 20, ip)
    assert not _decisions(container, ip) and not _alerts(container, ip)
    _replay(container, 20, ip)
    assert [d["scenario"] for d in _decisions(container, ip)] == [SCENARIO_401]


def _sha(container: str, path: str) -> str:
    return _sh(container, f"sha256sum {path}").stdout.split()[0]


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    """CrowdSec running with the boxmunge parser and a file acquisition, after the real apply."""
    tmp = tmp_path_factory.mktemp("cspolicy")
    name = f"bmtest-cs-policy-{uuid.uuid4().hex[:10]}"
    _run(["docker", "run", "-d", "--name", name,
          "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro", TRIXIE, "sleep", "infinity"])
    try:
        for fname, text in (("systemctl", _SYSTEMCTL), ("parser.yaml", _parser_text()),
                            ("boxmunge.yml", _CONFIG), ("acquis.add", _ACQUIS)):
            (tmp / fname).write_text(text)
        _run(["docker", "cp", str(tmp / "systemctl"), f"{name}:/usr/local/bin/systemctl"])
        _run(["docker", "cp", str(REPO / "src"), f"{name}:/src"])
        _sh(name, "set -eu; export DEBIAN_FRONTEND=noninteractive\n"
                  "chmod +x /usr/local/bin/systemctl\n"
                  "echo 'APT::Install-Recommends \"false\";' > /etc/apt/apt.conf.d/99norecommends\n"
                  "apt-get update -qq >/dev/null\n"
                  "apt-get install -y -qq ca-certificates curl python3 python3-yaml python3-bcrypt >/dev/null\n"
                  "bash /bootstrap/crowdsec.sh > /tmp/cs.log 2>&1 || { tail -20 /tmp/cs.log; exit 1; }\n"
                  # What install.sh's hub step (crowdsec-acquis.sh) adds on a box:
                  # crowdsec.sh itself calls none of CrowdSec's servers.
                  "cscli hub update >/dev/null\n"
                  "for c in linux sshd caddy; do"
                  " cscli collections install crowdsecurity/$c --force >/dev/null; done\n")
        _run(["docker", "cp", str(tmp / "parser.yaml"),
              f"{name}:/etc/crowdsec/parsers/s01-parse/boxmunge-caddy-logs.yaml"])
        _run(["docker", "cp", str(tmp / "boxmunge.yml"), f"{name}:/root/boxmunge.yml.tmp"])
        _run(["docker", "cp", str(tmp / "acquis.add"), f"{name}:/acquis.add"])
        _sh(name, f"set -eu; mkdir -p /root/bm/config; mv /root/boxmunge.yml.tmp /root/bm/config/boxmunge.yml\n"
                  f"touch {LOG}; cat /acquis.add >> /etc/crowdsec/acquis.yaml\n"
                  "test -L " + SCENARIO_FILE + "\n"          # the hub symlink, before apply
                  "systemctl restart crowdsec")
        yield name
    finally:
        _run(["docker", "rm", "-f", name], check=False)


@pytest.fixture(scope="module")
def applied(box):
    result = _sh(box, _APPLY)
    return result.stdout.strip()


def test_apply_replaces_the_hub_symlink_and_crowdsec_accepts_it(box, applied) -> None:
    assert "operator allowlist" in applied and "threshold" in applied and "ban length" in applied
    assert _sh(box, f"test -f {SCENARIO_FILE} && ! test -L {SCENARIO_FILE}", check=False).returncode == 0
    check = _sh(box, "crowdsec -t -c /etc/crowdsec/config.yaml 2>&1", check=False)
    assert check.returncode == 0, check.stdout
    head = _sh(box, f"head -3 {PROFILES}").stdout
    assert head.startswith("# >>> boxmunge crowdsec tuning") and "name: boxmunge_generic_auth_short_ban" in head
    assert _sh(box, "cat /run/cs.pid; kill -0 $(cat /run/cs.pid)", check=False).returncode == 0


def test_401_threshold_is_30_and_the_operator_is_never_banned(box, applied) -> None:
    _assert_threshold_is_30(box, ATTACKER)
    _replay(box, 40, OPERATOR)
    assert not _decisions(box, OPERATOR) and not _alerts(box, OPERATOR)


def test_401_ban_lasts_10_minutes_other_scenarios_keep_4_hours(box, applied) -> None:
    other = "192.0.2.11"
    _replay(box, 40, other)
    (short,) = _decisions(box, other)
    assert short["scenario"] == SCENARIO_401 and 9 * 60 <= _seconds(short["duration"]) <= 10 * 60
    scanner = "192.0.2.12"
    _replay(box, 5, scanner, method="GET", status=200, agent="Mozilla/5.00 (Nikto/2.1.6)")
    (long,) = _decisions(box, scanner)
    assert long["scenario"] == SCENARIO_UA and _seconds(long["duration"]) > 3 * 3600 + 55 * 60


def test_unban_deletes_the_decision_and_reports_it_on_stderr(box, applied) -> None:
    if not _decisions(box, ATTACKER):
        _replay(box, 40, ATTACKER)
    assert _decisions(box, ATTACKER)
    result = _sh(box, f"cscli decisions delete --ip {ATTACKER}")
    assert "1 decision(s) deleted" in result.stderr and result.stdout == ""
    assert not _decisions(box, ATTACKER)


def test_second_apply_changes_nothing_and_hub_upgrade_leaves_the_file(box, applied) -> None:
    tracked = [SCENARIO_FILE, PROFILES, "/etc/crowdsec/parsers/s02-enrich/boxmunge-operator-allowlist.yaml"]
    before = [_sha(box, p) for p in tracked]
    calls = _sh(box, "cat /tmp/systemctl.calls").stdout.count("try-reload-or-restart crowdsec")
    assert _sh(box, _APPLY).stdout.strip() == "[]"
    assert [_sha(box, p) for p in tracked] == before
    assert _sh(box, "cat /tmp/systemctl.calls").stdout.count("try-reload-or-restart crowdsec") == calls
    _sh(box, "cscli hub update && cscli hub upgrade")
    forced = _sh(box, "cscli hub upgrade --force 2>&1")
    print(forced.stdout)
    assert [_sha(box, p) for p in tracked] == before
    assert _sh(box, f"test -f {SCENARIO_FILE} && ! test -L {SCENARIO_FILE}", check=False).returncode == 0
    assert _sh(box, "crowdsec -t -c /etc/crowdsec/config.yaml 2>&1", check=False).returncode == 0
    _sh(box, "systemctl reload crowdsec")
    _assert_threshold_is_30(box, "192.0.2.13")


def test_decisions_delete_by_ip_also_lifts_a_range_ban_containing_it(box, applied) -> None:
    """Why unban lists first and refuses: on 1.4, `delete --ip` matches a range decision
    that CONTAINS the address (probe in final-fix-report.md)."""
    _sh(box, "cscli decisions add --range 198.51.100.0/24 --duration 1h --reason probe")
    assert [d["scope"] for d in _decisions(box, "198.51.100.5")] == ["Range"]
    result = _sh(box, "cscli decisions delete --ip 198.51.100.5")
    assert "1 decision(s) deleted" in result.stderr
    assert not _decisions(box, "198.51.100.5")
