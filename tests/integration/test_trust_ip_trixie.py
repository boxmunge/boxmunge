# SPDX-License-Identifier: Apache-2.0
"""trust-ip against Debian 13's own fail2ban and CrowdSec, in one container.

fail2ban: what its parser reads before and after, for layouts where a copied
`ignoreip` would lose something. CrowdSec: `add` right after a reload that,
like the packaged unit's, only sends SIGHUP and returns. No systemd here, so a
systemctl shim stands in. Needs Docker and network access.
"""
from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
IP = "203.0.113.7"
_SETUP = """set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq; apt-get install -y -qq --no-install-recommends fail2ban python3-systemd python3-yaml crowdsec >/dev/null 2>&1
cat > /usr/local/bin/systemctl <<'SH'
#!/bin/sh
echo "$@" >> /tmp/systemctl.calls
case "$1 $2" in
"is-active --quiet") test -e /tmp/f2b-up ;;
"is-active crowdsec") echo active ;;
"try-reload-or-restart crowdsec") kill -HUP "$(cat /run/cs.pid)" ;;
esac
SH
chmod +x /usr/local/bin/systemctl
cp -a /etc/fail2ban /root/f2b.stock
"""
# Each case is files under /etc/fail2ban. Prints what the real parser reads.
_CASES = r'''
import json, shutil, sys
from pathlib import Path
from boxmunge import fail2ban_trust as t
etc = Path("/etc/fail2ban")
def reset(files):
    shutil.rmtree(etc); shutil.copytree("/root/f2b.stock", etc, symlinks=True)
    (etc / "jail.local").write_text("[sshd]\nenabled = true\nbackend = systemd\n[recidive]\nenabled = true\n")
    for name, text in files.items(): (etc / name).write_text(text)
out = {}
for name, files in json.load(sys.stdin).items():
    reset(files); before = t.effective(etc); error = None
    try: t.apply(("IP",), directory=etc)
    except t.Fail2banError as e: error = str(e)
    now = t.effective(etc)
    (etc / "jail.d" / "later.local").write_text("[later]\nenabled = true\nbackend = polling\nfilter = sshd\nlogpath = /dev/null\n")
    later = t.effective(etc)["later"]; (etc / "jail.d" / "later.local").unlink()
    out[name] = [before, now, error, later]
    t.apply((), directory=etc); assert t.effective(etc) == before, name
print(json.dumps(out))
'''.replace("IP\"", IP + '"')
CASES = {
    "plain": {},
    "inline comment": {"jail.d/a.local": "[DEFAULT]\nignoreip = 127.0.0.1/8 ; home\n"},
    "comments on continued lines": {
        "jail.d/a.local": "[DEFAULT]\nignoreip = 127.0.0.1/8 ; lo\n  # office\n  198.51.100.4 ; office\n"},
    "known in the jail": {"jail.d/a.local": "[sshd]\nignoreip = 198.51.100.1\n",
                          "jail.d/b.local": "[sshd]\nignoreip = %(known/ignoreip)s 198.51.100.4\n"},
    "known from default": {"jail.d/a.local": "[DEFAULT]\nignoreip = 198.51.100.1\n"
                                             "[sshd]\nignoreip = %(known/ignoreip)s 198.51.100.4\n"},
    "include after": {"jail.d/a.local": "[INCLUDES]\nafter = ../my-ips.conf\n",
                      "my-ips.conf": "[DEFAULT]\nignoreip = 198.51.100.4\n"},
    "paths-overrides": {"paths-overrides.local": "[DEFAULT]\nignoreip = 198.51.100.4\n"},
    "another jail's": {"jail.d/a.local": "[sshd]\nignoreip = 198.51.100.1\n[recidive]\nignoreip = %(sshd/ignoreip)s\n"},
}


def _sh(name: str, script: str, stdin: str = "", check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(["docker", "exec", "-i", "-e", "PYTHONPATH=/src", name, "bash", "-c", script],
                            input=stdin, capture_output=True, text=True, timeout=600, check=False)
    assert not check or result.returncode == 0, f"{script[:80]}\n{result.stdout}\n{result.stderr}"
    return result


@pytest.fixture(scope="module")
def box():
    name = f"boxmunge-trust-ip-{uuid.uuid4().hex[:8]}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--label", "boxmunge-it=trust-ip",
                    "-v", f"{REPO / 'src'}:/src:ro", "debian:trixie", "sleep", "1800"],
                   check=True, capture_output=True, timeout=300)
    try:
        _sh(name, _SETUP)
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60, check=False)


def test_fail2bans_own_parser_keeps_every_exemption_and_gains_the_trusted(box) -> None:
    _sh(box, "cat > /tmp/cases.py", _CASES)
    result = json.loads(_sh(box, "python3 /tmp/cases.py", json.dumps(CASES)).stdout)
    for name, (before, after, error, later) in result.items():
        assert error is None, (name, error)
        assert set(before) == {"sshd", "recidive"}
        for jail, own in before.items():
            assert after[jail] == [*own, IP], (name, jail)
        assert IP in later, name   # a jail enabled after the list was applied
    assert "127.0.0.1/8" in result["inline comment"][3]   # with [DEFAULT]'s own
    assert "198.51.100.4" in result["paths-overrides"][3]
    assert result["inline comment"][0]["sshd"] == ["127.0.0.1/8"]
    assert "198.51.100.4" in result["include after"][0]["sshd"]


def test_add_lifts_a_crowdsec_ban_across_a_reload_that_returns_at_once(box) -> None:
    _sh(box, """set -e
mkdir -p /opt/boxmunge/config /opt/boxmunge/logs /opt/boxmunge/state
printf 'hostname: box.example.com\\n' > /opt/boxmunge/config/boxmunge.yml
touch /var/log/x.log
printf 'source: file\\nfilenames: [/var/log/x.log]\\nlabels:\\n  type: syslog\\n' > /etc/crowdsec/acquis.yaml
[ -s /etc/crowdsec/local_api_credentials.yaml ] && grep -q login /etc/crowdsec/local_api_credentials.yaml || cscli machines add -a --force
sed -i '/online_client/,/credentials_path/d' /etc/crowdsec/config.yaml
mkdir -p /etc/crowdsec/scenarios /etc/crowdsec/parsers/s02-enrich
[ -e /etc/crowdsec/scenarios/http-generic-bf.yaml ] || touch /etc/crowdsec/scenarios/http-generic-bf.yaml
setsid crowdsec -c /etc/crowdsec/config.yaml >/tmp/cs.out 2>&1 & echo $! > /run/cs.pid
for i in $(seq 30); do cscli decisions list >/dev/null 2>&1 && break; sleep 1; done""")
    _sh(box, f"cscli decisions add --ip {IP} --duration 1h")
    assert IP in _sh(box, "cscli decisions list -o raw").stdout
    done = _sh(box, "python3 -c 'import sys; from boxmunge.commands.trust_ip_cmd import cmd_trust_ip; "
                    f"cmd_trust_ip(sys.argv[1:])' add {IP}", check=False)
    assert done.returncode == 0, done.stdout + done.stderr + _sh(box, "tail -20 /tmp/cs.out", check=False).stdout
    assert "lifted its ban" in done.stdout and "Trusted" in done.stdout
    assert "try-reload-or-restart crowdsec" in _sh(box, "cat /tmp/systemctl.calls").stdout
    assert IP not in _sh(box, "cscli decisions list -o raw").stdout
