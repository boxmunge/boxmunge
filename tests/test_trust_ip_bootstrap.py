# SPDX-License-Identifier: Apache-2.0
"""init-host.sh's --trust-ip: checked before anything changes, then recorded."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

from boxmunge.config_values import crowdsec_problem

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "trust-ip.sh"
INIT = (REPO / "bootstrap" / "init-host.sh").read_text()


def sh(call: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-euo", "pipefail", "-c", f'source "$0"; {call} "$@"',
                           str(SCRIPT), *args], capture_output=True, text=True, timeout=30, check=False)


@pytest.mark.parametrize("ip", ["203.0.113.7", "2001:db8::1"])
def test_recorded_as_a_valid_block(tmp_path, ip):
    yml = tmp_path / "boxmunge.yml"
    yml.write_text("swap:\n  managed: true\n")
    assert sh("trust_ip_record", ip, str(yml)).returncode == 0
    doc = yaml.safe_load(yml.read_text())
    assert doc["crowdsec"] == {"allowlist": [ip]} and doc["swap"] == {"managed": True}
    assert crowdsec_problem(doc["crowdsec"]) is None


@pytest.mark.parametrize("bad", ["203.0.113.0/24", "999.1.1.1", "example.com", "::ffff:1.2.3.4",
                                 "127.0.0.1", "0.0.0.0", '1"\nx: y', "fe80::1%eth0"])
def test_refused_and_never_recorded(tmp_path, bad):
    yml = tmp_path / "boxmunge.yml"
    yml.write_text("a: 1\n")
    assert sh("trust_ip_valid", bad).returncode != 0
    result = sh("trust_ip_record", bad, str(yml))
    assert result.returncode == 0 and "NOT trusted" in result.stderr
    assert yml.read_text() == "a: 1\n"


def test_none_given_is_said(tmp_path):
    result = sh("trust_ip_record", "", str(tmp_path / "absent"))
    assert result.returncode == 0 and "Trusted addresses: none" in result.stdout


def test_checked_before_the_host_changes():
    assert INIT.index('! trust_ip_valid "${TRUST_IP}"') < INIT.index("Step 1/14")


def test_the_installer_applies_the_list_with_or_without_crowdsec():
    install = (REPO / "install.sh").read_text()
    apply = install.index("trust-ip apply \\")
    assert install.index("bootstrap/fail2ban.sh") < install.index("bootstrap/crowdsec-bouncer.sh") < apply
    before = install[:apply].splitlines()
    assert before[-3] == "fi" and not before[-1].startswith(" ")   # outside the cscli branch
