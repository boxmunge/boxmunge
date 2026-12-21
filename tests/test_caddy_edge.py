"""bootstrap/caddy-edge.sh: Caddy's edge network and HTTP/3's UFW rule.

Run against a stand-in docker that keeps the network's state in a file, a
stand-in ufw, and the real jq. The rule for when the network gets IPv6 is
shared with userns.daemon_config.ipv6_nat_blocker through one table.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from boxmunge import edge_network
from boxmunge.userns.daemon_config import ipv6_nat_blocker, userland_proxy_off

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "caddy-edge.sh"
V4 = "172.20.0.0/16"
SIX = edge_network.EDGE_SUBNET6

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="needs jq")

FAKE_DOCKER = r"""#!/bin/bash
echo "docker $*" >> "$EDGE_CALLS"
case "$1 $2" in
  "network ls") [ -f "$EDGE_STATE" ] && echo boxmunge-edge; exit 0 ;;
  "network inspect") cat "$EDGE_STATE"; exit 0 ;;
  "network create")
    if [[ " $* " == *" --ipv6 "* ]]; then
      printf 'true|%s %s \n' "$EDGE_V4" "$EDGE_SIX" > "$EDGE_STATE"
    else
      printf 'false|%s \n' "$EDGE_V4" > "$EDGE_STATE"
    fi
    exit "${EDGE_CREATE_RC:-0}" ;;
esac
exit 1
"""


class Box:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir()
        for name, body in (("docker", FAKE_DOCKER),
                           ("ufw", '#!/bin/sh\necho "ufw $*" >> "$EDGE_CALLS"\n')):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        (self.bin / "jq").symlink_to(shutil.which("jq"))
        self.calls = tmp / "calls"
        self.state = tmp / "state"
        self.sysctl = tmp / "disable_ipv6"
        self.sysctl.write_text("0\n")
        self.daemon = tmp / "daemon.json"

    def network(self, ipv6: bool, six: str = SIX) -> None:
        self.state.write_text(f"true|{V4} {six} \n" if ipv6 else f"false|{V4} \n")

    def run(self, ufw: bool = True, create_rc: int = 0) -> subprocess.CompletedProcess:
        if not ufw:
            (self.bin / "ufw").unlink()
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "EDGE_CALLS": str(self.calls),
               "EDGE_STATE": str(self.state), "EDGE_V4": V4, "EDGE_SIX": SIX,
               "DAEMON_JSON": str(self.daemon), "IPV6_SYSCTL": str(self.sysctl),
               "BOXMUNGE_ROOT": "/opt/boxmunge", "EDGE_CREATE_RC": str(create_rc)}
        return subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env)

    def logged(self) -> list[str]:
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def creates(self) -> list[str]:
        return [c for c in self.logged() if c.startswith("docker network create")]


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


def test_a_box_with_ipv6_gets_a_dual_stack_network_and_the_http3_rule(box: Box) -> None:
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert box.creates() == [f"docker network create --ipv6 --subnet {SIX} "
                             f"--label {edge_network.EDGE_LABEL} boxmunge-edge"]
    assert "ufw allow 443/udp comment HTTP/3" in box.logged()
    assert f"IPv4 and IPv6 {SIX}" in proc.stdout and proc.stderr == ""


def test_a_second_run_changes_nothing(box: Box) -> None:
    assert box.run().returncode == 0
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert len(box.creates()) == 1
    assert "already exists" in proc.stdout and proc.stderr == ""


@pytest.mark.parametrize(("sysctl", "why"), [
    (None, "this kernel has no IPv6"),
    ("1\n", "IPv6 is turned off in the kernel"),
])
def test_a_box_without_kernel_ipv6_gets_an_ipv4_only_network(box: Box, sysctl, why) -> None:
    if sysctl is None:
        box.sysctl.unlink()
    else:
        box.sysctl.write_text(sysctl)
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert box.creates() == [f"docker network create --label {edge_network.EDGE_LABEL} "
                             f"boxmunge-edge"]
    assert "IPv4 only" in proc.stdout and why in proc.stdout
    assert proc.stderr == ""  # no IPv6 noise on an IPv4-only box
    # Re-run: still nothing to say, nothing to warn.
    again = box.run()
    assert again.returncode == 0 and again.stderr == "" and len(box.creates()) == 1


# (daemon.json text or None for no file, the edge network gets IPv6, docker-proxy is off)
DAEMON_CASES = [
    (None, True, False),
    ("", True, False),
    ("{}", True, False),
    ('{"userns-remap": "default", "log-driver": "json-file"}', True, False),
    ('{"ip6tables": true}', True, False),
    ('{"ip6tables": false}', False, False),
    ('{"iptables": false}', False, False),
    ('{"ipv6": false}', True, False),          # docker0 only
    ('{"userland-proxy": false}', True, True),
]


@pytest.mark.parametrize(("text", "ipv6", "proxy_off"), DAEMON_CASES)
def test_daemon_json_decides_ipv6_the_same_in_bash_and_python(box: Box, text, ipv6,
                                                              proxy_off) -> None:
    if text is not None:
        box.daemon.write_text(text)
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert ("--ipv6" in box.creates()[0]) is ipv6
    doc = json.loads(text) if text else {}
    assert (ipv6_nat_blocker(doc) is None) is ipv6
    assert userland_proxy_off(doc) is proxy_off


@pytest.mark.parametrize("text", ["{not json", "[1, 2]"])
def test_an_unreadable_daemon_json_fails_loudly(box: Box, text: str) -> None:
    box.daemon.write_text(text)
    proc = box.run()
    assert proc.returncode == 1
    assert "cannot be read as a JSON object" in proc.stderr
    assert box.creates() == []


def test_an_ipv4_only_network_on_an_ipv6_box_is_left_with_the_commands(box: Box) -> None:
    """Recreating it would stop Caddy: the operator chooses when."""
    box.network(ipv6=False)
    proc = box.run()
    assert proc.returncode == 0
    assert box.creates() == []
    assert "WARNING" in proc.stderr and "is IPv4 only" in proc.stderr
    assert (f"docker network create --ipv6 --subnet {SIX} --label {edge_network.EDGE_LABEL} "
            f"boxmunge-edge") in proc.stderr
    assert "compose.override.yml down" in proc.stderr


def test_an_ipv4_only_network_on_an_ipv4_box_is_fine(box: Box) -> None:
    box.sysctl.write_text("1\n")
    box.network(ipv6=False)
    proc = box.run()
    assert proc.returncode == 0 and proc.stderr == "" and box.creates() == []


def test_ipv6_with_ip6tables_turned_off_since_warns(box: Box) -> None:
    box.network(ipv6=True)
    box.daemon.write_text('{"ip6tables": false}')
    proc = box.run()
    assert proc.returncode == 0
    assert "WARNING" in proc.stderr and "all as one address" in proc.stderr


def test_a_network_with_another_ipv6_subnet_was_not_made_here(box: Box) -> None:
    box.network(ipv6=True, six="fd00:1::/64")
    proc = box.run()
    assert proc.returncode == 1
    assert "fd00:1::/64" in proc.stderr and "boxmunge did not make it" in proc.stderr
    assert not any(c.startswith("ufw") for c in box.logged())


def test_a_failed_create_fails_the_script(box: Box) -> None:
    proc = box.run(create_rc=1)
    assert proc.returncode == 1
    assert not any(c.startswith("ufw") for c in box.logged())


def test_no_ufw_is_not_an_error_here(box: Box) -> None:
    """health's ufw row reports a missing UFW; the network is still made."""
    proc = box.run(ufw=False)
    assert proc.returncode == 0, proc.stderr
    assert len(box.creates()) == 1


# --- the names, the compose file and where the script runs -------------------

def _assigned(name: str) -> str:
    m = re.search(rf'^{name}="([^"]*)"$', SCRIPT.read_text(), re.M)
    assert m, name
    return m.group(1)


def test_the_script_and_the_python_names_agree() -> None:
    assert _assigned("EDGE_NETWORK") == edge_network.EDGE_NETWORK
    assert _assigned("EDGE_SUBNET6") == edge_network.EDGE_SUBNET6
    assert _assigned("EDGE_LABEL") == edge_network.EDGE_LABEL
    assert _assigned("DAEMON_JSON").endswith(f":-{edge_network.DAEMON_JSON}}}")


def test_caddy_publishes_on_the_edge_network_at_the_top_priority() -> None:
    compose = yaml.safe_load((REPO / "caddy" / "compose.yml").read_text())
    caddy = compose["services"]["caddy"]
    assert caddy["ports"] == ["80:80", "443:443", "443:443/udp"]
    networks = caddy["networks"]
    assert networks[edge_network.EDGE_NETWORK] == {"gw_priority": edge_network.GW_PRIORITY}
    assert all((v or {}).get("gw_priority", 0) < edge_network.GW_PRIORITY
               for k, v in networks.items() if k != edge_network.EDGE_NETWORK)
    assert "boxmunge-proxy" in networks  # its upstreams; never recreated
    assert compose["networks"][edge_network.EDGE_NETWORK] == {"external": True}


def test_the_caddyfile_template_still_advertises_http3() -> None:
    """h3 is served on every path (DNAT on IPv4, and on IPv6 by DNAT or by
    docker-proxy with the UFW rule), so the advert stays."""
    assert "protocols" not in (REPO / "caddy" / "Caddyfile.template").read_text()


def test_install_makes_the_network_before_caddy_is_recreated() -> None:
    install = (REPO / "install.sh").read_text()
    assert install.index("\nensure_caddy_edge\ngrandfather_digests\nrefresh_caddy\n") > 0
    body = install[install.index("ensure_caddy_edge() {"):install.index("\nensure_caddy_edge\n")]
    assert 'bash "${SCRIPT_DIR}/bootstrap/caddy-edge.sh" && return 0' in body
    assert "note_incomplete" in body


def test_a_fresh_install_makes_it_before_caddys_first_start() -> None:
    init = (REPO / "bootstrap" / "init-host.sh").read_text()
    proxy = init.index("docker network create boxmunge-proxy")
    edge = init.index('bash "$(dirname "$0")/caddy-edge.sh"')
    first_up = init.index('caddy/compose.override.yml" up -d')
    ufw = init.index("ufw --force enable")
    assert ufw < proxy < edge < first_up
