"""Run the bootstrap hardening scripts on a real Debian 13 (trixie) userland.

Each test starts a throwaway `debian:trixie` container, mounts bootstrap/
read-only, runs one script the way init-host.sh does, and checks the host
state it leaves behind. Needs Docker and network access to the Debian mirror.
"""
from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
IMAGE = "debian:trixie"

# Minimal cloud images often turn Recommends off; the scripts must not rely on them.
_NO_RECOMMENDS = (
    "echo 'APT::Install-Recommends \"false\";' > /etc/apt/apt.conf.d/99norecommends\n"
)
_PRELUDE = (
    "set -u\n"
    "export DEBIAN_FRONTEND=noninteractive\n"
    + _NO_RECOMMENDS
    + "apt-get update -qq >/dev/null\n"
    # init-host.sh installs these before any hardening script runs.
    "apt-get install -y -qq ca-certificates curl >/dev/null\n"
)


def _run_on_trixie(script: str, timeout: int = 900, image: str = IMAGE,
                   docker_args: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    name = f"bmtest-bootstrap-{uuid.uuid4().hex[:10]}"
    return subprocess.run(
        ["docker", "run", "--rm", "--name", name, *docker_args,
         "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro",
         "-v", f"{REPO / 'install.sh'}:/install.sh:ro",
         # sshd-hardening.sh installs the drop-in from the package (/bootstrap/../src).
         "-v", f"{REPO / 'src'}:/src:ro",
         image, "bash", "-c", _PRELUDE + script],
        capture_output=True, text=True, timeout=timeout, check=False,
    )


def test_aide_sh_installs_its_config_on_trixie() -> None:
    """aide.sh must not depend on aide's Recommends for /etc/aide (issue #1)."""
    result = _run_on_trixie(
        "bash /bootstrap/aide.sh > /tmp/aide.log 2>&1 || { tail -20 /tmp/aide.log; exit 1; }\n"
        "cat /etc/aide/aide.conf.d/90_boxmunge.conf\n"
        "test -x /etc/cron.daily/boxmunge-aide-check\n"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "/opt/boxmunge/config Full" in result.stdout


# No systemd in a container: a stub keeps the scripts' service steps from aborting.
_STUB_SYSTEMCTL = (
    "printf '#!/bin/sh\\nexit 0\\n' > /usr/local/bin/systemctl\n"
    "chmod +x /usr/local/bin/systemctl\n"
)


def test_crowdsec_sh_leaves_apt_working_on_trixie() -> None:
    """crowdsec.sh must not leave an apt source with no trixie release (issue #2)."""
    result = _run_on_trixie(
        _STUB_SYSTEMCTL
        + "bash /bootstrap/crowdsec.sh > /tmp/cs.log 2>&1 || { tail -20 /tmp/cs.log; exit 1; }\n"
        "command -v cscli\n"
        "ls /etc/apt/sources.list.d/\n"
        "apt-get update -qq 2>&1 || { echo APT_UPDATE_FAILED; exit 1; }\n"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "/usr/bin/cscli" in result.stdout
    assert "crowdsec_crowdsec.list" not in result.stdout


def test_install_sh_removes_the_dead_crowdsec_repo_on_trixie() -> None:
    """Hosts bootstrapped by earlier releases carry the dead packagecloud source;
    install.sh (run on every upgrade) removes it so apt-get update works again."""
    result = _run_on_trixie(
        "echo 'deb https://packagecloud.io/crowdsec/crowdsec/debian/ trixie main'"
        " > /etc/apt/sources.list.d/crowdsec_crowdsec.list\n"
        "apt-get update -qq >/dev/null 2>&1 && { echo SETUP_DID_NOT_BREAK_APT; exit 1; }\n"
        "eval \"$(sed -n '/^remove_dead_crowdsec_repo() {/,/^}/p' /install.sh)\"\n"
        "remove_dead_crowdsec_repo\n"
        "test ! -e /etc/apt/sources.list.d/crowdsec_crowdsec.list\n"
        "apt-get update -qq 2>&1 || { echo APT_UPDATE_FAILED; exit 1; }\n"
    )
    assert result.returncode == 0, result.stdout + result.stderr


# fail2ban runs in the foreground of the shim's restart; no journald in a
# container, so the journal is empty, but the jail starts only on its backend.
_F2B_SYSTEMCTL = (
    "cat > /usr/local/bin/systemctl <<'SH'\n"
    "#!/bin/sh\n"
    "if [ \"$1 $2\" = 'restart fail2ban' ] && [ ! -e /tmp/f2b-broken ]; then\n"
    "    fail2ban-client -x stop >/dev/null 2>&1; mkdir -p /run/fail2ban\n"
    "    fail2ban-client -x start >/tmp/f2b.start 2>&1\n"
    "fi\n"
    "exit 0\n"
    "SH\n"
    "chmod +x /usr/local/bin/systemctl\n"
)
# init-host.sh's jail.local.
_JAIL_LOCAL = "printf '[sshd]\\nenabled = true\\nport    = 922\\n' > /etc/fail2ban/jail.local\n"


@pytest.mark.parametrize("image", [IMAGE, "debian:bookworm"])
def test_fail2ban_sh_runs_the_sshd_jail_on_the_journal(image: str) -> None:
    """Debian 12's fail2ban looks for /var/log/auth.log, which a box without
    rsyslog lacks; fail2ban.sh moves the jail to the journal on 12 and 13."""
    result = _run_on_trixie(
        _F2B_SYSTEMCTL
        + "apt-get install -y -qq fail2ban >/dev/null\n"
        + _JAIL_LOCAL
        + "mkdir -p /run/fail2ban\n"
        "if fail2ban-client -x start >/tmp/before 2>&1; then echo BEFORE=started;"
        " fail2ban-client -x stop >/dev/null; else echo BEFORE=failed; fi\n"
        "bash /bootstrap/fail2ban.sh > /tmp/f.log 2>&1 || { cat /tmp/f.log; exit 1; }\n"
        "cat /tmp/f.log\n"
        "fail2ban-client status sshd\n"
        "dpkg-query -W -f='${db:Status-Status}\\n' python3-systemd\n"
        # Verifies, rather than trusts, a restart: a jail that does not come up fails.
        "fail2ban-client -x stop >/dev/null; touch /tmp/f2b-broken\n"
        "sed 's/^VERIFY_SECONDS=30$/VERIFY_SECONDS=3/' /bootstrap/fail2ban.sh > /tmp/short.sh\n"
        "bash /tmp/short.sh && { echo BROKEN_JAIL_PASSED; exit 1; } || true\n",
        image=image,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    if image == "debian:bookworm":
        assert "BEFORE=failed" in out, out
    assert "fail2ban's sshd jail is running on the systemd journal" in out
    assert "Journal matches:\t_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session" in out
    assert "installed" in out.splitlines()
    assert "fail2ban's sshd jail is not running on the systemd journal 3s" in result.stderr


# CrowdSec and the bouncer run in the background the way their units do; the
# bouncer's start is skipped once /tmp/bouncer-broken exists. The ExecStartPre
# lines of boxmunge's drop-ins run first, as systemd runs them.
_CS_SYSTEMCTL = """cat > /usr/local/bin/systemctl <<'SH'
#!/bin/sh
for a in "$@"; do unit="$a"; done
case "$1" in
restart)
    if [ -f "/run/$unit.pid" ]; then kill "$(cat "/run/$unit.pid")"; rm -f "/run/$unit.pid"; sleep 2; fi
    case "$unit" in
    crowdsec)
        setsid crowdsec -c /etc/crowdsec/config.yaml >/tmp/cs.out 2>&1 &
        echo $! > /run/crowdsec.pid; sleep 6 ;;
    crowdsec-firewall-bouncer)
        [ -e /tmp/bouncer-broken ] && exit 0
        cat /etc/systemd/system/crowdsec-firewall-bouncer.service.d/*.conf \\
            | sed -n 's/^ExecStartPre=//p' | sh -e || exit 1
        setsid crowdsec-firewall-bouncer -c /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml \\
            >/tmp/b.out 2>&1 &
        echo $! > /run/crowdsec-firewall-bouncer.pid; sleep 2 ;;
    esac ;;
is-active)
    [ -f "/run/$unit.pid" ] && kill -0 "$(cat "/run/$unit.pid")" 2>/dev/null; exit $? ;;
esac
exit 0
SH
chmod +x /usr/local/bin/systemctl
"""


def test_crowdsec_bouncer_sh_registers_a_missing_key_once_and_checks_pulls() -> None:
    result = _run_on_trixie(
        _CS_SYSTEMCTL
        + "apt-get install -y -qq crowdsec crowdsec-firewall-bouncer nftables jq >/dev/null\n"
        "systemctl restart crowdsec\n"
        # The package registered a key; CrowdSec forgetting it is the state to repair.
        "for n in $(cscli bouncers list -o json | jq -r '.[].name'); do"
        " cscli bouncers delete \"$n\" >/dev/null; done\n"
        "bash /bootstrap/crowdsec-bouncer.sh > /tmp/1.log 2>&1 || { cat /tmp/1.log; exit 1; }\n"
        "echo FIRST; cat /tmp/1.log\n"
        "stat -c 'MODE=%a %U' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local\n"
        "bash /bootstrap/crowdsec-bouncer.sh > /tmp/2.log 2>&1 || { cat /tmp/2.log; exit 1; }\n"
        "echo SECOND; cat /tmp/2.log\n"
        "cscli bouncers list -o json | jq -r '.[] | \"BOUNCER=\" + .name + \" \" + .type'\n"
        "grep -c MemoryMax=128M /etc/systemd/system/crowdsec-firewall-bouncer.service.d/"
        "boxmunge-limits.conf\n"
        "touch /tmp/bouncer-broken\n"
        "sed 's/^VERIFY_SECONDS=60$/VERIFY_SECONDS=6/' /bootstrap/crowdsec-bouncer.sh > /tmp/short.sh\n"
        "bash /tmp/short.sh && { echo STOPPED_BOUNCER_PASSED; exit 1; } || true\n",
        docker_args=("--cap-add", "NET_ADMIN"),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    first, second = result.stdout.split("FIRST\n", 1)[1].split("SECOND\n", 1)
    assert "Registering crowdsec-firewall-bouncer with CrowdSec" in first
    assert "crowdsec-firewall-bouncer is active and pulls CrowdSec's decisions" in first
    assert "MODE=600 root" in first
    assert "Registering" not in second and "API key is registered with CrowdSec" in second
    bouncers = [line for line in second.splitlines() if line.startswith("BOUNCER=")]
    assert bouncers == ["BOUNCER=boxmunge-firewall-bouncer crowdsec-firewall-bouncer"]
    assert "has not pulled CrowdSec's decisions within 6s" in result.stderr
    assert "CrowdSec's bans are dropped on the input and forward hooks" in first


# A client (198.51.100.2) reaches a port of the host's own (8081: the input
# hook) and one DNAT'd to an address behind the host (8080: the forward hook),
# the path Docker gives a published port such as Caddy's 80 and 443.
_NETWORK = """set -e
ip netns add client; ip netns add app
ip link add vcli type veth peer name vcli0 netns client
ip link add vapp type veth peer name vapp0 netns app
ip addr add 198.51.100.1/24 dev vcli; ip link set vcli up
ip addr add 10.99.0.1/24 dev vapp; ip link set vapp up
ip -n client addr add 198.51.100.2/24 dev vcli0; ip -n client link set vcli0 up
ip -n client route add default via 198.51.100.1
ip -n app addr add 10.99.0.2/24 dev vapp0; ip -n app link set vapp0 up
ip -n app route add default via 10.99.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward
nft add table ip publish
nft 'add chain ip publish pre { type nat hook prerouting priority dstnat; }'
nft add rule ip publish pre tcp dport 8080 dnat to 10.99.0.2:80
ip netns exec app python3 -m http.server 80 --bind 10.99.0.2 >/dev/null 2>&1 &
python3 -m http.server 8081 --bind 198.51.100.1 >/dev/null 2>&1 &
set +e
reach() { ip netns exec client curl -s -o /dev/null -w '%{http_code}' -m 3 "http://198.51.100.1:$1/"; }
# Both servers answer the host before the client tries.
for _ in $(seq 60); do
    curl -sf -o /dev/null -m 2 http://10.99.0.2:80/ \\
        && curl -sf -o /dev/null -m 2 http://198.51.100.1:8081/ && break
    sleep 1
done
"""


def test_crowdsec_bans_reach_the_ports_docker_publishes() -> None:
    result = _run_on_trixie(
        _CS_SYSTEMCTL
        + "apt-get install -y -qq crowdsec crowdsec-firewall-bouncer nftables jq iproute2"
          " python3 >/dev/null\n"
        "systemctl restart crowdsec\n"
        "bash /bootstrap/crowdsec-bouncer.sh > /tmp/b.log 2>&1 || { cat /tmp/b.log; exit 1; }\n"
        + _NETWORK
        + "echo \"OPEN=$(reach 8081) $(reach 8080)\"\n"
        "cscli --error decisions add --ip 198.51.100.2 --duration 10m --reason test\n"
        "for _ in $(seq 30); do nft get element ip crowdsec crowdsec-blacklists"
        " '{ 198.51.100.2 }' >/dev/null 2>&1 && break; sleep 2; done\n"
        "echo \"BANNED=$(reach 8081) $(reach 8080)\"\n",
        docker_args=("--privileged",),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OPEN=200 200" in result.stdout, result.stdout
    assert "BANNED=000 000" in result.stdout, result.stdout


def test_swap_sh_leaves_a_container_alone() -> None:
    result = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro", IMAGE,
         "bash", "-c", "bash /bootstrap/swap.sh && test ! -e /swapfile"],
        capture_output=True, text=True, timeout=300, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not managed in a container" in result.stdout
