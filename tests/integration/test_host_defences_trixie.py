"""The host-defence scripts install.sh runs on every install and upgrade
(bootstrap/fail2ban.sh, crowdsec-bouncer.sh, swap.sh), run in containers.

No systemd in a container: a systemctl shim starts what the unit would, the
way tests/integration/test_crowdsec_caddy_trixie.py does. Needs Docker and
network access to the Debian mirror (and Docker Hub, Alpine's mirror for
CrowdSec 1.6). The static checks are tests/test_host_defences_static.py.
"""
from __future__ import annotations

import subprocess
import time
import uuid

import pytest

from tests.integration.conftest import skip_no_docker
from tests.integration.test_bootstrap_trixie import IMAGE, REPO, _run_on_trixie

pytestmark = [pytest.mark.integration, skip_no_docker]

# fail2ban starts in the background of the shim's restart; no journald in a
# container, so the journal is empty, but the jail starts only on its backend.
_F2B_SYSTEMCTL = """cat > /usr/local/bin/systemctl <<'SH'
#!/bin/sh
echo "$@" >> /tmp/systemctl.calls
if [ "$1 $2" = 'restart fail2ban' ] && [ ! -e /tmp/f2b-broken ]; then
    fail2ban-client -x stop >/dev/null 2>&1; mkdir -p /run/fail2ban
    fail2ban-client -x start >/tmp/f2b.start 2>&1
fi
exit 0
SH
chmod +x /usr/local/bin/systemctl
"""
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
        # Nothing changed and the jail runs: no restart.
        "bash /bootstrap/fail2ban.sh >/dev/null 2>&1 || { echo RERUN_FAILED; exit 1; }\n"
        "echo RESTARTS=$(grep -c 'restart fail2ban' /tmp/systemctl.calls)\n"
        # Verifies, rather than trusts, a restart: a jail that does not come up fails.
        "fail2ban-client -x stop >/dev/null; touch /tmp/f2b-broken\n"
        "sed 's/^VERIFY_SECONDS=30$/VERIFY_SECONDS=3/' /bootstrap/fail2ban.sh > /tmp/short.sh\n"
        "bash /tmp/short.sh && { echo BROKEN_JAIL_PASSED; exit 1; }\n"
        # An operator who turned the jail off keeps it off.
        "printf '[sshd]\\nenabled = false\\n' > /etc/fail2ban/jail.local\n"
        "bash /bootstrap/fail2ban.sh || { echo DISABLED_FAILED; exit 1; }\n",
        image=image,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    if image == "debian:bookworm":
        assert "BEFORE=failed" in out, out
    assert "fail2ban's sshd jail is running on the systemd journal" in out
    assert "Journal matches:\t_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session" in out
    assert "installed" in out.splitlines()
    assert "RESTARTS=1" in out
    assert "fail2ban's sshd jail is not running on the systemd journal 3s" in result.stderr
    assert "sshd jail is turned off in its configuration; left as it is" in out


# CrowdSec and the bouncer start in the background the way their units do;
# the bouncer's start is skipped once /tmp/bouncer-broken exists. The
# ExecStartPre lines of boxmunge's drop-ins run first, as systemd runs them.
_CS_SYSTEMCTL = """cat > /usr/local/bin/systemctl <<'SH'
#!/bin/sh
echo "$@" >> /tmp/systemctl.calls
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
        setsid BOUNCER >/tmp/b.out 2>&1 &
        echo $! > /run/crowdsec-firewall-bouncer.pid; sleep 2 ;;
    esac ;;
is-active)
    [ -f "/run/$unit.pid" ] && kill -0 "$(cat "/run/$unit.pid")" 2>/dev/null; exit $? ;;
esac
exit 0
SH
chmod +x /usr/local/bin/systemctl
"""
_REAL_BOUNCER = "crowdsec-firewall-bouncer -c /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
_RUNS = (
    "bash /bootstrap/crowdsec-bouncer.sh > /tmp/1.log 2>&1 || { cat /tmp/1.log; exit 1; }\n"
    "echo FIRST; cat /tmp/1.log\n"
    # CrowdSec forgetting the key is the state to repair.
    "for n in $(cscli bouncers list -o json | jq -r '.[].name'); do"
    " cscli bouncers delete \"$n\" >/dev/null; done\n"
    "bash /bootstrap/crowdsec-bouncer.sh > /tmp/2.log 2>&1 || { cat /tmp/2.log; exit 1; }\n"
    "echo SECOND; cat /tmp/2.log\n"
    "stat -c 'MODE=%a %U' KEYFILE\n"
    # An older registration of ours, as a run whose check failed leaves: the
    # next run, which registers nothing, still retires it.
    "cscli bouncers add boxmunge-firewall-bouncer-19990101000000 -o raw >/dev/null\n"
    "bash /bootstrap/crowdsec-bouncer.sh > /tmp/3.log 2>&1 || { cat /tmp/3.log; exit 1; }\n"
    "echo THIRD; cat /tmp/3.log\n"
    "echo RESTARTS=$(grep -c 'restart crowdsec-firewall-bouncer' /tmp/systemctl.calls)\n"
    "cscli bouncers list -o json | jq -r '.[] | \"BOUNCER=\" + .name + \" \" + .type'\n"
)


def _check_runs(out: str, kept: str) -> list[str]:
    """The three runs: the package's key kept, a forgotten key replaced once,
    then nothing to do. Returns the bouncers CrowdSec lists at the end."""
    first, rest = out.split("FIRST\n", 1)[1].split("SECOND\n", 1)
    second, third = rest.split("THIRD\n", 1)
    assert "Registering" not in first and "CrowdSec accepts crowdsec-firewall-bouncer's API key" in first
    assert f"BOUNCER={kept} " not in third       # deleted before the second run
    assert "Registering crowdsec-firewall-bouncer with CrowdSec as boxmunge-firewall-bouncer-" \
        in second
    assert "is active and pulls CrowdSec's decisions" in second
    assert "MODE=600 root" in second
    assert "Registering" not in third and "CrowdSec accepts" in third
    assert "RESTARTS=2" in third                 # not active at first, then the new key
    return [line for line in third.splitlines() if line.startswith("BOUNCER=")]


def test_crowdsec_bouncer_sh_on_debian_crowdsec_1_4() -> None:
    result = _run_on_trixie(
        _CS_SYSTEMCTL.replace("BOUNCER", _REAL_BOUNCER)
        + "apt-get install -y -qq crowdsec crowdsec-firewall-bouncer nftables jq >/dev/null\n"
        "systemctl restart crowdsec\n"
        "echo PACKAGE=$(cat /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.id)\n"
        + _RUNS.replace("KEYFILE", "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local")
        + "echo ID=$(cat /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.id)\n"
        # CrowdSec's local API briefly down (a reload restarts it): the key
        # check waits for it, a bounded while, rather than failing at once.
        "kill \"$(cat /run/crowdsec.pid)\"; rm /run/crowdsec.pid; sleep 1\n"
        "( bash /bootstrap/crowdsec-bouncer.sh > /tmp/4.log 2>&1; echo \"RC4=$?\" >> /tmp/4.log ) &\n"
        "sleep 5; systemctl restart crowdsec; wait\n"
        "echo FOURTH; cat /tmp/4.log\n"
        # Checked, not trusted: a bouncer that does not run fails.
        "kill \"$(cat /run/crowdsec-firewall-bouncer.pid)\"; rm /run/crowdsec-firewall-bouncer.pid\n"
        "touch /tmp/bouncer-broken\n"
        "sed 's/^VERIFY_SECONDS=60$/VERIFY_SECONDS=6/' /bootstrap/crowdsec-bouncer.sh > /tmp/short.sh\n"
        "bash /tmp/short.sh && { echo STOPPED_BOUNCER_PASSED; exit 1; } || true\n",
        docker_args=("--cap-add", "NET_ADMIN"),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    package = out.split("PACKAGE=", 1)[1].split("\n", 1)[0]
    assert package.startswith("FirewallBouncer-")
    bouncers = _check_runs(out, package)
    assert len(bouncers) == 1 and bouncers[0].startswith("BOUNCER=boxmunge-firewall-bouncer-")
    assert bouncers[0].endswith(" crowdsec-firewall-bouncer")
    assert f"ID={bouncers[0].split()[0].removeprefix('BOUNCER=')}" in out
    fourth = out.split("FOURTH\n", 1)[1]
    assert "RC4=0" in fourth and "CrowdSec accepts" in fourth, fourth
    assert "has not pulled CrowdSec's decisions within 6s" in result.stderr


# CrowdSec's packages before Debian's: the key in the main config, CrowdSec
# 1.6, whose bouncer listing carries no key hashes. A stand-in bouncer pulls
# the decision stream as the real one does, and stops on a refused key.
_FAKE_BOUNCER = r"""cat > /usr/local/bin/fake-bouncer <<'SH'
#!/bin/bash
key="$(sed -n 's/^api_key: *//p' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml | tail -n 1)"
while :; do
    code="$(curl -s -o /dev/null -w '%{http_code}' -A crowdsec-firewall-bouncer/v0.0.31 \
        -H "X-Api-Key: ${key}" 'http://127.0.0.1:8080/v1/decisions/stream?startup=true')"
    [ "${code}" = 200 ] || exit 1
    sleep 3
done
SH
chmod +x /usr/local/bin/fake-bouncer
"""


def test_crowdsec_bouncer_sh_on_crowdsec_1_6() -> None:
    name = f"bmtest-cs16-{uuid.uuid4().hex[:10]}"
    subprocess.run(["docker", "run", "-d", "--name", name, "-e", "DISABLE_ONLINE_API=true",
                    "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro", "crowdsecurity/crowdsec:v1.6.8"],
                   check=True, capture_output=True, timeout=600)
    try:
        deadline = time.monotonic() + 120
        # The local API answering, not just its database: `cscli bouncers
        # list` reads the database and succeeds before the API listens.
        while subprocess.run(["docker", "exec", name, "cscli", "lapi", "status"],
                             capture_output=True, timeout=30).returncode != 0:
            assert time.monotonic() < deadline, "CrowdSec 1.6's local API did not start"
            time.sleep(2)
        script = (
            "set -u\napk add --no-cache -q curl jq coreutils >/dev/null\n"
            + _CS_SYSTEMCTL.replace("BOUNCER", "fake-bouncer") + _FAKE_BOUNCER
            + "mkdir -p /etc/crowdsec/bouncers\n"
            "key=\"$(cscli bouncers add pkg-bouncer -o raw)\"\n"
            "printf 'mode: nftables\\napi_url: http://127.0.0.1:8080/\\napi_key: %s\\n' \"$key\""
            " > /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml\n"
            + _RUNS.replace("KEYFILE", "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")
        )
        result = subprocess.run(["docker", "exec", name, "bash", "-c", script],
                                capture_output=True, text=True, timeout=600, check=False)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    bouncers = _check_runs(result.stdout, "pkg-bouncer")
    assert len(bouncers) == 1 and bouncers[0].startswith("BOUNCER=boxmunge-firewall-bouncer-")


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
        _CS_SYSTEMCTL.replace("BOUNCER", _REAL_BOUNCER)
        + "apt-get install -y -qq crowdsec crowdsec-firewall-bouncer nftables jq iproute2"
          " python3 >/dev/null\n"
        "systemctl restart crowdsec\n"
        "bash /bootstrap/crowdsec-bouncer.sh > /tmp/b.log 2>&1 || { cat /tmp/b.log; exit 1; }\n"
        "bash /bootstrap/crowdsec-firewall.sh > /tmp/f.log 2>&1 || { cat /tmp/f.log; exit 1; }\n"
        "cat /tmp/f.log\n"
        # Nothing changed and the tables are in place: no restart.
        "bash /bootstrap/crowdsec-firewall.sh >/dev/null 2>&1 || { echo RERUN_FAILED; exit 1; }\n"
        "echo RESTARTS=$(grep -c 'restart crowdsec-firewall-bouncer' /tmp/systemctl.calls)\n"
        # Set-only took: the bouncer made no chain of its own.
        "echo \"CHAINS=$(nft list chains | sed -n 's/^\\s*chain \\(\\S*\\) {$/\\1/p' | sort"
        " | tr '\\n' ' ')\"\n"
        + _NETWORK
        + "echo \"OPEN=$(reach 8081) $(reach 8080)\"\n"
        "cscli --error decisions add --ip 198.51.100.2 --duration 10m --reason test\n"
        "for _ in $(seq 30); do nft get element ip crowdsec crowdsec-blacklists"
        " '{ 198.51.100.2 }' >/dev/null 2>&1 && break; sleep 2; done\n"
        "echo \"BANNED=$(reach 8081) $(reach 8080)\"\n"
        # Tables someone removed come back with a restart.
        "nft delete table ip crowdsec\n"
        "bash /bootstrap/crowdsec-firewall.sh >/dev/null 2>&1 || { echo RELOAD_FAILED; exit 1; }\n"
        "echo \"RELOADED=$(reach 8081) $(reach 8080)\"\n",
        docker_args=("--privileged",),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    assert "CrowdSec's bans are dropped on the input and forward hooks" in out
    # crowdsec-bouncer.sh's start (not active), then crowdsec-firewall.sh's (new config).
    assert "RESTARTS=2" in out, out
    assert "CHAINS=crowdsec-forward crowdsec-input crowdsec6-forward crowdsec6-input \n" in out, out
    assert "OPEN=200 200" in out, out
    assert "BANNED=000 000" in out, out
    assert "RELOADED=000 000" in out, out


# Stand-ins for what a container cannot do (make or turn on swap) or would
# answer for the CI host (filesystem, free space, sysctl).
_SWAP_STUBS = """mkdir -p /stubs
cat > /stubs/findmnt <<'SH'
#!/bin/sh
cat /tmp/fstype
SH
cat > /stubs/df <<'SH'
#!/bin/sh
printf '    Avail\\n104857600\\n'
SH
cat > /stubs/fallocate <<'SH'
#!/bin/sh
echo "$2" > /tmp/fallocated; : > "$3"
SH
cat > /stubs/mkswap <<'SH'
#!/bin/sh
exit 0
SH
cat > /stubs/swapon <<'SH'
#!/bin/sh
if [ "$1" = --show=NAME ]; then cat /tmp/swaps 2>/dev/null || true; else echo "$1" >> /tmp/swaps; fi
SH
cat > /stubs/sysctl <<'SH'
#!/bin/sh
case "$*" in
"-q --system") sed -n 's/^vm.swappiness = //p' /etc/sysctl.d/90-boxmunge-swap.conf > /tmp/swappiness
               if [ -e /tmp/override ]; then echo 60 > /tmp/swappiness; fi ;;
"-n vm.swappiness") cat /tmp/swappiness ;;
esac
SH
chmod +x /stubs/*
export PATH=/stubs:$PATH
echo ext4 > /tmp/fstype
rm -f /.dockerenv
mkdir -p /opt/boxmunge/config
printf 'hostname: h.example.com\\nadmin_email: a@example.com\\n' > /opt/boxmunge/config/boxmunge.yml
"""


def test_swap_sh_makes_a_root_only_swap_file_in_fstab_once() -> None:
    result = _run_on_trixie(
        "apt-get install -y -qq python3-yaml >/dev/null\n" + _SWAP_STUBS
        # A last fstab line without its newline must not be joined.
        + "printf 'UUID=abc / ext4 defaults 0 1' > /etc/fstab\n"
        "bash /bootstrap/swap.sh || exit 1\n"
        "stat -c 'MODE=%a %U' /swapfile; echo SIZE=$(cat /tmp/fallocated)\n"
        "bash /bootstrap/swap.sh || exit 1\n"
        "echo FSTAB; cat /etc/fstab; echo END\n"
        "touch /tmp/override\n"
        "bash /bootstrap/swap.sh && { echo OVERRIDE_PASSED; exit 1; }\n"
        "rm /tmp/override /tmp/swaps /swapfile; echo btrfs > /tmp/fstype\n"
        "bash /bootstrap/swap.sh && { echo BTRFS_PASSED; exit 1; }\n"
        "printf 'swap:\\n  managed: false\\n' >> /opt/boxmunge/config/boxmunge.yml\n"
        "bash /bootstrap/swap.sh || exit 1\n"
        "test ! -e /swapfile && echo NOT_MADE\n"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    assert "Making /swapfile" in out and "MODE=600 root" in out
    assert out.split("FSTAB\n", 1)[1].split("END\n", 1)[0] == \
        "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"
    assert "vm.swappiness is 60, not 10" in result.stderr
    assert "the root filesystem is btrfs" in result.stderr
    assert "Swap: not managed (swap: {managed: false}" in out and "NOT_MADE" in out


def test_swap_sh_leaves_a_container_alone() -> None:
    result = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro", IMAGE,
         "bash", "-c", "bash /bootstrap/swap.sh && test ! -e /swapfile"],
        capture_output=True, text=True, timeout=300, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not managed in a container" in result.stdout
