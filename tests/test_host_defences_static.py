"""Host defences install.sh makes and checks on every install and upgrade:
swap, fail2ban's sshd jail on the journal, CrowdSec's firewall bouncer and
CrowdSec's memory bound. Static checks plus the sizing helpers run in bash;
the runs on Debian 12 and 13 are in tests/integration/test_bootstrap_trixie.py."""
from __future__ import annotations

import configparser
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"
INSTALL = (REPO / "install.sh").read_text()
FAIL2BAN = (BOOTSTRAP / "fail2ban.sh").read_text()
BOUNCER = (BOOTSTRAP / "crowdsec-bouncer.sh").read_text()
SWAP = (BOOTSTRAP / "swap.sh").read_text()
ACQUIS = (BOOTSTRAP / "crowdsec-acquis.sh").read_text()
GIB = 1024 * 1024  # KiB


def _function(script: str, name: str) -> str:
    found = re.search(rf"^{name}\(\) {{\n.*?^}}\n", script, re.M | re.S)
    assert found, name
    return found.group(0)


def _bash_helper(script: str, name: str, *args: str, prelude: str = "") -> subprocess.CompletedProcess:
    """Run one shell function from a bootstrap script, with the script's fail()."""
    body = 'fail() { echo "ERROR: $*" >&2; exit 1; }\n' + prelude + _function(script, name)
    return subprocess.run(["bash", "-c", body + f'{name} "$@"', "helper", *args],
                          capture_output=True, text=True, timeout=30, check=False)


def _meminfo(tmp_path: Path, kib: int | None) -> str:
    path = tmp_path / "meminfo"
    lines = ["MemFree:          123456 kB"]
    if kib is not None:
        lines.insert(0, f"MemTotal:       {kib} kB")
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def _unit(script: str, start: str, end: str) -> configparser.SectionProxy:
    body = script.split(start, 1)[1].split(f"\n{end}\n", 1)[0]
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str  # type: ignore[assignment,method-assign]
    unit.read_string(body)
    return unit["Service"]


# --- CrowdSec's memory bound ---------------------------------------------------

@pytest.mark.parametrize(("ram_kib", "mib"), [
    (1 * GIB, 256),        # 15% is 153: the floor
    (4 * GIB, 614),
    (6 * GIB, 921),
    (16 * GIB, 1024),      # the ceiling
])
def test_crowdsec_memory_bound_is_15_percent_of_ram_clamped(tmp_path, ram_kib, mib) -> None:
    result = _bash_helper(ACQUIS, "crowdsec_memory_max_mib", _meminfo(tmp_path, ram_kib))
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{mib}\n"


def test_crowdsec_memory_bound_refuses_without_memtotal(tmp_path) -> None:
    result = _bash_helper(ACQUIS, "crowdsec_memory_max_mib", _meminfo(tmp_path, None))
    assert result.returncode == 1 and result.stdout == ""
    assert "cannot read MemTotal" in result.stderr


def test_crowdsec_limits_use_the_sized_bound() -> None:
    service = _unit(ACQUIS, "\"${DROPIN}.tmp\" <<UNIT", "UNIT")
    assert service["MemoryMax"] == "${max}M"
    assert service["Environment"] == "GOMEMLIMIT=$((max * 80 / 100))MiB"
    assert 'max="$(crowdsec_memory_max_mib /proc/meminfo)"' in ACQUIS


# --- swap ------------------------------------------------------------------------

@pytest.mark.parametrize(("ram_kib", "free_kib", "mib"), [
    (1 * GIB, 100 * GIB, 1024),    # half is 512: the floor
    (4 * GIB, 100 * GIB, 2048),
    (16 * GIB, 100 * GIB, 4096),   # the ceiling
    (16 * GIB, 20 * GIB, 2048),    # a tenth of the free disk
])
def test_swap_size_is_half_of_ram_clamped_and_a_tenth_of_free_disk(tmp_path, ram_kib, free_kib,
                                                                   mib) -> None:
    result = _bash_helper(SWAP, "swap_size_mib", _meminfo(tmp_path, ram_kib), str(free_kib),
                          prelude="MIN_MIB=512\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{mib}\n"


@pytest.mark.parametrize(("ram_kib", "free_kib", "error"), [
    (4 * GIB, 4 * GIB, "only 4096 MiB free on /"),
    (None, 100 * GIB, "cannot read MemTotal"),
    (4 * GIB, "", "cannot read the root filesystem's free space"),
])
def test_swap_size_refuses_rather_than_guess(tmp_path, ram_kib, free_kib, error) -> None:
    result = _bash_helper(SWAP, "swap_size_mib", _meminfo(tmp_path, ram_kib), str(free_kib),
                          prelude="MIN_MIB=512\n")
    assert result.returncode == 1 and result.stdout == ""
    assert error in result.stderr


def test_swap_file_is_root_only_in_fstab_and_low_swappiness() -> None:
    assert "MIN_MIB=512\n" in SWAP and "SWAPPINESS=10\n" in SWAP
    make = _function(SWAP, "make_swapfile")
    assert 'install -m 600 -o root -g root /dev/null "${tmp}"' in make
    assert make.index("install -m 600") < make.index("fallocate -l") < make.index('mkswap "')
    assert "ext4" in make and "xfs" in make          # anything else is refused
    assert "printf '%s none swap sw 0 0\\n' \"${SWAPFILE}\" >> /etc/fstab" in SWAP
    assert "swapon --show=NAME --noheadings | grep -qxF \"${SWAPFILE}\"" in SWAP


def test_swap_leaves_containers_and_existing_swap_alone() -> None:
    assert "/.dockerenv" in SWAP and "systemd-detect-virt --container" in SWAP
    assert SWAP.index("if in_container; then") < SWAP.index("make_swapfile\nfi")
    assert "left as it is" in SWAP


# --- fail2ban ------------------------------------------------------------------

def test_fail2ban_jail_reads_the_journal_for_ssh_service() -> None:
    body = FAIL2BAN.split('cat > "${DROPIN}.tmp" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
    jail = configparser.ConfigParser(interpolation=None)
    jail.read_string(body.replace("${JOURNALMATCH}", "JM"))
    assert dict(jail["sshd"]) == {"enabled": "true", "backend": "systemd", "journalmatch": "JM"}
    assert 'JOURNALMATCH="_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session"' in FAIL2BAN
    # Read after jail.local (jail.d/*.local), so it wins there.
    assert "DROPIN=/etc/fail2ban/jail.d/boxmunge-sshd.local\n" in FAIL2BAN


def test_fail2ban_installs_the_journal_bindings_and_verifies_the_jail() -> None:
    assert "python3-systemd" in FAIL2BAN
    assert 'fail2ban-client status sshd' in FAIL2BAN
    assert 'Journal matches:.*_SYSTEMD_UNIT=ssh.service' in FAIL2BAN
    init_host = (BOOTSTRAP / "init-host.sh").read_text()
    assert "    python3-systemd \\\n" in init_host
    assert "systemctl restart fail2ban" not in init_host  # fail2ban.sh starts and checks it


def test_crowdsec_reads_sshd_from_ssh_service() -> None:
    assert '"_SYSTEMD_UNIT=ssh.service"' in (BOOTSTRAP / "crowdsec.sh").read_text()


# --- CrowdSec's firewall bouncer ------------------------------------------------

def test_bouncer_is_bounded_and_restarted() -> None:
    service = _unit(BOUNCER, "\"${DROPIN}.tmp\" <<'UNIT'", "UNIT")
    assert service["MemoryMax"] == "128M"
    assert service["Restart"] == "on-failure"
    assert "DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-limits.conf" in BOUNCER


def test_bouncer_registers_only_when_its_key_is_not_registered() -> None:
    main = BOUNCER[BOUNCER.index('[[ -f "${CONFIG}" ]] ||'):]
    assert 'if key_registered "$(configured_key)"; then' in main
    assert main.count("register\n") == 1                      # the else branch only
    assert "cscli bouncers add" not in main


def test_bouncer_key_is_written_root_only() -> None:
    write = _function(BOUNCER, "write_key")
    assert write.index('install -m 600 -o root -g root /dev/null "${file}.tmp"') \
        < write.index('> "${file}.tmp"')


def test_bouncer_must_pull_after_its_restart() -> None:
    main = BOUNCER[BOUNCER.index('started="$(date +%s)"'):]
    assert main.index("started=") < main.index('systemctl restart "${UNIT}"')
    assert 'systemctl is-active --quiet "${UNIT}" && pulled_since "${started}"' in main


# --- install.sh ------------------------------------------------------------------

def test_install_runs_swap_and_fail2ban_on_every_install_and_upgrade() -> None:
    fresh_only = INSTALL[INSTALL.index('if [[ ! -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then'):
                         INSTALL.index("Existing installation detected")]
    for script in ("swap.sh", "fail2ban.sh"):
        call = f'bash "${{SCRIPT_DIR}}/bootstrap/{script}" \\\n    || note_incomplete '
        assert INSTALL.count(call) == 1, script
        assert script not in fresh_only


def test_install_checks_the_bouncer_after_crowdsec_is_restarted() -> None:
    gate = INSTALL.index("if command -v cscli >/dev/null 2>&1; then\n    BOXMUNGE_ROOT=")
    branch = INSTALL[gate:INSTALL.index("\nelse\n", gate)]
    assert branch.index("crowdsec-acquis.sh") < branch.index("apply_crowdsec_policy") \
        < branch.index('bootstrap/crowdsec-bouncer.sh" \\\n        || note_incomplete ')
