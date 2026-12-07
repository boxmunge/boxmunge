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
    assert "swapon --show=NAME --noheadings | grep -qxF \"${SWAPFILE}\"" in SWAP


def _add_to_fstab(tmp_path: Path, text: str) -> str:
    fstab = tmp_path / "fstab"
    fstab.write_text(text)
    result = _bash_helper(SWAP, "add_to_fstab",
                          prelude=f"SWAPFILE=/swapfile\nFSTAB={fstab}\n")
    assert result.returncode == 0, result.stderr
    return fstab.read_text()


@pytest.mark.parametrize("text", ["UUID=abc / ext4 defaults 0 1", "UUID=abc / ext4 defaults 0 1\n"])
def test_swap_fstab_line_never_joins_the_last_line(tmp_path, text) -> None:
    assert _add_to_fstab(tmp_path, text) == \
        "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"


def test_swap_fstab_line_is_added_once(tmp_path) -> None:
    text = "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"
    assert _add_to_fstab(tmp_path, text) == text
    assert _add_to_fstab(tmp_path, "") == "/swapfile none swap sw 0 0\n"


def test_swappiness_is_checked_after_every_sysctl_file_is_applied() -> None:
    tail = SWAP[SWAP.index('> "${SYSCTL}"'):]
    assert tail.index("sysctl -q --system") < tail.index('swappiness="$(sysctl -n vm.swappiness)"')
    assert "sysctl -q -p" not in SWAP


def test_swap_leaves_containers_existing_swap_and_opted_out_boxes_alone() -> None:
    assert "/.dockerenv" in SWAP and "systemd-detect-virt --container" in SWAP
    made = SWAP.index("    make_swapfile\nfi")
    assert SWAP.index("if in_container; then") < SWAP.index("if swap_unmanaged; then") < made
    assert "left as it is" in SWAP
    init_host = (BOOTSTRAP / "init-host.sh").read_text()
    assert "--no-swap)        MANAGE_SWAP=false;" in init_host
    assert "swap:\n  managed: ${MANAGE_SWAP}\n" in init_host


@pytest.mark.parametrize(("args", "managed"), [((), "true"), (("--no-swap",), "false")])
def test_a_fresh_install_records_no_swap_from_install_sh_arguments(args, managed) -> None:
    """install.sh hands a fresh install's arguments to init-host.sh, whose
    argument loop sets what boxmunge.yml records as swap.managed."""
    fresh = INSTALL[INSTALL.index('if [[ ! -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then'):
                    INSTALL.index("Existing installation detected")]
    assert 'bash "${SCRIPT_DIR}/bootstrap/init-host.sh" "$@"' in fresh
    init_host = (BOOTSTRAP / "init-host.sh").read_text()
    loop = init_host[init_host.index("while [[ $# -gt 0 ]]; do"):init_host.index("\ndone\n") + 6]
    result = subprocess.run(["bash", "-c", "MANAGE_SWAP=true\n" + loop + 'echo "${MANAGE_SWAP}"',
                             "init-host", *args], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{managed}\n"


# --- fail2ban ------------------------------------------------------------------

def test_fail2ban_jail_reads_the_journal_for_ssh_service() -> None:
    body = FAIL2BAN.split('cat > "${DROPIN}.tmp" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
    jail = configparser.ConfigParser(interpolation=None)
    jail.read_string(body.replace("${JOURNALMATCH}", "JM"))
    # No `enabled`: an operator who turned the jail off keeps it off.
    assert dict(jail["sshd"]) == {"backend": "systemd", "journalmatch": "JM"}
    assert 'JOURNALMATCH="_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session"' in FAIL2BAN
    # Read after jail.local (jail.d/*.local), so it wins there.
    assert "DROPIN=/etc/fail2ban/jail.d/boxmunge-sshd.local\n" in FAIL2BAN


def test_fail2ban_installs_the_journal_bindings_and_verifies_the_jail() -> None:
    assert "python3-systemd" in FAIL2BAN
    assert 'fail2ban-client status sshd' in FAIL2BAN
    assert 'Journal matches:.*_SYSTEMD_UNIT=ssh.service' in FAIL2BAN
    assert 'if [[ -n "${changed}" ]] || ! jail_on_journal; then\n    systemctl restart fail2ban' \
        in FAIL2BAN
    init_host = (BOOTSTRAP / "init-host.sh").read_text()
    assert "    python3-systemd \\\n" in init_host
    assert "systemctl restart fail2ban" not in init_host  # fail2ban.sh starts and checks it


def test_crowdsec_reads_sshd_from_ssh_service() -> None:
    assert '"_SYSTEMD_UNIT=ssh.service"' in (BOOTSTRAP / "crowdsec.sh").read_text()


# --- CrowdSec's firewall bouncer ------------------------------------------------

def test_bouncer_and_crowdsec_bounds_leave_no_swap_allowance() -> None:
    service = _unit(BOUNCER, "\"${DROPIN}.tmp\" <<'UNIT'", "UNIT")
    assert service["MemoryMax"] == "128M"
    assert service["MemorySwapMax"] == "0"
    assert "DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-limits.conf" in BOUNCER
    assert _unit(ACQUIS, "\"${DROPIN}.tmp\" <<UNIT", "UNIT")["MemorySwapMax"] == "0"


def test_bouncer_restarts_even_when_it_exits_zero() -> None:
    """The bouncer exits 0 when its first pull fails (CrowdSec reloading), and
    Debian's unit sets no Restart=: on-failure would leave it down for good."""
    service = _unit(BOUNCER, "\"${DROPIN}.tmp\" <<'UNIT'", "UNIT")
    assert service["Restart"] == "always"
    assert service["RestartSec"] == "5s"


def test_bouncer_key_is_checked_against_the_local_api_not_cscli_json() -> None:
    """CrowdSec 1.6 lists bouncers without their key hashes."""
    assert "api_key ==" not in BOUNCER and ".api_key" not in BOUNCER
    check = _function(BOUNCER, "key_valid")
    assert "-K -" in check and '"X-Api-Key: %s"' in check   # the key on stdin, not in argv
    assert 'url="$(setting api_url)"' in check
    assert "200) return 0" in check and "403) return 1" in check and "*) fail" in check


@pytest.mark.parametrize("key", ["0123abcdef", "Ln8sbLvWX9cq+mcj/OUoaCk6XtDm=", "a_b-c"])
def test_bouncer_accepts_hex_and_base64_keys(key) -> None:
    pattern = re.search(r'\[\[ ! "\$\{key\}" =~ (\S+) \]\]', BOUNCER)
    assert pattern
    result = subprocess.run(["bash", "-c", f'[[ "$1" =~ {pattern.group(1)} ]]', "_", key],
                            check=False)
    assert result.returncode == 0


def test_bouncer_old_registration_goes_only_after_the_new_key_pulls() -> None:
    register = _function(BOUNCER, "register")
    assert register.index("cscli bouncers add") < register.index("write_key")
    assert "delete" not in register.replace('cscli bouncers delete "${name}"', "")  # only its own
    main = BOUNCER[BOUNCER.index('[[ -f "${CONFIG}" ]] ||'):]
    assert 'if key_valid "$(setting api_key)"; then' in main
    assert main.index("until systemctl is-active") < main.index('retire_old "${current}"')
    assert "cscli bouncers delete" not in main


def test_bouncer_key_is_written_root_only() -> None:
    write = _function(BOUNCER, "write_key")
    assert write.index('install -m 600 -o root -g root /dev/null "${file}.tmp"') \
        < write.index('> "${file}.tmp"')


def test_bouncer_restarts_only_when_something_changed() -> None:
    main = BOUNCER[BOUNCER.index('limits="$(write_limits)"'):]
    restart = main.index('    systemctl restart "${UNIT}"')
    assert main.index('if [[ -n "${REGISTERED}" || -n "${limits}" ]]') < restart
    assert main.index('started="$(date +%s)"') < restart
    assert 'systemctl is-active --quiet "${UNIT}" && pulled_since "${started}"' in main


# --- install.sh ------------------------------------------------------------------

def test_install_runs_swap_and_fail2ban_on_every_install_and_upgrade() -> None:
    fresh_only = INSTALL[INSTALL.index('if [[ ! -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then'):
                         INSTALL.index("Existing installation detected")]
    for script in ("swap.sh", "fail2ban.sh"):
        call = f'bash "${{SCRIPT_DIR}}/bootstrap/{script}" \\\n    || note_incomplete '
        assert INSTALL.count(call) == 1, script
        assert script not in fresh_only


def test_install_records_crowdsec_failures_as_incomplete() -> None:
    """Fatal, a CrowdSec step would fail a shim upgrade and blocklist the release."""
    gate = INSTALL.index("if command -v cscli >/dev/null 2>&1; then\n")
    branch = INSTALL[gate:INSTALL.index("\nelse\n", gate)]
    assert ('    acquis_rc=0; BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}"'
            ' bash "${SCRIPT_DIR}/bootstrap/crowdsec-acquis.sh" || acquis_rc=$?\n') in branch
    # Exit 3 (only sshd unread) still applies the policy, and is still incomplete.
    policy = '    if [[ "${acquis_rc}" == 0 || "${acquis_rc}" == 3 ]]; then\n        apply_crowdsec_policy\n'
    sshd = ('    if [[ "${acquis_rc}" == 3 ]]; then\n        note_incomplete "CrowdSec does not '
            "see sshd's failed logins")
    assert branch.index("crowdsec-acquis.sh") < branch.index(policy) \
        < branch.index("    else\n        note_incomplete \"CrowdSec is not reading Caddy's") \
        < branch.index(sshd) \
        < branch.index('    if bash "${SCRIPT_DIR}/bootstrap/crowdsec-bouncer.sh"; then\n') \
        < branch.index('bootstrap/crowdsec-firewall.sh" \\\n            || note_incomplete ') \
        < branch.index("    else\n        note_incomplete \"CrowdSec's firewall bouncer is not")
