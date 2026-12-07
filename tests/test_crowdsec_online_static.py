"""The bootstrap side of CrowdSec's servers: crowdsec.sh defers the central
API registration and calls none of them; crowdsec-acquis.sh rate-limits the
unit's restarts, runs the hub step without ever failing on it, and reports a
Caddy check that cannot pass without crowdsecurity/caddy as degraded; an
install with steps pending leaves the installer fingerprint unrecorded."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from boxmunge import crowdsec_online, crowdsec_online_run

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"
CROWDSEC = (BOOTSTRAP / "crowdsec.sh").read_text()
ACQUIS = (BOOTSTRAP / "crowdsec-acquis.sh").read_text()
FINGERPRINT = BOOTSTRAP / "installer-fingerprint.sh"

LIMITS = """# Managed by boxmunge (bootstrap/crowdsec-acquis.sh); rewritten on upgrade.
[Unit]
StartLimitIntervalSec=0

[Service]
MemoryMax=512M
MemorySwapMax=0
TasksMax=256
Environment=GOMEMLIMIT=409MiB
Restart=on-failure
RestartSec=10s
RestartSteps=10
RestartMaxDelaySec=1h
"""


def _function(script: str, name: str) -> str:
    found = re.search(rf"^{name}\(\) {{\n.*?^}}\n", script, re.M | re.S)
    assert found, name
    return found.group(0)


def _bash(script: str, names: list[str], call: str, prelude: str = "",
          env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    body = ('fail() { echo "ERROR: $*" >&2; exit 1; }\n' + prelude
            + "".join(_function(script, n) for n in names) + call)
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + body], capture_output=True,
                          text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", **(env or {})})


def _code_lines(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


# --- crowdsec.sh ---------------------------------------------------------------

def test_crowdsec_sh_calls_none_of_crowdsecs_servers() -> None:
    code = _code_lines(CROWDSEC)
    for call in ("cscli hub", "cscli collections", "capi register", "curl", "wget"):
        assert call not in code, call


def test_crowdsec_sh_placeholder_is_the_one_the_hub_step_recognises() -> None:
    found = re.search(r'^CAPI_DEFERRED="(.*)"$', CROWDSEC, re.M)
    assert found and found.group(1) + "\n" == crowdsec_online_run.CAPI_DEFERRED
    # Debian's postinst skips its registration only for a file holding something.
    assert found.group(1).startswith("# ")


def _defer(tmp_path: Path) -> subprocess.CompletedProcess:
    found = re.search(r'^CAPI_DEFERRED=.*$', CROWDSEC, re.M)
    prelude = f'CAPI="{tmp_path}/etc/crowdsec/online_api_credentials.yaml"\n{found.group(0)}\n'
    return _bash(CROWDSEC, ["defer_capi_registration"], "defer_capi_registration\n", prelude)


@pytest.mark.parametrize("before", [None, ""])
def test_a_missing_or_empty_credentials_file_gets_the_placeholder(tmp_path, before) -> None:
    capi = tmp_path / "etc" / "crowdsec" / "online_api_credentials.yaml"
    if before is not None:
        capi.parent.mkdir(parents=True)
        capi.write_text(before)
    result = _defer(tmp_path)
    assert result.returncode == 0, result.stderr
    assert capi.read_text() == crowdsec_online_run.CAPI_DEFERRED
    assert capi.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("before", ["url: https://api\nlogin: a\npassword: b\n", "# no thanks\n"])
def test_a_registration_or_an_operators_opt_out_is_kept(tmp_path, before) -> None:
    capi = tmp_path / "etc" / "crowdsec" / "online_api_credentials.yaml"
    capi.parent.mkdir(parents=True)
    capi.write_text(before)
    assert _defer(tmp_path).returncode == 0
    assert capi.read_text() == before


def test_crowdsec_sh_defers_before_every_package_configuration() -> None:
    code = _code_lines(CROWDSEC)
    for step in ("    dpkg --configure crowdsec\n", "    apt-get install -y -qq crowdsec crowdsec-"):
        at = code.index(step)
        branch = max(code.rfind("\nelif ", 0, at), code.rfind("\nelse\n", 0, at))
        assert branch > 0, step
        assert code.rindex("    defer_capi_registration\n", 0, at) > branch, step


# --- crowdsec-acquis.sh: the unit's restart delay ---------------------------------

def _write_limits(tmp_path: Path) -> subprocess.CompletedProcess:
    prelude = (f'DROPIN="{tmp_path}/crowdsec.service.d/boxmunge-limits.conf"\n'
               "crowdsec_memory_max_mib() { echo 512; }\n"
               f'systemctl() {{ echo "$*" >> "{tmp_path}/systemctl.calls"; }}\n')
    return _bash(ACQUIS, ["write_limits"], "write_limits\n", prelude)


def test_limits_drop_in_is_exactly_this_and_rewriting_it_changes_nothing(tmp_path) -> None:
    dropin = tmp_path / "crowdsec.service.d" / "boxmunge-limits.conf"
    for run in (1, 2):
        result = _write_limits(tmp_path)
        assert result.returncode == 0, result.stderr
        assert dropin.read_bytes() == LIMITS.encode()
        assert dropin.stat().st_mode & 0o777 == 0o644
        assert (tmp_path / "systemctl.calls").read_text() == "daemon-reload\n" * run
    assert sorted(p.name for p in dropin.parent.iterdir()) == ["boxmunge-limits.conf"]


def test_install_and_upgrade_write_the_limits_then_restart() -> None:
    main = ACQUIS[ACQUIS.rindex("\nrequire_system_caddy\n"):]
    order = ["require_system_caddy", "hub_steps", "write_limits", "restart_and_verify"]
    assert [main.index(f"\n{step}\n") for step in order] == sorted(
        main.index(f"\n{step}\n") for step in order)
    assert "systemctl restart crowdsec\n" in _function(ACQUIS, "restart_and_verify")
    install = (REPO / "install.sh").read_text()
    # Every install and every upgrade (the shim's run included) runs the script.
    assert install.count('bash "${SCRIPT_DIR}/bootstrap/crowdsec-acquis.sh"') == 1
    assert 'FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/crowdsec-acquis.sh"' \
        in install


# --- crowdsec-acquis.sh: the hub step never fails the script ------------------------

def _hub_steps(tmp_path: Path, rc: int) -> subprocess.CompletedProcess:
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    python = venv / "bin" / "python"
    python.write_text(f'#!/bin/sh\necho "$*" > "{tmp_path}/args"\nexit {rc}\n')
    python.chmod(0o755)
    (tmp_path / "bm" / "upgrade-root").mkdir(parents=True, mode=0o700)
    (tmp_path / "bm" / "upgrade-root" / "crowdsec-online.unfinished").write_text("")  # stale
    prelude = (f'BOXMUNGE_ROOT="{tmp_path}/bm"\n'
               f'release_venv() {{ echo "{venv}"; }}\n')
    return _bash(ACQUIS, ["hub_steps"], "hub_steps\necho AFTER\n", prelude)


@pytest.mark.parametrize(("rc", "warns"), [(0, False), (3, False), (1, True), (127, True)])
def test_hub_step_runs_this_releases_code_and_never_fails_the_script(tmp_path, rc, warns) -> None:
    result = _hub_steps(tmp_path, rc)
    assert result.returncode == 0 and result.stdout.endswith("AFTER\n"), result.stderr
    assert (tmp_path / "args").read_text() == f"-I -m boxmunge.crowdsec_online_run {tmp_path}/bm\n"
    assert ("WARNING: CrowdSec's hub step did not run to the end" in result.stderr) == warns
    # Unfinished: installer-fingerprint.sh leaves the fingerprint unrecorded.
    assert (tmp_path / "bm" / "upgrade-root" / "crowdsec-online.unfinished").exists() == warns


def test_hub_step_exit_codes_match_the_runner() -> None:
    assert crowdsec_online_run.DEGRADED == 3
    assert "0|3) ;;" in _function(ACQUIS, "hub_steps")


# --- crowdsec-acquis.sh: a Caddy check that needs crowdsecurity/caddy ---------------

def _verify_caddy(tmp_path: Path, collection: bool) -> subprocess.CompletedProcess:
    caddy = tmp_path / "caddy.yaml"
    if collection:
        caddy.write_text("x")
    prelude = (f'CROWDSEC_LOG="{tmp_path}/crowdsec.log"\nCADDY_CONTAINER=boxmunge-caddy\n'
               f'VERIFY_SECONDS=1\nPARSER=/p\nSAMPLE=s\nCADDY_COLLECTION="{caddy}"\n'
               "systemctl() { :; }\nlogged_since() { return 0; }\n"
               'explain_takes() { echo "🔴 crowdsecurity/http-bad-user-agent"; return 1; }\n')
    return _bash(ACQUIS, ["restart_and_verify"], "restart_and_verify\necho AFTER\n", prelude)


def test_without_crowdsecurity_caddy_a_failed_caddy_check_is_degraded(tmp_path) -> None:
    result = _verify_caddy(tmp_path, collection=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("DEGRADED: CrowdSec tails boxmunge-caddy")
    assert "crowdsecurity/caddy, which they need, is not installed" in result.stdout
    assert result.stdout.endswith("AFTER\n")


def test_with_crowdsecurity_caddy_a_failed_caddy_check_still_fails(tmp_path) -> None:
    result = _verify_caddy(tmp_path, collection=True)
    assert result.returncode == 1
    assert "CrowdSec does not parse Caddy's access log" in result.stderr


def test_the_script_and_the_runner_look_for_the_same_collection_file() -> None:
    assert "CADDY_COLLECTION=/etc/crowdsec/collections/caddy.yaml\n" in ACQUIS
    assert str(crowdsec_online_run.CROWDSEC_ETC / "collections" / "caddy.yaml") \
        == "/etc/crowdsec/collections/caddy.yaml"
    assert crowdsec_online.CADDY_COLLECTION == "crowdsecurity/caddy"


# --- installer-fingerprint.sh ------------------------------------------------------

def _fingerprint(tmp_path: Path) -> subprocess.CompletedProcess:
    bundle = tmp_path / "bundle"
    (bundle / "bootstrap").mkdir(parents=True)
    (bundle / "install.sh").write_text("echo hi\n")
    return subprocess.run(["bash", str(FINGERPRINT), "record", str(bundle)],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                               "BOXMUNGE_ROOT": str(tmp_path / "bm")})


@pytest.mark.parametrize("name", [crowdsec_online.RECORD_NAME, "crowdsec-online.unfinished"])
def test_pending_crowdsec_steps_leave_the_fingerprint_unrecorded(tmp_path, name) -> None:
    upgrade_root = tmp_path / "bm" / "upgrade-root"
    upgrade_root.mkdir(parents=True, mode=0o700)
    (upgrade_root / "installer.sha256").write_text("old\n")
    (upgrade_root / name).write_text("{}")
    result = _fingerprint(tmp_path)
    assert result.returncode == 0, result.stderr
    assert not (upgrade_root / "installer.sha256").exists()


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="needs coreutils' sha256sum")
def test_nothing_pending_records_the_fingerprint(tmp_path) -> None:
    result = _fingerprint(tmp_path)
    assert result.returncode == 0, result.stderr
    assert re.fullmatch(r"[0-9a-f]{64}\n",
                        (tmp_path / "bm" / "upgrade-root" / "installer.sha256").read_text())


def test_the_fingerprint_script_names_the_runners_record() -> None:
    assert f'"${{DIR}}/{crowdsec_online.RECORD_NAME}"' in FINGERPRINT.read_text()
