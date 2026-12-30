# SPDX-License-Identifier: Apache-2.0
"""The shim's --accept-ungated-identity-routes flag: force-target only, audited, alerted."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from boxmunge.identity import realms
from boxmunge.paths import BoxPaths

REPO = Path(__file__).resolve().parents[2]
SHIM = REPO / "scripts/boxmunge-upgrade"
IDENTITY = "schema_version: 5\nname: shop\nidentity:\n  realm: shop\n"
PLAIN = "schema_version: 3\nname: plain\n"


def _run_guard(tmp_path: Path, manifest: str | None, target: str, flag: bool, installed: str = "0.14.0", notify_rc: int = 0,
               realm: bool = False):
    root = tmp_path / "bm"
    if manifest:
        (root / "projects/shop").mkdir(parents=True)
        (root / "projects/shop/manifest.yml").write_text(manifest)
    else:
        (root / "projects").mkdir(parents=True)
    if realm:
        (root / "config").mkdir()
        data = realms.empty()
        data["realms"]["shop"] = realms.new_entry("r_1", "auth.example.test", 1)
        realms.save(BoxPaths(root=root), data)
    venv = tmp_path / "venv/bin"
    venv.mkdir(parents=True)
    py = venv / "python"
    py.write_text(f'#!/bin/sh\nPYTHONPATH={REPO / "src"} exec {sys.executable} "$@"\n')
    py.chmod(0o755)
    log = tmp_path / "events.log"
    cmd = f'''set -eu
source "$1"
active_venv() {{ printf '%s\\n' "{tmp_path}/venv"; }}
installed_version() {{ printf '%s\\n' "{installed}"; }}
semver_lt() {{ [[ "$(printf '%s\\n%s\\n' "${{1%%+*}}" "${{2%%+*}}" | sort -V | head -1)" == "${{1%%+*}}" && "$1" != "$2" ]]; }}
printable() {{ printf '%s' "$1"; }}
log() {{ :; }}
bm_log() {{ echo "audit: $*" >> "{log}"; }}
notify_via() {{ shift; echo "alert: $*" >> "{log}"; return {notify_rc}; }}
die() {{ printf '%s\\n' "$*" >&2; exit 1; }}
{"ACCEPT_UNGATED_IDENTITY=1" if flag else ""}
identity_guard_target {target}
printf 'allowed\\n'
'''
    res = subprocess.run(["bash", "-c", cmd, "t", str(REPO / "scripts/boxmunge-upgrade.d/release.sh")],
                         text=True, capture_output=True, timeout=30,
                         env={**os.environ, "BOXMUNGE_ROOT": str(root)})
    return res, (log.read_text() if log.exists() else "")


def test_refusal_without_the_flag_points_at_it(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.3", flag=False)
    assert res.returncode == 1 and "--accept-ungated-identity-routes" in res.stderr and log == ""


def test_the_flag_allows_the_downgrade_with_audit_and_alert(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.3", flag=True)
    assert res.returncode == 0 and res.stdout == "allowed\n"
    assert "audit: warn upgrade" in log and "shop" in log
    assert "alert: boxmunge downgrade ungates identity routes" in log


def test_the_flag_is_refused_when_no_project_uses_identity(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, PLAIN, "0.13.3", flag=True)
    assert res.returncode == 1 and "no project on this box uses identity" in res.stderr and log == ""


def test_the_flag_is_refused_for_a_target_that_needs_no_acceptance(tmp_path: Path) -> None:
    res, _ = _run_guard(tmp_path, IDENTITY, "0.13.4", flag=True)
    assert res.returncode == 1 and "nothing to accept" in res.stderr
    res, _ = _run_guard(tmp_path / "y", IDENTITY, "0.14.1", flag=True)
    assert res.returncode == 1 and "not a downgrade" in res.stderr


def test_target_and_auto_paths_reject_the_flag_and_force_target_wires_it() -> None:
    text = SHIM.read_text()
    assert 'die "--accept-ungated-identity-routes works only with force-target' in text
    upgrade = text[text.index("upgrade_to() {"):text.index("cmd_auto() {")]
    assert 'identity_guard_target "$version"' in upgrade
    assert upgrade.index('identity_guard_target "$version"') < upgrade.index("cmd_install_sudoers")


@pytest.mark.parametrize("args", [["target", "0.13.3", "--accept-ungated-identity-routes"]])
def test_target_refuses_the_flag(args: list[str], tmp_path: Path) -> None:
    res = subprocess.run(["bash", str(SHIM), *args], text=True, capture_output=True, timeout=30,
                         env={**os.environ, "BOXMUNGE_ROOT": str(tmp_path)})
    assert res.returncode != 0 and "works only with force-target" in res.stderr


@pytest.mark.parametrize("rc", [3, 1])
def test_an_undelivered_alert_leaves_an_audit_line(tmp_path: Path, rc: int) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.3", flag=True, notify_rc=rc)
    assert res.returncode == 0 and res.stdout == "allowed\n"
    assert f"alert not delivered (exit {rc}: no channel or send failed)" in log


def test_a_delivered_alert_adds_no_undelivered_line(tmp_path: Path) -> None:
    _, log = _run_guard(tmp_path, IDENTITY, "0.13.3", flag=True)
    assert "not delivered" not in log and "Starting a downgrade to 0.13.3" in log


def test_the_callers_environment_cannot_set_the_flag() -> None:
    text = SHIM.read_text()
    head = text[:text.index("set -euo pipefail")]
    assert "ACCEPT_UNGATED_IDENTITY" not in head
    assert text[text.index("\numask 022\n"):].splitlines()[2].startswith("ACCEPT_UNGATED_IDENTITY=")


def test_an_allowed_downgrade_that_stops_sign_in_is_logged_and_alerted(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.8", flag=False, realm=True)
    assert res.returncode == 0 and res.stdout == "allowed\n", res.stderr
    assert "audit: warn upgrade 0.13.8 does not run the identity service" in log
    assert "alert: boxmunge downgrade stops sign-in" in log and "auth.example.test" in log


def test_accepting_ungated_routes_also_says_that_sign_in_stops(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.3", flag=True, realm=True)
    assert res.returncode == 0, res.stderr
    assert "downgrade ungates identity routes" in log and "downgrade stops sign-in" in log


def test_an_undelivered_sign_in_alert_does_not_stop_the_downgrade(tmp_path: Path) -> None:
    res, log = _run_guard(tmp_path, IDENTITY, "0.13.8", flag=False, realm=True, notify_rc=3)
    assert res.returncode == 0 and "sign-in alert not delivered (exit 3" in log


@pytest.mark.parametrize("target,realm", [("0.13.8", False), ("0.14.0-rc.7", True), ("0.14.1", True)])
def test_no_sign_in_warning_when_nothing_stops(tmp_path: Path, target: str, realm: bool) -> None:
    res, log = _run_guard(tmp_path, PLAIN, target, flag=False, realm=realm)
    assert res.returncode == 0 and log == "", res.stderr


def test_the_sign_in_warning_is_repeated_when_the_downgrade_is_done() -> None:
    text = SHIM.read_text()
    upgrade = text[text.index("upgrade_to() {"):text.index("cmd_auto() {")]
    done = upgrade.index('complete, probation started"')
    assert 'log "WARN: $SIGN_IN_STOPS"' in upgrade[done:]
