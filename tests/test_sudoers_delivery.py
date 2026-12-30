# SPDX-License-Identifier: Apache-2.0
"""How deploy's new sudo rule (`check *`, `guide *`) reaches a box.

An upgrade writes the sudo rule from the old shim, before it self-updates, so
the new shim's rule arrives only through install.sh, which an upgrade re-runs
only when the installer fingerprint changes. 0.11.8's fingerprint must
therefore differ from 0.11.7's: bootstrap/prerequisites (the readiness check's
box checks) is new under bootstrap/, which the fingerprint covers. The
fixture is the fingerprint of the v0.11.7 tag's tree, computed once from
`git archive v0.11.7` with the expression below.
"""
from __future__ import annotations

import re
from pathlib import Path

from tests.test_installer_fingerprint import _expr, _fingerprint

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "installer-fingerprint-v0.11.7.txt"
MANIFEST = REPO / "bootstrap" / "prerequisites"
ENTRY = re.compile(r"bootstrap/[a-z0-9-]+\.sh")
# install.sh's first step that changes the system; its prerequisite checks
# must all run before it.
FIRST_CHANGE = "# Dead CrowdSec apt source."


def _prerequisites() -> list[str]:
    lines = [line.strip() for line in MANIFEST.read_text().splitlines()]
    return [line for line in lines if line and not line.startswith("#")]


def test_installer_fingerprint_differs_from_v0_11_7(tmp_path: Path) -> None:
    old = FIXTURE.read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{64}", old), old
    # The shim's own expression (system.sh), the one an upgrade compares.
    assert _expr(REPO / "scripts" / "boxmunge-upgrade.d" / "system.sh") == _expr(
        REPO / "bootstrap" / "installer-fingerprint.sh")
    assert _fingerprint(REPO, tmp_path) != old


def test_prerequisites_manifest_is_covered_by_the_fingerprint(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "bootstrap").mkdir(parents=True)
    (bundle / "install.sh").write_text("install\n")
    manifest = bundle / "bootstrap" / "prerequisites"
    manifest.write_text(MANIFEST.read_text())
    before = _fingerprint(bundle, tmp_path)
    manifest.write_text(MANIFEST.read_text() + "bootstrap/new-check.sh\n")
    assert _fingerprint(bundle, tmp_path) != before


def test_every_prerequisite_is_run_by_install_sh_before_it_changes_anything() -> None:
    entries = _prerequisites()
    assert entries == ["bootstrap/upgrade-floor.sh", "bootstrap/python-floor.sh",
                       "bootstrap/compose-version.sh", "bootstrap/engine-version.sh"]
    install = (REPO / "install.sh").read_text()
    assert install.count(FIRST_CHANGE) == 1, "install.sh layout changed; move this test's cut point"
    head = install.split(FIRST_CHANGE)[0]
    for entry in entries:
        assert ENTRY.fullmatch(entry), entry
        assert (REPO / entry).is_file(), entry
        assert f'bash "${{SCRIPT_DIR}}/{entry}"' in head, f"install.sh does not run {entry} before it changes anything"


# ---- 0.14.0: the identity helper's sudo entry ------------------------------------------------------

FIXTURE_0132 = REPO / "tests" / "fixtures" / "installer-fingerprint-v0.13.2.txt"
IDENTITY_ENTRY = "/root/bin/boxmunge-identity *"


def _sudoers_rule() -> str:
    import subprocess
    return subprocess.run(["bash", "-c", "source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/root/bin; sudoers_rule"],
                          cwd=REPO, capture_output=True, text=True, check=True).stdout


def test_installer_fingerprint_differs_from_v0_13_2(tmp_path: Path) -> None:
    """0.14.0's identity entry reaches a box only through install.sh: the
    fingerprint over a bundle that adds bootstrap/identity-ensure.sh must differ
    from the floor release's (computed once from `git archive v0.13.2`)."""
    old = FIXTURE_0132.read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{64}", old), old
    assert (REPO / "bootstrap" / "identity-ensure.sh").is_file()
    assert _fingerprint(REPO, tmp_path) != old


def test_the_deploy_rule_holds_the_identity_entry_once_beside_app_keys() -> None:
    rule = _sudoers_rule()
    (alias,) = [line for line in rule.splitlines() if line.startswith("Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = ")]
    entries = alias.split(" = ", 1)[1].split(", ")
    assert entries.count(IDENTITY_ENTRY) == 1
    assert entries[entries.index(IDENTITY_ENTRY) - 1] == "/root/bin/boxmunge-app-keys ensure *"


def test_the_rule_with_the_identity_entry_passes_visudo(tmp_path: Path) -> None:
    import shutil
    import subprocess
    visudo = shutil.which("visudo") or next((p for p in ("/usr/sbin/visudo", "/sbin/visudo")
                                             if Path(p).exists()), None)
    if visudo is None:
        import pytest
        pytest.skip("visudo is not installed here; CI's Debian image has it")
    rule = tmp_path / "boxmunge-deploy"
    rule.write_text(_sudoers_rule())
    result = subprocess.run([visudo, "-cqf", str(rule)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_install_and_the_skipped_install_both_write_the_identity_wrapper() -> None:
    install = (REPO / "install.sh").read_text()
    assert install.index('bootstrap/app-keys.sh"') < install.index('bootstrap/identity-ensure.sh"')
    system = (REPO / "scripts" / "boxmunge-upgrade.d" / "system.sh").read_text()
    assert '"$bundle/bootstrap/identity-ensure.sh"' in system
