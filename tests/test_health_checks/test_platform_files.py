# SPDX-License-Identifier: Apache-2.0
"""The platform-files health check: bin/, the venv slots, env-active and
deploy's sudo rule must stay root's alone. It warns, never errors: a new
check has no pre-upgrade baseline, so an error would roll back the release
that introduces it (tests/shim/test_upgrade_health.sh covers the shim side)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from boxmunge.commands.health_cmd import _checks, run_guarded
from boxmunge.health_checks.platform_files import SUDOERS_DEFAULTS, check_platform_files

ME = os.getuid()
RULE = f"# managed\nCmnd_Alias BOXMUNGE_DEPLOY_CMDS = x\n{SUDOERS_DEFAULTS}\ndeploy ALL=(root) NOPASSWD: BOXMUNGE_DEPLOY_CMDS\n"


@pytest.fixture
def box(paths, tmp_path):
    """A clean installed tree, owned by the test's own uid (standing in for root)."""
    paths.root.chmod(0o755)
    paths.bin.mkdir(mode=0o755, exist_ok=True)
    (paths.bin / "boxmunge-upgrade").write_text("#!/bin/bash\n")
    (paths.bin / "boxmunge-upgrade").chmod(0o755)
    for slot in "ab":
        site = paths.root / f"env-{slot}" / "lib" / "python3.13" / "site-packages"
        site.mkdir(parents=True)
        (site / "boxmunge.pth").write_text("/x\n")
        (paths.root / f"env-{slot}" / "pyvenv.cfg").write_text("home = /usr/bin\n")
        (paths.root / f"env-{slot}" / "bin").mkdir()
        (paths.root / f"env-{slot}" / "bin" / "python").symlink_to("/usr/bin/python3")
    for p in (paths.root / "env-a", paths.root / "env-b"):
        for dirpath, dirnames, filenames in os.walk(p):
            for name in dirnames:
                os.chmod(os.path.join(dirpath, name), 0o755)
            for name in filenames:
                if not os.path.islink(os.path.join(dirpath, name)):
                    os.chmod(os.path.join(dirpath, name), 0o644)
        p.chmod(0o755)
    (paths.root / "env-active").symlink_to(paths.root / "env-a")
    sudoers = tmp_path / "sudoers.d" / "boxmunge-deploy"
    sudoers.parent.mkdir()
    sudoers.write_text(RULE)
    sudoers.chmod(0o440)
    paths.sudoers = sudoers
    return paths


def _check(box, owner: int = ME):
    check = check_platform_files(box, sudoers=box.sudoers, owner=owner)
    assert check.name == "platform-files"
    assert check.status != "error", check
    return check


def test_clean_tree_is_ok(box):
    assert _check(box).status == "ok"


def test_not_an_installed_box_is_a_skip(paths):
    check = check_platform_files(paths, sudoers=Path("/nonexistent"), owner=ME)
    assert check.status == "skip" and "not an installed box" in check.detail


def test_env_active_missing_mid_swap_is_a_neutral_skip(box):
    (box.root / "env-active").unlink()  # `ln -sfn` replacing it
    check = _check(box)
    assert check.status == "skip" and "not an installed box" not in check.detail
    assert "swaps slots" in check.detail


def test_a_missing_bin_dir_on_an_installed_box_warns(box):
    import shutil
    shutil.rmtree(box.bin)
    check = _check(box)
    assert check.status == "warn" and f"{box.bin} is missing" in check.detail


def test_a_directory_removed_mid_walk_is_skipped(box, monkeypatch):
    """A health run while the standby slot is rebuilt: os.walk reports the
    vanished directory to onerror, which must not warn or raise."""
    real_walk = os.walk

    def walk(top, onerror=None, followlinks=False):
        if str(top).endswith("env-b"):
            onerror(FileNotFoundError(2, "No such file or directory", str(top)))
            return iter(())
        return real_walk(top, onerror=onerror, followlinks=followlinks)
    monkeypatch.setattr(os, "walk", walk)
    assert _check(box).status == "ok"


def test_an_unreadable_directory_raises_rather_than_passing(box, monkeypatch):
    def walk(top, onerror=None, followlinks=False):
        onerror(OSError(5, "I/O error", str(top)))
        return iter(())
    monkeypatch.setattr(os, "walk", walk)
    with pytest.raises(OSError):
        check_platform_files(box, sudoers=box.sudoers, owner=ME)


def test_the_sudo_rule_is_read_before_any_walk(box, monkeypatch):
    """As deploy, /etc/sudoers.d is unreadable: the check skips at once
    instead of walking both slots first."""
    import boxmunge.health_checks.platform_files as mod

    def denied(*_a, **_k):
        raise PermissionError(13, "Permission denied")

    def walked(*_a, **_k):
        raise AssertionError("walked before reading the sudo rule")
    monkeypatch.setattr(mod, "_sudoers", denied)
    monkeypatch.setattr(mod, "_walk", walked)
    with pytest.raises(PermissionError):
        check_platform_files(box, sudoers=box.sudoers, owner=ME)


def test_group_writable_file_deep_in_a_slot_warns(box):
    deep = box.root / "env-a" / "lib" / "python3.13" / "site-packages" / "boxmunge.pth"
    deep.chmod(0o664)
    check = _check(box)
    assert check.status == "warn"
    assert f"{deep} is group- or other-writable (mode 0664)" in check.detail
    assert "sudo chmod -R go-w" in check.detail


def test_other_writable_directory_in_the_standby_slot_warns(box):
    (box.root / "env-b" / "bin").chmod(0o757)
    assert "env-b/bin is group- or other-writable" in _check(box).detail


def test_wrapper_not_owned_by_root_warns(box):
    check = _check(box, owner=ME + 1)  # everything is "someone else's"
    assert check.status == "warn"
    assert f"{box.bin / 'boxmunge-upgrade'} is owned by uid {ME}" in check.detail
    assert "more)" in check.detail  # capped, with the count of the rest


def test_writable_bin_dir_and_root_warn(box):
    box.bin.chmod(0o775)
    box.root.chmod(0o777)
    detail = _check(box).detail
    assert f"{box.bin} is group- or other-writable" in detail
    assert f"{box.root} is group- or other-writable" in detail


def test_env_active_pointing_outside_the_slots_warns(box):
    (box.root / "env-active").unlink()
    (box.root / "env-active").symlink_to("/tmp/elsewhere")
    check = _check(box)
    assert check.status == "warn" and "points at /tmp/elsewhere, not env-a or env-b" in check.detail


def test_env_active_not_a_link_warns(box):
    (box.root / "env-active").unlink()
    (box.root / "env-active").mkdir()
    assert "env-active is not a link" in _check(box).detail


def test_a_symlinked_directory_in_a_slot_is_not_followed(box, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "planted.py").write_text("")
    (outside / "planted.py").chmod(0o666)
    (outside / "loop").symlink_to(outside)
    (box.root / "env-a" / "lib" / "planted").symlink_to(outside)
    check = _check(box)
    assert check.status == "ok", check.detail


def test_a_missing_standby_slot_is_fine(box):
    import shutil
    shutil.rmtree(box.root / "env-b")
    assert _check(box).status == "ok"


def test_sudoers_symlink_warns(box, tmp_path):
    real = tmp_path / "real-rule"
    real.write_text(RULE)
    box.sudoers.unlink()
    box.sudoers.symlink_to(real)
    check = _check(box)
    assert "is not a regular file" in check.detail and "install-sudoers" in check.detail


def test_sudoers_missing_defaults_warns(box):
    box.sudoers.chmod(0o640)
    box.sudoers.write_text(RULE.replace(SUDOERS_DEFAULTS + "\n", ""))
    box.sudoers.chmod(0o440)
    check = _check(box)
    assert check.status == "warn" and "lacks its Defaults line" in check.detail


def test_sudoers_wrong_mode_warns(box):
    box.sudoers.chmod(0o644)
    assert "has mode 0644, not 0440" in _check(box).detail


def test_sudoers_missing_warns(box):
    box.sudoers.unlink()
    assert "is missing, so deploy cannot run upgrades" in _check(box).detail


def test_registered_and_a_non_root_permission_error_is_a_skip(box, monkeypatch):
    """Registered by name; deploy cannot read /etc/sudoers.d, which skips
    rather than errors (run_guarded), and root's timer gives the verdict."""
    import boxmunge.health_checks.platform_files as mod

    def denied(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(mod, "_sudoers", denied)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    check = run_guarded("platform-files", dict(_checks(box))["platform-files"], box)
    assert check.status == "skip"


def test_the_defaults_line_is_the_one_the_shim_writes():
    import subprocess
    system_sh = Path(__file__).resolve().parents[2] / "scripts" / "boxmunge-upgrade.d" / "system.sh"
    rule = subprocess.run(["bash", "-c", 'BIN_DIR=/opt/boxmunge/bin; source "$1"; sudoers_rule', "_",
                           str(system_sh)], capture_output=True, text=True, check=True).stdout
    assert SUDOERS_DEFAULTS in rule.splitlines()
