"""host_patching in boxmunge.yml: Docker is patched in the window by default;
holding it for manual patching needs an explicit acceptance of the risk, and
only the operator's file can say so."""
from __future__ import annotations

import copy
from datetime import datetime
from pathlib import Path

import pytest

from boxmunge import shell
from boxmunge.config import DEFAULTS
from boxmunge.config_values import value_problems
from boxmunge.host_patching import RISK, parse_window

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"


def _problems(**block) -> list:
    config = copy.deepcopy(DEFAULTS)
    config.update(hostname="box")
    config["host_patching"].update(block)
    return value_problems(config, "boxmunge.yml")


def test_the_default_patches_docker_in_the_window() -> None:
    assert DEFAULTS["host_patching"]["docker"] == "window"
    assert DEFAULTS["host_patching"]["window"] == "05:00-06:00"
    assert _problems() == []


def test_manual_without_the_acceptance_is_refused_naming_the_risk() -> None:
    problems = _problems(docker="manual")
    assert [p.setting for p in problems] == ["host_patching.docker"]
    assert "accept_unpatched_docker: true" in problems[0].message
    assert RISK in problems[0].message


def test_manual_with_the_acceptance_stands() -> None:
    assert _problems(docker="manual", accept_unpatched_docker=True) == []


@pytest.mark.parametrize("block, setting", [
    ({"docker": "nightly"}, "host_patching.docker"),
    ({"docker": False}, "host_patching.docker"),
    ({"window": "3-5"}, "host_patching.window"),
    ({"window": "03:00-03:00"}, "host_patching.window"),
    ({"window": "24:00-05:00"}, "host_patching.window"),
    ({"accept_unpatched_docker": "yes"}, "host_patching.accept_unpatched_docker"),
])
def test_a_wrong_value_is_named(block: dict, setting: str) -> None:
    assert setting in [p.setting for p in _problems(**block)]


@pytest.mark.parametrize("window, clock, inside", [
    ("03:00-05:00", "03:00", True), ("03:00-05:00", "04:59", True),
    ("03:00-05:00", "05:00", False), ("03:00-05:00", "02:59", False),
    ("23:30-01:30", "23:45", True), ("23:30-01:30", "01:00", True),
    ("23:30-01:30", "12:00", False),
])
def test_the_window_is_local_time_and_may_cross_midnight(
        window: str, clock: str, inside: bool) -> None:
    parsed = parse_window(window)
    assert parsed is not None
    assert parsed.holds(datetime.fromisoformat(f"2026-12-02T{clock}")) is inside


# Every module that may name the setting: config, its checks, the patch run
# and its reports, and the upgrade's carry-over. Nothing an API action, an MCP
# tool, a manifest or the deploy shell reaches.
MAY_NAME_IT = {
    "config.py", "config_values.py", "host_patching.py", "host_patching_carry.py",
    "docker_patch.py", "docker_patch_advice.py", "commands/docker_patch_cmd.py",
    "commands/upgrade_cmd.py",
    "commands/usage.py", "health_checks/docker_patching.py",
}


def test_only_the_allowed_modules_name_the_setting() -> None:
    """A positive list: a new module naming host_patching fails here until it
    is reviewed as one no project, agent or deploy-shell path can reach."""
    naming = {str(p.relative_to(SRC)) for p in SRC.rglob("*.py")
              if "host_patching" in p.read_text()}
    assert naming == MAY_NAME_IT
    # The deploy shell reaches docker-patch only as --status (root's health
    # record) and --now (root's fixed helper); neither writes the setting.
    assert shell.operator_only_reason("docker-patch", ["--status"]) is None
    assert shell.operator_only_reason("docker-patch", ["--now"]) is None
    for form in ([], ["--now", "--status"], ["--now", "x"]):
        assert shell.operator_only_reason("docker-patch", form)


def _reboot_conf(tmp_path: Path, at: str, enabled: str = "true") -> Path:
    conf = tmp_path / "20auto-upgrades"
    conf.write_text(f'APT::Periodic::Unattended-Upgrade "1";\n'
                    f'Unattended-Upgrade::Automatic-Reboot "{enabled}";\n'
                    f'Unattended-Upgrade::Automatic-Reboot-Time "{at}";\n')
    return conf


@pytest.mark.parametrize("window, at, enabled, refused", [
    ("05:00-06:00", "04:00", "true", False),
    ("03:00-05:00", "04:00", "true", True),
    ("03:00-05:00", "04:00", "false", False),
    ("23:30-04:30", "02:00", "true", True),
    ("05:00-06:00", "now", "true", False),
])
def test_a_window_holding_the_os_reboot_is_named(
        tmp_path: Path, window: str, at: str, enabled: str, refused: bool) -> None:
    from boxmunge.host_patching import reboot_problem
    problem = reboot_problem(parse_window(window), _reboot_conf(tmp_path, at, enabled))
    assert (problem is not None) is refused
    if refused:
        assert f"reboot at {at}" in problem


# --- the upgrade's carry-over of --no-auto-updates --------------------------------

def _yml(paths, text: str = "hostname: box\n") -> None:
    paths.config_file.write_text(text)


def test_a_box_without_automatic_updates_gets_docker_held(paths, tmp_path: Path) -> None:
    from boxmunge.config import load_config
    from boxmunge.host_patching import docker_patching
    from boxmunge.host_patching_carry import carry_over_no_auto_updates
    _yml(paths)
    paths.config_file.chmod(0o640)
    assert carry_over_no_auto_updates(paths, tmp_path / "absent") is True
    text = paths.config_file.read_text()
    assert "from --no-auto-updates" in text and text.startswith("hostname: box\n")
    assert docker_patching(load_config(paths, strict=True)).manual
    assert paths.config_file.stat().st_mode & 0o777 == 0o640
    # Once is enough: the block is the operator's from then on.
    assert carry_over_no_auto_updates(paths, tmp_path / "absent") is False
    assert paths.config_file.read_text() == text


def test_a_box_with_automatic_updates_keeps_the_window(paths, tmp_path: Path) -> None:
    from boxmunge.host_patching_carry import carry_over_no_auto_updates
    _yml(paths)
    conf = tmp_path / "20auto-upgrades"
    conf.write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    assert carry_over_no_auto_updates(paths, conf) is False
    assert "host_patching" not in paths.config_file.read_text()


def test_an_operators_own_block_is_left_alone(paths, tmp_path: Path) -> None:
    from boxmunge.host_patching_carry import carry_over_no_auto_updates
    _yml(paths, "hostname: box\nhost_patching:\n  docker: window\n")
    assert carry_over_no_auto_updates(paths, tmp_path / "absent") is False


def test_the_upgrade_apply_carries_it_over(paths, monkeypatch, tmp_path: Path) -> None:
    from boxmunge.commands import upgrade_cmd
    _yml(paths)
    monkeypatch.setattr("boxmunge.host_patching_carry.AUTO_UPGRADES_CONF", tmp_path / "absent")
    monkeypatch.setattr(upgrade_cmd, "apply_projects", lambda paths: (_ for _ in ()).throw(
        upgrade_cmd.UpgradeGateError("stop here")))
    with pytest.raises(upgrade_cmd.UpgradeGateError):
        upgrade_cmd._migrate_regenerate_reload(paths, 1, 3)
    assert "docker: manual" in paths.config_file.read_text()


# --- the readers refuse a link -------------------------------------------------

def test_the_readers_refuse_a_link(paths, tmp_path: Path) -> None:
    from boxmunge import docker_patch_record as rec
    from boxmunge.config import ConfigError
    from boxmunge.host_patching import reboot_time
    from boxmunge.host_patching_carry import carry_over_no_auto_updates
    target = tmp_path / "elsewhere"
    target.write_text('Unattended-Upgrade::Automatic-Reboot "true";\n')
    conf = tmp_path / "20auto-upgrades"
    conf.symlink_to(target)
    with pytest.raises(OSError):
        reboot_time(conf)
    paths.config_file.unlink(missing_ok=True)
    paths.config_file.symlink_to(target)
    with pytest.raises(ConfigError):
        carry_over_no_auto_updates(paths, tmp_path / "absent")
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    paths.docker_patch_state.symlink_to(target)
    with pytest.raises(rec.RecordError):
        rec.read_record(paths)
