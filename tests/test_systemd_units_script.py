# SPDX-License-Identifier: Apache-2.0
"""Manual installs restart changed triggers. During an upgrade, every active
timer is re-armed after reload; new inactive triggers wait until apply."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "systemd-units.sh"
TIMERS = sorted(p.name for p in (REPO / "systemd").glob("*.timer"))
PATHS = sorted(p.name for p in (REPO / "systemd").glob("*.path"))
IDENTITY_TIMERS = ["boxmunge-identity-journal.timer", "boxmunge-identity-probe.timer"]
ENABLED = sorted(t for t in TIMERS + PATHS if t not in IDENTITY_TIMERS)
IDENTITY_OFF = "disable --now " + " ".join(IDENTITY_TIMERS)
# The setup helper's socket: on every box, started even under the shim (it runs nothing unasked).
SETUPD = "enable --now boxmunge-setupd.socket"


def _run(tmp_path: Path, bundle: Path, **env: str) -> list[str]:
    """The systemctl calls, less the closing identity-timer call (see the identity tests)."""
    calls = _run_full(tmp_path, bundle, **env)
    assert "identity" in calls[-1]
    return calls[:-1]


def _run_full(tmp_path: Path, bundle: Path, **env: str) -> list[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "systemctl.log"
    stub = bin_dir / "systemctl"
    stub.write_text('#!/usr/bin/env bash\n'
                    'if [[ "$1" == is-active ]]; then\n'
                    '  case " ${ACTIVE_TIMERS:-} " in *" ${*: -1} "*) exit 0 ;; *) exit 3 ;; esac\n'
                    'fi\n'
                    'if [[ "$1" == is-enabled ]]; then [[ "${IDP_ENABLED:-0}" == 1 ]]; exit; fi\n'
                    f'echo "$*" >> "{log}"\n'
                    'if [[ "$1" == restart && "${FAIL_TIMER_RESTART:-0}" == 1 ]]; then exit 1; fi\n')
    stub.chmod(0o755)
    log.write_text("")
    dest = tmp_path / "etc-systemd"
    dest.mkdir(exist_ok=True)
    if env.get("FROM_UPGRADE_SHIM") == "1" and "BOXMUNGE_ROOT" not in env:
        # As the shim runs it: env-a live, this release in env-b.
        for slot in ("env-a", "env-b"):
            (tmp_path / slot).mkdir(exist_ok=True)
        if not (tmp_path / "env-active").is_symlink():
            (tmp_path / "env-active").symlink_to(tmp_path / "env-a")
        env["BOXMUNGE_ROOT"] = str(tmp_path)
    subprocess.run(["bash", str(SCRIPT), str(bundle)], check=True, capture_output=True,
                   env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}",
                        "BOXMUNGE_SYSTEMD_DIR": str(dest),
                        "BOXMUNGE_ROOT_HOME": str(tmp_path / "root-home"), **env})
    return log.read_text().splitlines()


def _bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "bundle"
    (bundle / "systemd").mkdir(parents=True)
    for unit in (REPO / "systemd").iterdir():
        (bundle / "systemd" / unit.name).write_bytes(unit.read_bytes())
    return bundle


def test_installs_every_unit_and_enables_every_timer(tmp_path) -> None:
    calls = _run(tmp_path, _bundle(tmp_path))
    installed = sorted(p.name for p in (tmp_path / "etc-systemd").iterdir())
    assert installed == sorted(p.name for p in (REPO / "systemd").iterdir())
    assert calls[:2] == ["daemon-reload", "enable --now " + " ".join(ENABLED)]
    assert calls[-1] == SETUPD


def test_installs_the_path_unit_and_enables_it(tmp_path) -> None:
    """The path unit is the job runner's start, at boot and on every queued
    job; its service has no [Install] and is never enabled itself."""
    calls = _run(tmp_path, _bundle(tmp_path))
    dest = tmp_path / "etc-systemd"
    assert PATHS == ["boxmunge-jobs.path", "boxmunge-plugin-runner.path"]
    assert (dest / "boxmunge-jobs.path").is_file() and (dest / "boxmunge-jobs.service").is_file()
    enabled = calls[1].split()
    assert "boxmunge-jobs.path" in enabled and "boxmunge-jobs.service" not in enabled
    assert "boxmunge-plugin-runner.path" in enabled and "boxmunge-plugin-runner.service" not in enabled


def test_a_changed_path_unit_is_restarted_so_its_watch_applies(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle)
    changed = bundle / "systemd" / "boxmunge-jobs.path"
    changed.write_text(changed.read_text() + "# changed\n")
    assert _run(tmp_path, bundle)[-3:] == [
        "restart boxmunge-jobs.path", "start --no-block boxmunge-health.service", SETUPD]


def test_units_record_includes_path_units(tmp_path) -> None:
    """A rollback to the slot installs its path units again, and removes any
    its record lacks, so the record holds them, as the live set and as the
    bundle's."""
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    for name in ("boxmunge-health.timer", "boxmunge-jobs.path", "boxmunge-jobs.service"):
        (dest / name).write_text(f"old {name}\n")
    record = tmp_path / "env-a" / "boxmunge-systemd"
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert sorted(p.name for p in record.iterdir()) == [
        "boxmunge-health.timer", "boxmunge-jobs.path", "boxmunge-jobs.service"]
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="0")
    assert (record / "boxmunge-jobs.path").read_text() == (
        REPO / "systemd" / "boxmunge-jobs.path").read_text()


def test_an_unchanged_timer_is_not_restarted(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle)
    assert not [c for c in _run(tmp_path, bundle) if c.startswith("restart")]


def test_a_changed_timer_is_restarted_so_its_schedule_applies(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle)
    changed = bundle / "systemd" / "boxmunge-backup.timer"
    changed.write_text(changed.read_text().replace("OnCalendar=", "OnCalendar=*-*-* 05:00\n#"))
    calls = _run(tmp_path, bundle)
    assert calls[-3:] == ["restart boxmunge-backup.timer",
                          "start --no-block boxmunge-health.service", SETUPD]


def test_upgrade_rearms_every_active_timer_immediately_after_reload(tmp_path):
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle)
    installed = tmp_path / "etc-systemd" / "boxmunge-health.timer"
    installed.write_text(installed.read_text().replace("OnActiveSec=2min\n", ""))
    active = "boxmunge-backup.timer boxmunge-health.timer"
    calls = _run(tmp_path, bundle, FROM_UPGRADE_SHIM="1", ACTIVE_TIMERS=active)
    assert "OnActiveSec=2min" in installed.read_text()
    assert calls[0] == "daemon-reload"
    # Backup's unit is unchanged: reload still requires re-arming it. New
    # inactive timers remain deferred, so they cannot run on the old code.
    assert calls == ["daemon-reload", "restart " + active, "enable " + " ".join(ENABLED), SETUPD]
    assert not any(c.startswith("start ") for c in calls)


def test_installer_and_shim_share_the_timer_rearm_helper() -> None:
    import re
    shim = (REPO / "scripts" / "boxmunge-upgrade.d" / "units.sh").read_text()
    pattern = r"^rearm_active_timers\(\) \{.*?^\}"
    assert re.search(pattern, SCRIPT.read_text(), re.M | re.S)[0] == re.search(
        pattern, shim, re.M | re.S)[0]


def test_failed_timer_rearm_stops_the_installer_before_it_can_return_to_swap(tmp_path):
    with pytest.raises(subprocess.CalledProcessError):
        _run(tmp_path, _bundle(tmp_path), FROM_UPGRADE_SHIM="1",
             ACTIVE_TIMERS="boxmunge-health.timer", FAIL_TIMER_RESTART="1")
    assert (tmp_path / "systemctl.log").read_text().splitlines() == [
        "daemon-reload", "restart boxmunge-health.timer"]


def test_install_sh_installs_the_units_through_it() -> None:
    text = (REPO / "install.sh").read_text()
    assert 'bash "${SCRIPT_DIR}/bootstrap/systemd-units.sh" "${SCRIPT_DIR}"' in text
    assert 'BOXMUNGE_SLOT_UNITS="${BOXMUNGE_ROOT}/env-active/boxmunge-systemd"' in text
    assert "enable --now" not in text


def test_old_timers_removed_on_upgrade(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    old = ("boxmunge-cve-scan.timer", "boxmunge-container-update.timer")
    for name in old:
        (dest / name).write_text("[Timer]\n")
    calls = _run(tmp_path, bundle)
    for name in old:
        assert f"disable --now {name}" in calls
        assert not (dest / name).exists()
    assert calls.index("disable --now " + old[0]) < calls.index("daemon-reload")


def test_cleanup_is_a_noop_when_the_old_timers_are_gone(tmp_path) -> None:
    calls = _run(tmp_path, _bundle(tmp_path))
    assert not [c for c in calls if c.startswith("disable")]


def test_an_upgrade_records_the_units_the_live_slot_ran_before_replacing_them(tmp_path) -> None:
    """The previous release's units, the timers this release retires among
    them, are what a rollback to the live slot installs again."""
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    for name in ("boxmunge-cve-scan.timer", "boxmunge-health.timer", "boxmunge-health.service",
                 "other.service"):
        (dest / name).write_text(f"old {name}\n")
    record = tmp_path / "env-a" / "boxmunge-systemd"
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert sorted(p.name for p in record.iterdir()) == [
        "boxmunge-cve-scan.timer", "boxmunge-health.service", "boxmunge-health.timer"]
    assert (record / "boxmunge-health.timer").read_text() == "old boxmunge-health.timer\n"
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert (record / "boxmunge-cve-scan.timer").exists()   # a record is kept as it is


def test_an_install_by_hand_records_the_bundles_units(tmp_path) -> None:
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    (dest / "boxmunge-stale.timer").write_text("stale\n")
    record = tmp_path / "env-a" / "boxmunge-systemd"
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert (record / "boxmunge-stale.timer").exists()
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="0")
    assert sorted(p.name for p in record.iterdir()) == sorted(
        p.name for p in (REPO / "systemd").iterdir())
    # Swapped in by rename: one versioned directory left, the record links to it.
    assert record.is_symlink()
    assert [p.name for p in record.parent.iterdir() if p.name != "boxmunge-systemd"] == [
        str(record.readlink())]


def test_a_record_cut_short_leaves_the_previous_one(tmp_path) -> None:
    """The copy fails part-way (cp dies): the record still names the old set."""
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    (dest / "boxmunge-health.timer").write_text("old\n")
    record = tmp_path / "env-a" / "boxmunge-systemd"
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    bin_dir = tmp_path / "bin"
    (bin_dir / "cp").write_text("#!/usr/bin/env bash\nexit 1\n")
    (bin_dir / "cp").chmod(0o755)
    with pytest.raises(subprocess.CalledProcessError):
        _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="0")
    assert [p.name for p in record.iterdir()] == ["boxmunge-health.timer"]
    assert (record / "boxmunge-health.timer").read_text() == "old\n"


def test_under_the_shim_the_standby_slot_records_this_bundles_units(tmp_path) -> None:
    """The record an older shim wrote for the standby lacks the path unit
    (0.11.11's copies only .service and .timer units): it is written again
    from this bundle, so the 0.12 heal does not remove the job runner's
    trigger. The live slot's record is still the units it ran."""
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    (dest / "boxmunge-health.timer").write_text("old boxmunge-health.timer\n")
    stale = tmp_path / "env-b" / "boxmunge-systemd"
    (tmp_path / "env-b" / ".boxmunge-systemd.OLD").mkdir(parents=True)  # the shim's scheme
    stale.symlink_to(".boxmunge-systemd.OLD")
    (stale / "boxmunge-health.timer").write_text("partial\n")
    live = tmp_path / "env-a" / "boxmunge-systemd"
    _run(tmp_path, _bundle(tmp_path), BOXMUNGE_SLOT_UNITS=str(tmp_path / "env-active" /
                                                             "boxmunge-systemd"),
         FROM_UPGRADE_SHIM="1")
    assert sorted(p.name for p in stale.iterdir()) == sorted(
        p.name for p in (REPO / "systemd").iterdir())
    assert "boxmunge-jobs.path" in [p.name for p in stale.iterdir()]
    assert [p.name for p in live.iterdir()] == ["boxmunge-health.timer"]
    assert (live / "boxmunge-health.timer").read_text() == "old boxmunge-health.timer\n"
    assert not (tmp_path / "env-b" / ".boxmunge-systemd.OLD").exists()  # replaced whole


@pytest.mark.parametrize("active", ["env-c", None])
def test_under_the_shim_an_unknown_live_slot_fails_loudly(tmp_path, active) -> None:
    (tmp_path / "env-a").mkdir()
    if active:
        (tmp_path / "env-active").symlink_to(tmp_path / active)
    with pytest.raises(subprocess.CalledProcessError) as raised:
        _run(tmp_path, _bundle(tmp_path), BOXMUNGE_ROOT=str(tmp_path),
             BOXMUNGE_SLOT_UNITS=str(tmp_path / "env-a" / "boxmunge-systemd"),
             FROM_UPGRADE_SHIM="1")
    assert b"not env-a or env-b" in raised.value.stderr


def test_under_the_shim_inactive_triggers_are_enabled_and_never_started(tmp_path) -> None:
    """Run by the upgrade shim, before the swap: a new Persistent= timer
    started here fires at once on the previous release's code. `upgrade
    --apply` restarts them all, last, on this release's."""
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle)
    changed = bundle / "systemd" / "boxmunge-backup.timer"
    changed.write_text(changed.read_text().replace("OnCalendar=", "OnCalendar=*-*-* 05:00\n#"))
    calls = _run(tmp_path, bundle, FROM_UPGRADE_SHIM="1")
    assert calls == ["daemon-reload", "enable " + " ".join(ENABLED), SETUPD]
    assert (tmp_path / "etc-systemd" / "boxmunge-backup.timer").read_text() == changed.read_text()


def test_the_units_started_are_those_the_apply_restarts() -> None:
    """bootstrap/systemd-units.sh's STARTED_UNITS, which `upgrade --apply`
    restarts as SystemdTimers.restart_enabled: one list, kept in step."""
    from boxmunge.health_checks.hardening import BOXMUNGE_TIMERS, JOBS_PATH_UNIT
    text = SCRIPT.read_text()
    block = text[text.index("STARTED_UNITS=(\n"):]
    started = block[len("STARTED_UNITS=(\n"):block.index("\n)\n")].split()
    assert sorted(started) == sorted([*BOXMUNGE_TIMERS, JOBS_PATH_UNIT, "boxmunge-plugin-runner.path"]) == ENABLED


@pytest.mark.parametrize("record_path", [False, True], ids=["floor", "0.12"])
def test_completes_an_older_shims_record_before_replacing_live_units(tmp_path, record_path) -> None:
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    record = tmp_path / "env-a" / "boxmunge-systemd"
    # Released shims atomically publish a link to a versioned directory.
    generation = record.parent / ".boxmunge-systemd.OLD"
    generation.mkdir(parents=True)
    record.symlink_to(generation.name)
    for name in ("boxmunge-health.timer", "boxmunge-health.service"):
        (dest / name).write_text("old " + name)
        (record / name).write_text("old " + name)
    for name in ("boxmunge-legacy.socket", "boxmunge-legacy.path"):
        (dest / name).write_text("old " + name)
    if record_path:  # 0.12 records paths but still does not know sockets.
        (record / "boxmunge-legacy.path").write_bytes((dest / "boxmunge-legacy.path").read_bytes())
    before = {p.name: p.read_bytes() for p in dest.iterdir()}
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert {p.name: p.read_bytes() for p in record.iterdir()} == before
    # A repeated installer must not record the new release's files as old.
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert {p.name: p.read_bytes() for p in record.iterdir()} == before


def test_partial_install_does_not_pollute_a_legacy_record_on_retry(tmp_path) -> None:
    dest = tmp_path / "etc-systemd"
    dest.mkdir()
    record = tmp_path / "env-a" / "boxmunge-systemd"
    # Released shims atomically publish a link to a versioned directory.
    generation = record.parent / ".boxmunge-systemd.OLD"
    generation.mkdir(parents=True)
    record.symlink_to(generation.name)
    for name in ("boxmunge-health.timer", "boxmunge-health.service"):
        (dest / name).write_text("old " + name)
        (record / name).write_text("old " + name)
    before = {p.name: p.read_bytes() for p in record.iterdir()}
    bundle = _bundle(tmp_path)
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert {p.name: p.read_bytes() for p in record.iterdir()} == before
    # Legacy snapshot has no paths/sockets, but now the live files are new.
    _run(tmp_path, bundle, BOXMUNGE_SLOT_UNITS=str(record), FROM_UPGRADE_SHIM="1")
    assert {p.name: p.read_bytes() for p in record.iterdir()} == before


def test_install_creates_the_plugin_runner_writable_root_dirs(tmp_path):
    """The runner's ReadWritePaths need both dirs to exist; an existing one keeps its mode."""
    home = tmp_path / "root-home"
    (home / ".docker").mkdir(parents=True)
    (home / ".docker").chmod(0o755)
    _run(tmp_path, _bundle(tmp_path))
    assert (home / ".cache" / "trivy").is_dir()
    assert ((home / ".cache" / "trivy").stat().st_mode & 0o777) == 0o700
    assert ((home / ".cache").stat().st_mode & 0o777) == 0o700
    assert ((home / ".docker").stat().st_mode & 0o777) == 0o755


def test_a_box_without_identity_has_its_identity_timers_disabled(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    calls = _run_full(tmp_path, bundle)
    assert calls[-1] == IDENTITY_OFF
    assert not any(t in " ".join(calls[:-1]) for t in IDENTITY_TIMERS)
    # A changed identity timer is not restarted: a restart would start a disabled timer.
    changed = bundle / "systemd" / IDENTITY_TIMERS[0]
    changed.write_text(changed.read_text() + "# changed\n")
    assert not [c for c in _run_full(tmp_path, bundle) if c.startswith("restart")]
    assert _run_full(tmp_path, bundle, FROM_UPGRADE_SHIM="1")[-1] == IDENTITY_OFF


def test_a_box_using_identity_keeps_its_identity_timers(tmp_path) -> None:
    bundle = _bundle(tmp_path)
    assert _run_full(tmp_path, bundle, IDP_ENABLED="1")[-1] == "enable --now " + " ".join(IDENTITY_TIMERS)
    changed = bundle / "systemd" / IDENTITY_TIMERS[0]
    changed.write_text(changed.read_text() + "# changed\n")
    calls = _run_full(tmp_path, bundle, IDP_ENABLED="1")
    assert f"restart {IDENTITY_TIMERS[0]}" in calls
    assert not any(c.startswith("disable") for c in calls)
    assert _run_full(tmp_path, bundle, IDP_ENABLED="1", FROM_UPGRADE_SHIM="1")[-1] == (
        "enable " + " ".join(IDENTITY_TIMERS))


def _left_link(tmp_path: Path) -> Path:
    """What a rollback to a release without the identity service leaves: the link, no unit."""
    dest = tmp_path / "etc-systemd"
    wants = dest / "multi-user.target.wants"
    wants.mkdir(parents=True)
    (wants / "boxmunge-idp.service").symlink_to(dest / "boxmunge-idp.service")
    return dest


def test_coming_back_from_a_release_without_identity_enables_its_timers(tmp_path) -> None:
    _left_link(tmp_path)
    calls = _run_full(tmp_path, _bundle(tmp_path), FROM_UPGRADE_SHIM="1")
    assert calls[-1] == "enable " + " ".join(IDENTITY_TIMERS)


def test_a_link_beside_its_unit_goes_by_systemctl(tmp_path) -> None:
    dest = _left_link(tmp_path)
    (dest / "boxmunge-idp.service").write_text("[Unit]\n")
    assert _run_full(tmp_path, _bundle(tmp_path), FROM_UPGRADE_SHIM="1")[-1] == IDENTITY_OFF


@pytest.mark.parametrize("enabled,link,ran", [
    ("1", False, ["boxmunge.identity.service prepare", "boxmunge.commands.identity_ensure probe"]),
    ("0", True, ["boxmunge.identity.service prepare"]),  # sign-in is still down: no probe yet
    ("0", False, []),
], ids=["in use", "coming back", "not used"])
def test_the_installer_prepares_the_image_wherever_identity_is_in_use(tmp_path, enabled, link, ran) -> None:
    if link:
        _left_link(tmp_path)
    text = (REPO / "install.sh").read_text()
    start = text.index('source "${SCRIPT_DIR}/bootstrap/identity-in-use.sh"')
    step = text[start:text.index("\nidentity_install\n", start) + len("\nidentity_install\n")]
    python = tmp_path / "root/env-active/bin/python"
    python.parent.mkdir(parents=True)
    log = tmp_path / "ran.log"
    python.write_text(f'#!/bin/sh\necho "$3 $4" >> "{log}"\n')
    python.chmod(0o755)
    script = (f'set -euo pipefail\nSCRIPT_DIR="{REPO}"; BOXMUNGE_ROOT="{tmp_path}/root"; FROM_UPGRADE_SHIM=0\n'
              f'source "{REPO}/bootstrap/release-venv.sh"\n'
              f'systemctl() {{ [[ {enabled} == 1 ]]; }}\nnote_incomplete() {{ echo "$*"; }}\n{step}')
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                         env={**os.environ, "BOXMUNGE_SYSTEMD_DIR": str(tmp_path / "etc-systemd")})
    assert res.returncode == 0, res.stderr
    assert (log.read_text().splitlines() if log.exists() else []) == ran


def test_a_rollback_leaves_services_their_enablement_links() -> None:
    """The installer of the next upgrade goes by the link (bootstrap/identity-in-use.sh)."""
    text = (REPO / "scripts/boxmunge-upgrade.d/units.sh").read_text()
    retire = text[text.index("retire_unshipped_units() {"):]
    services = retire[retire.index('[[ "$name" == *.service ]] || continue'):retire.index('rm -f "$unit"')]
    assert "disable" not in services and "multi-user.target.wants" not in retire[:retire.index("\n}\n")]
