# SPDX-License-Identifier: Apache-2.0
"""install.sh's boxmunge-system and Caddy steps (bootstrap/system-container.sh,
and the policy around them in install.sh).

The image is rebuilt unless the running one carries the installed definition
in its label, so a failed build is retried by the next run even though the
new files are already in place, and a rebuild by hand counts. A build is
tried three times. A failed build is recorded and the rest of the install
carries on; a fresh install or an operator's re-run then stops at the end,
naming the rebuild. A current image whose container did not start is named
as that (exit 3), with a start, not a rebuild, as the fix. Caddy's `up` is
treated the same way. Run by the upgrade shim each only warns (the shim
would blocklist the release), keeps the previous container, and leaves the
installer fingerprint unrecorded so the next upgrade runs install.sh again."""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from boxmunge.paths import BoxPaths
from boxmunge.system_container import system_definition

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "system-container.sh"
INSTALL_SH = (REPO / "install.sh").read_text()


def _stub(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


class Box:
    """A boxmunge root with stub docker/id/chown/sleep on PATH. The stub
    container's image label lives in `label` (absent: no container); a build
    fails `fail_builds` times, then labels the image from .env."""

    def __init__(self, tmp: Path) -> None:
        self.tmp, self.root, self.bin = tmp, tmp / "root", tmp / "bin"
        self.bin.mkdir()
        self.log, self.label, self.fails = tmp / "docker.log", tmp / "label", tmp / "fails"
        self.fail_builds = 0
        _stub(self.bin / "id", 'echo 1000\n')
        _stub(self.bin / "chown", "exit 0\n")
        _stub(self.bin / "sleep", f'echo "sleep $1" >> {self.log}\n')
        env_file = self.root / "system" / ".env"
        _stub(self.bin / "docker",
              f'case "$1" in\n'
              f'  inspect) cat {self.label} 2>/dev/null ;;\n'
              f'  compose) echo "$*" >> {self.log}\n'
              f'    case "$*" in *--build*) ;; *) exit 0 ;; esac\n'
              f'    n=$(cat {self.fails}); if [ "$n" -gt 0 ]; then echo $((n - 1)) > {self.fails}; exit 1; fi\n'
              f'    sed -n "s/^BOXMUNGE_SYSTEM_DEFINITION=//p" {env_file} > {self.label} ;;\n'
              f'  *) exit 99 ;;\nesac\n')
        if shutil.which("sha256sum") is None:  # coreutils; macOS dev hosts lack it
            (self.bin / "sha256sum").write_text(
                f"#!{sys.executable}\nimport hashlib, sys\n"
                "print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest() + '  -')\n")
            (self.bin / "sha256sum").chmod(0o755)
        bundle = tmp / "bundle"
        (bundle / "bootstrap").mkdir(parents=True)
        shutil.copy(SCRIPT, bundle / "bootstrap" / SCRIPT.name)
        shutil.copytree(REPO / "system", bundle / "system")
        self.bundle = bundle

    def run(self) -> subprocess.CompletedProcess:
        self.fails.write_text(str(self.fail_builds))
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "BOXMUNGE_ROOT": str(self.root)}
        return subprocess.run([shutil.which("bash"), str(self.bundle / "bootstrap" / SCRIPT.name)],
                              env=env, capture_output=True, text=True)

    def calls(self, needle: str) -> int:
        return self.log.read_text().count(needle) if self.log.exists() else 0


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path)


def test_first_run_installs_the_definition_and_builds(box: Box) -> None:
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert box.calls("up -d --build") == 1
    dest = box.root / "system"
    assert (dest / "Dockerfile").read_bytes() == (REPO / "system" / "Dockerfile").read_bytes()
    definition = system_definition(BoxPaths(root=box.root))
    assert (dest / ".env").read_text() == (
        f"BOXMUNGE_UID=1000\nBOXMUNGE_GID=1000\nBOXMUNGE_CONFIG={box.root}/config\n"
        f"BOXMUNGE_PROJECTS={box.root}/projects\nBOXMUNGE_SYSTEM_DEFINITION={definition}\n")
    # The script and `health` (system_container.stale_image) agree on it.
    assert box.label.read_text().strip() == definition


def test_an_image_of_this_definition_is_started_not_rebuilt(box: Box) -> None:
    box.run()
    assert box.run().returncode == 0
    assert box.calls("up -d --build") == 1
    assert box.calls("up -d") == 2


def test_a_changed_dockerfile_rebuilds(box: Box) -> None:
    box.run()
    with (box.bundle / "system" / "Dockerfile").open("a") as f:
        f.write("# bumped\n")
    assert box.run().returncode == 0
    assert box.calls("up -d --build") == 2


def test_a_current_image_whose_container_does_not_start_exits_3(box: Box) -> None:
    """Not reported as a build failure: install.sh names the start instead."""
    box.run()
    docker = box.bin / "docker"
    docker.write_text(docker.read_text().replace("*) exit 0 ;;", "*) exit 1 ;;"))
    proc = box.run()
    assert proc.returncode == 3
    assert "did not start (its image is current)" in proc.stderr
    assert box.calls("up -d --build") == 1


def test_a_container_built_by_an_older_install_rebuilds(box: Box) -> None:
    box.label.write_text("\n")  # no label: built before this check existed
    assert box.run().returncode == 0
    assert box.calls("up -d --build") == 1


def test_a_transient_build_failure_is_retried(box: Box) -> None:
    box.fail_builds = 2
    proc = box.run()
    assert proc.returncode == 0, proc.stderr
    assert box.calls("up -d --build") == 3
    assert box.calls("sleep ") == 2


def test_a_failed_build_fails_and_the_next_run_retries_it(box: Box) -> None:
    """The previous container keeps running on its old label after a failed
    build, and the new files are already in place."""
    box.run()
    with (box.bundle / "system" / "Dockerfile").open("a") as f:
        f.write("# bumped\n")
    box.fail_builds = 3
    proc = box.run()
    assert proc.returncode != 0
    assert "failed 3 times" in proc.stderr
    box.fail_builds = 0
    assert box.run().returncode == 0
    assert box.calls("up -d --build") == 1 + 3 + 1


# --- install.sh's policy -----------------------------------------------------

def _function_body(name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", INSTALL_SH, re.M | re.S)
    assert m, f"{name} not found in install.sh"
    return m.group(0)


def _policy(tmp: Path, *, from_shim: int, script_rc: int, caddy_rc: int = 0,
            seed_rc: int = 0, grandfather_rc: int = 0, caddy_exists: bool = True,
            link_active: bool = True, check_rc: int = 0, restore_rc: int = 0, env_extra: dict | None = None, caddy_rc_after: int | None = None,
            running: str | None = None) -> subprocess.CompletedProcess:
    """Run the Caddy and boxmunge-system steps, a stand-in for the rest of
    the install, and the final check, as install.sh orders them. The Caddy
    container exists (unless not <caddy_exists>); its `up` exits <caddy_rc>.
    Slot a is live; each slot's boxmunge-server logs its call to `calls`
    beside docker's, and exits <grandfather_rc> for the grandfathering,
    <check_rc> for the site files' check, <seed_rc> for anything else.
    A second `up` exits <caddy_rc_after> (default <caddy_rc>). <running> is
    the caddy/compose.yml the box has before the run (none by default)."""
    (tmp / "bootstrap").mkdir()
    (tmp / "bootstrap" / "system-container.sh").write_text(f"exit {script_rc}\n")
    for name in ("installer-fingerprint.sh", "release-venv.sh"):
        shutil.copy(REPO / "bootstrap" / name, tmp / "bootstrap")
    (tmp / "caddy").mkdir()
    (tmp / "caddy" / "compose.yml").write_text("services: {}\n")
    (tmp / "root" / "caddy").mkdir(parents=True)
    if running is not None:
        (tmp / "root" / "caddy" / "compose.yml").write_text(running)
    calls = tmp / "calls"
    for slot in "ab":
        (tmp / "root" / f"env-{slot}" / "bin").mkdir(parents=True)
        _stub(tmp / "root" / f"env-{slot}" / "bin" / "boxmunge-server",
              f'echo "env-{slot} $*" >> {calls}\n'
              f'[ "$1" = _supply-chain-grandfather ] && exit {grandfather_rc}\n'
              f'[ "$1" = _caddy-sites-check ] && exit {check_rc}\n'
              f'[ "$1" = _caddy-ingress-restore ] && exit {restore_rc}\n'
              f'exit {seed_rc}\n')
    if link_active:
        (tmp / "root" / "env-active").symlink_to(tmp / "root" / "env-a")
    stubs = tmp / "stubs"
    stubs.mkdir()
    _stub(stubs / "chown", "exit 0\n")
    after = caddy_rc if caddy_rc_after is None else caddy_rc_after
    compose = tmp / "root" / "caddy" / "compose.yml"
    _stub(stubs / "docker", f'[ "$1" = inspect ] && exit {0 if caddy_exists else 1}\n'
                            f'echo "docker $*" >> {calls}\n'
                            f'echo "on $(head -c 40 {compose})" >> {calls}.ups\n'
                            f'[ "$(wc -l < {calls}.ups)" -gt 1 ] && exit {after}\n'
                            f'exit {caddy_rc}\n')
    fingerprint = tmp / "root" / "upgrade-root" / "installer.sha256"
    fingerprint.parent.mkdir(parents=True, mode=0o700)
    fingerprint.write_text("0" * 64 + "\n")
    script = tmp / "run.sh"
    script.write_text(
        "set -euo pipefail\n"
        f"SCRIPT_DIR={tmp}\nBOXMUNGE_ROOT={tmp / 'root'}\nFROM_UPGRADE_SHIM={from_shim}\n"
        'INCOMPLETE=""\n'
        f'SYSTEM_REBUILD="{REBUILD}"\n'
        'source "${SCRIPT_DIR}/bootstrap/release-venv.sh"\n'
        + CADDY_PREVIOUS_LINE.search(INSTALL_SH).group(0)
        + CADDY_UP_LINE.search(INSTALL_SH).group(0)
        + _function_body("note_incomplete")
        + GRANDFATHER_LINE.search(INSTALL_SH).group(0)
        + _function_body("grandfather_digests")
        + _function_body("refresh_caddy")
        + _function_body("refresh_system_container")
        + _function_body("fail_if_incomplete")
        + 'grandfather_digests\nrefresh_caddy\nrefresh_system_container\n'
        + 'echo "rest of the install"\n'
        + 'fail_if_incomplete\necho "incomplete=[${INCOMPLETE}]"\n')
    return subprocess.run([shutil.which("bash"), str(script)], capture_output=True, text=True,
                          env={"PATH": f"{stubs}:/usr/bin:/bin", **(env_extra or {})})


REBUILD = "sudo docker compose -f /opt/boxmunge/system/compose.yml up -d --build"
CADDY_UP_LINE = re.compile(r'^CADDY_UP=".*"\n', re.M)
CADDY_PREVIOUS_LINE = re.compile(r'^CADDY_PREVIOUS=".*"\n', re.M)
GRANDFATHER_LINE = re.compile(r'^GRANDFATHER=".*"\n', re.M)


def _fingerprint_kept(tmp: Path) -> bool:
    return (tmp / "root" / "upgrade-root" / "installer.sha256").exists()


def test_a_failed_build_finishes_a_fresh_install_then_fails_it(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=0, script_rc=1)
    assert proc.returncode == 1
    assert "rest of the install" in proc.stdout and "incomplete=" not in proc.stdout
    error = proc.stderr[proc.stderr.index("ERROR"):]
    assert "did not build" in error and REBUILD in error and "boxmunge doctor" in error
    # Forgotten before the exit, so the next upgrade re-runs install.sh.
    assert not _fingerprint_kept(tmp_path)


def test_a_failed_build_under_the_upgrade_shim_warns_and_is_noted(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=1)
    assert proc.returncode == 0, proc.stderr
    assert "incomplete=[  - the boxmunge-system image did not build" in proc.stdout
    assert "WARNING" in proc.stderr and REBUILD in proc.stderr and "ERROR" not in proc.stderr
    assert not _fingerprint_kept(tmp_path)


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_container_that_did_not_start_is_named_as_such(tmp_path: Path, from_shim: int) -> None:
    """system-container.sh exits 3 when the image is current but `up` failed:
    not a build failure, and the fix is a start, not a rebuild."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=3)
    assert proc.returncode == (0 if from_shim else 1)
    assert "boxmunge-system container did not start" in proc.stderr
    assert "did not build" not in proc.stderr and REBUILD not in proc.stderr
    assert "compose.yml up -d" in proc.stderr
    assert not _fingerprint_kept(tmp_path)


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_failed_caddy_start_is_noted_not_fatal_at_once(tmp_path: Path, from_shim: int) -> None:
    """Under the shim a failed `up` (a transient pull of the pinned image)
    must not fail install.sh, which would blocklist the release."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, caddy_rc=1)
    assert "rest of the install" in proc.stdout
    assert proc.returncode == (0 if from_shim else 1), proc.stderr
    assert "Caddy was not started from the new caddy/compose.yml" in proc.stderr
    assert "run install.sh again" in proc.stderr and "sudo" not in proc.stderr
    assert not _fingerprint_kept(tmp_path)


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_failed_caddy_recreate_puts_the_previous_definition_back(tmp_path: Path,
                                                                    from_shim: int) -> None:
    """A recreate that failed (a port Caddy cannot bind, the edge network
    missing) may have removed the old container: Caddy is started again on
    the compose.yml it ran before, and the step is noted so the next
    upgrade retries."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, caddy_rc=1, caddy_rc_after=0,
                   running="services: {old: {}}\n")
    assert proc.returncode == (0 if from_shim else 1), proc.stderr
    # Each docker call but inspect, with the compose.yml it saw: the new
    # definition's `up`, then the previous one's.
    ups = (tmp_path / "calls.ups").read_text().splitlines()
    assert ups == ["on services: {}", "on services: {old: {}}"]
    assert (tmp_path / "root" / "caddy" / "compose.yml").read_text() == "services: {old: {}}\n"
    assert "runs its previous definition again" in proc.stderr
    assert "compose.yml.previous" in proc.stderr
    assert not _fingerprint_kept(tmp_path)


def test_a_successful_recreate_keeps_the_new_definition(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=0, running="services: {old: {}}\n")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "root" / "caddy" / "compose.yml").read_text() == "services: {}\n"
    # Kept for the record only; the next run replaces it.
    assert (tmp_path / "root" / "caddy" / "compose.yml.previous").read_text() == (
        "services: {old: {}}\n")


def test_a_failed_rollback_too_says_to_run_install_again(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=0, caddy_rc=1,
                   running="services: {old: {}}\n")
    assert proc.returncode == 0
    assert "Caddy was not started from the new caddy/compose.yml" in proc.stderr
    assert "runs its previous definition again" not in proc.stderr
    assert "run install.sh again" in proc.stderr and "sudo" not in proc.stderr


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_successful_run_is_complete(tmp_path: Path, from_shim: int) -> None:
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0)
    assert proc.returncode == 0, proc.stderr
    assert "incomplete=[]" in proc.stdout
    assert _fingerprint_kept(tmp_path)


def test_the_install_fails_after_everything_else_and_before_the_fingerprint() -> None:
    final = INSTALL_SH.index("\nfail_if_incomplete\n")
    for step in ("\nrefresh_caddy\n", "\nrefresh_system_container\n", 'install-sudoers\n',
                 "bootstrap/systemd-units.sh", 'install-docs "${SCRIPT_DIR}/on-server"'):
        assert INSTALL_SH.index(step) < final, step
    assert final < INSTALLER_WRITE.search(INSTALL_SH).start()
    assert final < INSTALL_SH.index('installed successfully"\n')


def test_an_incomplete_run_leaves_the_installer_fingerprint_unrecorded() -> None:
    """So the upgrade shim runs install.sh, and the noted steps, again next time."""
    write = INSTALLER_WRITE.search(INSTALL_SH)
    assert write, "install.sh no longer records the installer fingerprint"
    guard = INSTALL_SH.rindex('if [[ -z "${INCOMPLETE}" ]]; then', 0, write.start())
    assert "fi\n" not in INSTALL_SH[guard:write.start()]


INSTALLER_WRITE = re.compile(r'^\s*BOXMUNGE_ROOT=\S+ bash "\$\{SCRIPT_DIR\}/bootstrap/installer-fingerprint\.sh" record ', re.M)


# --- Caddy runs its approved digest (supply_chain.caddy_digest) ---------------

@pytest.mark.parametrize(("from_shim", "slot"), [(0, "a"), (1, "b")])
def test_caddy_is_seeded_by_this_release_then_started_from_both_files(
        tmp_path: Path, from_shim: int, slot: str) -> None:
    """Under the shim env-active is still the previous release: the
    grandfathering and the seed are the standby slot's, this release's. The
    shim's `upgrade --apply` after the swap renders the overlays, so under
    it the grandfathering does not."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0)
    assert proc.returncode == 0, proc.stderr
    root = tmp_path / "root"
    assert (tmp_path / "calls").read_text().splitlines() == [
        f"env-{slot} _supply-chain-grandfather" + (" --no-render" if from_shim else ""),
        f"env-{slot} _supply-chain-caddy-seed {tmp_path}/caddy/floor/compose.yml",
        f"env-{slot} _caddy-ingress-restore",
        f"env-{slot} _caddy-sites-check",
        f"docker compose -f {root}/caddy/compose.yml -f {root}/caddy/compose.override.yml up -d",
    ]


def test_a_failed_ingress_restore_keeps_the_previous_definition_and_does_not_recreate(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=0, restore_rc=1, running="services: {previous: {}}\n")
    assert proc.returncode == 0, proc.stderr
    assert "networks could not be put back" in proc.stderr
    assert "docker compose" not in (tmp_path / "calls").read_text()
    assert (tmp_path / "root" / "caddy" / "compose.yml").read_text() == "services: {previous: {}}\n"


def test_under_the_shim_the_incomplete_steps_are_handed_to_it(tmp_path: Path) -> None:
    """The shim's last line must not claim a plain success (scripts/boxmunge-upgrade)."""
    out = tmp_path / "incomplete"
    proc = _policy(tmp_path, from_shim=1, script_rc=0, check_rc=1, env_extra={"BOXMUNGE_INCOMPLETE_FILE": str(out)})
    assert proc.returncode == 0, proc.stderr
    assert "Caddy was not recreated from the new caddy/compose.yml" in out.read_text()


def test_a_failed_ingress_restore_with_no_previous_definition_says_so(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=0, restore_rc=1)
    assert "no previous one existed to keep" in proc.stderr
    assert "previous definition is kept" not in proc.stderr


def test_the_shim_ends_an_incomplete_install_with_a_warning_not_plain_success() -> None:
    shim = (REPO / "scripts" / "boxmunge-upgrade").read_text()
    end = shim[shim.index('if [[ -n "$SYSTEM_INCOMPLETE" ]]'):]
    assert end.index("did not complete") < end.index("complete, probation started") < end.index("exit 0")
    assert "send_notification" in end[:end.index("else")]   # alerted, not only logged


def test_a_site_file_naming_a_reserved_host_leaves_caddy_running_unrecreated(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=1, script_rc=0, check_rc=1)
    assert proc.returncode == 0, proc.stderr
    assert "Caddy was not recreated from the new caddy/compose.yml" in proc.stderr
    assert "docker compose" not in (tmp_path / "calls").read_text()


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_failed_seed_fails_the_install_before_caddy_starts(tmp_path: Path, from_shim: int) -> None:
    """Started without its override, Caddy would run whatever its tag names now."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, seed_rc=1)
    assert proc.returncode != 0
    assert "rest of the install" not in proc.stdout
    assert "Caddy was not seeded; it keeps running its current image" in proc.stderr
    assert "docker compose" not in (tmp_path / "calls").read_text()


def test_an_unknown_live_slot_fails_before_the_seed(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "env-active").symlink_to(tmp_path / "elsewhere")
    proc = _policy(tmp_path, from_shim=1, script_rc=0, link_active=False)
    assert proc.returncode != 0
    assert "not env-a or env-b" in proc.stderr
    assert "Caddy was not seeded; it keeps running its current image" in proc.stderr
    assert not (tmp_path / "calls").exists()


def test_with_no_caddy_container_the_override_is_still_written(tmp_path: Path) -> None:
    proc = _policy(tmp_path, from_shim=0, script_rc=0, caddy_exists=False)
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "calls").read_text().splitlines() == [
        "env-a _supply-chain-grandfather",
        f"env-a _supply-chain-caddy-seed {tmp_path}/caddy/floor/compose.yml",
        "env-a _caddy-ingress-restore"]


def test_caddy_is_refreshed_once_the_package_is_installed() -> None:
    """The seed is this release's code: on a re-run by hand env-active has it
    only after the pip install. CrowdSec is checked after the restart."""
    pip = INSTALL_SH.index('--no-build-isolation "${SCRIPT_DIR}"')
    refresh = INSTALL_SH.index("\nrefresh_caddy\n")
    crowdsec = INSTALL_SH.index('bootstrap/crowdsec-acquis.sh"')
    assert pip < refresh < crowdsec


# --- Grandfather before the Caddy seed (supply_chain.grandfather) -------------

def test_grandfathering_runs_after_the_package_install_and_before_the_caddy_seed() -> None:
    """The release gate: the seed then finds Caddy's running digest approved
    and keeps it, instead of moving an upgraded box's Caddy to the floor."""
    pip = INSTALL_SH.index('--no-build-isolation "${SCRIPT_DIR}"')
    calls = INSTALL_SH.index("\ngrandfather_digests\nrefresh_caddy\n")
    assert pip < calls
    assert INSTALL_SH.count("\ngrandfather_digests\n") == 1
    # Before anything that restarts a service.
    for later in ('bootstrap/crowdsec-acquis.sh"', "bootstrap/systemd-units.sh",
                  "\nfail_if_incomplete\n"):
        assert calls < INSTALL_SH.index(later), later


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_failed_grandfathering_is_noted_and_caddy_still_starts(
        tmp_path: Path, from_shim: int) -> None:
    """Never fatal at once (the shim would blocklist the release), never a
    stopped Caddy: the seed and the start still run; tonight's
    container-update identifies what was not recorded."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, grandfather_rc=1)
    assert "rest of the install" in proc.stdout
    assert proc.returncode == (0 if from_shim else 1), proc.stderr
    assert "could not record all running images as your approved baseline" in proc.stderr
    assert "sudo boxmunge-server _supply-chain-grandfather" in proc.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert [c.split(" ", 2)[1] for c in calls[:2]] == [
        "_supply-chain-grandfather", "_supply-chain-caddy-seed"]
    assert calls[2].split(" ", 2)[1] == "_caddy-ingress-restore"
    assert calls[3].split(" ", 2)[1] == "_caddy-sites-check"
    assert calls[4].startswith("docker compose ")
    assert not _fingerprint_kept(tmp_path)


def test_under_the_shim_the_overlays_are_regenerated_after_the_install() -> None:
    """Why install.sh passes --no-render under the shim: the shim runs
    install.sh (system_upgrade) before the swap and `upgrade --apply`, which
    regenerates every overlay from the ledger, after it."""
    shim = (REPO / "scripts" / "boxmunge-upgrade").read_text()
    system = shim.index('system_upgrade "$tmp_download/boxmunge"')
    swap = shim.index('swap_to "$standby"', system)
    assert system < swap < shim.index("upgrade --apply", swap)


@pytest.mark.parametrize("from_shim", [0, 1])
def test_an_unconfirmed_caddy_digest_is_noted_and_caddy_starts(tmp_path: Path,
                                                                from_shim: int) -> None:
    """Exit 3: Docker Hub did not confirm Caddy's digest (containerd store),
    so the seed approves the floor; the install says so and carries on."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, grandfather_rc=3)
    assert "rest of the install" in proc.stdout
    assert proc.returncode == (0 if from_shim else 1), proc.stderr
    assert "Docker Hub did not confirm the digest Caddy runs" in proc.stderr
    assert "release floor" in proc.stderr
    assert "not all recorded" not in proc.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert calls[1].split(" ", 2)[1] == "_supply-chain-caddy-seed"
    assert calls[2].split(" ", 2)[1] == "_caddy-ingress-restore"
    assert calls[3].split(" ", 2)[1] == "_caddy-sites-check"
    assert calls[4].startswith("docker compose ")


@pytest.mark.parametrize("from_shim", [0, 1])
def test_a_busy_project_is_noted_gently_and_the_install_carries_on(tmp_path: Path,
                                                                    from_shim: int) -> None:
    """Exit 4: a project stayed busy; the step is incomplete (the fingerprint
    is not kept, so the next run retries) but it is no failure."""
    proc = _policy(tmp_path, from_shim=from_shim, script_rc=0, grandfather_rc=4)
    assert "rest of the install" in proc.stdout
    assert proc.returncode == (0 if from_shim else 1), proc.stderr
    assert "a busy project's running images are not yet recorded" in proc.stderr
    assert "not all recorded" not in proc.stderr
    assert "could not record all running images" not in proc.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert calls[1].split(" ", 2)[1] == "_supply-chain-caddy-seed"
    assert calls[2].split(" ", 2)[1] == "_caddy-ingress-restore"
    assert calls[3].split(" ", 2)[1] == "_caddy-sites-check"
    assert calls[4].startswith("docker compose ")
    assert not _fingerprint_kept(tmp_path)
