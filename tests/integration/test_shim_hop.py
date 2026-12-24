"""An older release's shim meets this release: refused below the upgrade
floor, and left a working shim above it.

Each case builds the real bundle (`make bundle`) and runs shim_hop.sh as root
in a throwaway container with a released old shim. The image holds this
tree's package installed in a venv, so the pre-flight the old shim runs (its
import test, `--version`, readiness and `upgrade --dry-run`) is the real one.
Readiness refuses without blocklisting; a failed import or dry run
blocklists the release. Both stop before the old shim stashes, installs the
new shim or runs install.sh.

Below the floor, that is where the release refuses, and all it can tell the
operator is what the pre-flight prints. The box must be left on its release
with its own shim, and still able to take the bridge release the refusal
names.

At the floor the hop completes. Older shims self-update by copying only the
bundle's scripts/boxmunge-upgrade into bin/, and install.sh can fail, so the
bundle's shim must be one self-contained file; the new shim, once installed,
must wait for the old shim's upgrade and honour the probation it starts. A
hop whose apply fails after the swap is rolled back by the old shim, which
must take away the units this release added and put back the ones it
retired. The floor is 0.13.2. This historical 0.12.8 shim also migrates
Docker user namespaces before the slot switch to 0.13, which the hop's box,
already remapped (as
the 0.12.8 shim's `userns-migrate` leaves one), passes through: the shim
asks the live release whether an off-site backup acknowledgement is needed
and finds nothing left to migrate.

The old shims in old_shims/ are released files. Below the floor: v0.11.12
(the previous floor and bridge release) extracted from its published release
bundle (its SHA256SUMS checked); v0.11.10 and v0.11.0, each tag's
`scripts/build-shim.py` output; v0.10.1; v0.10.0 (byte for byte the shim
every release from v0.9.2 to v0.10.0 shipped, so also that of a box on
v0.9.16); v0.9.1 (the shim of every release from v0.7.0 to v0.9.1, whose
import test reads `boxmunge.__version__`); and v0.6.3 (the same import test,
and it never runs install.sh); and v0.12.8, extracted from the published
release bundle (its SHA256SUMS checked). At the 0.13.2 floor, the hop uses
that historical v0.12.8 shim as a stand-in; it does not test 0.13.2 recovery or its project-lock wait.
The below-floor 0.12.8 case instead uses `git show v0.12.8` to extract the
complete source shim and its .d libraries, and runs its real target verb.

The bridge release here is a stand-in that ships this tree's built shim as
0.13.2 rather than the published bridge bundle. Its own pre-flight is not run, so a box
below the bridge's own floor is not refused by it here. The floor cases
mark 0.13 breaking and omit prerequisites so readiness's floor rule is
exercised independently of the bootstrap floor script.

The image has sudo, so each sudo rule a shim writes is checked by the real
visudo.
"""
from __future__ import annotations

import functools
import re
import subprocess
import tarfile
import uuid
from pathlib import Path
from typing import Iterator

import pytest

from boxmunge.upgrade_floor import BRIDGE_COMMAND, BRIDGE_RELEASE
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
BASE = "python:3.13-slim"
# The release under test: this tree, numbered as the release it becomes.
NEW = "0.14.0"
# deploy's sudo rule as this release's shim writes it (sudoers_rule).
SHIM = "/opt/boxmunge/bin/boxmunge-upgrade"
SIGNER = "/opt/boxmunge/bin/boxmunge-backup-sign"
CONSENT = "/opt/boxmunge/bin/boxmunge-consent-snapshot"
APP_KEYS = "/opt/boxmunge/bin/boxmunge-app-keys"
IDENTITY = "/opt/boxmunge/bin/boxmunge-identity"
UI = "/opt/boxmunge/bin/boxmunge-ui"
ACCESS = "/opt/boxmunge/bin/boxmunge-access"
RULE = [f"Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = {SHIM} auto, {SHIM} target *, {SHIM} repair-deps, "
        f"{SHIM} check *, {SHIM} guide *, {SHIM} clear-blocklist *, {SIGNER} check, {SIGNER} sign *, "
        f"{CONSENT} publish *, {CONSENT} remove *, {APP_KEYS} ensure *, {IDENTITY} *, "
        f"{UI} enable *, {UI} theme install *, {UI} theme remove *, "
        f"/opt/boxmunge/bin/boxmunge-docker-patch now, "
        f"{ACCESS} request *, {ACCESS} issue *, {ACCESS} revoke *",
        'Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, '
        'secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
        "deploy ALL=(root) NOPASSWD: BOXMUNGE_DEPLOY_CMDS"]
PREPARE = f"""set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends sudo >/dev/null
cp -R /bundle/boxmunge /relsrc
sed -i 's/^version = ".*"$/version = "{NEW}"/' /relsrc/pyproject.toml
python3 -m venv /relvenv
/relvenv/bin/pip -q install /relsrc
"""


def _docker(*args: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          timeout=timeout, check=False)


@pytest.fixture(scope="module")
def bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("bundle")
    tarball = out / "boxmunge.tar.gz"
    subprocess.run(["make", "-C", str(REPO), "bundle", f"BUNDLE={tarball}"],
                   check=True, capture_output=True, text=True)
    with tarfile.open(tarball) as tar:
        tar.extractall(out, filter="tar")
    return out


@pytest.fixture(scope="module")
def image(bundle: Path) -> Iterator[str]:
    """BASE plus /relvenv: this tree's bundle, pip-installed as release NEW."""
    tag = f"bmtest-shim-hop-{uuid.uuid4().hex[:10]}:prepared"
    builder = f"bmtest-shim-hop-prep-{uuid.uuid4().hex[:10]}"
    try:
        made = _docker("run", "--name", builder, "-v", f"{bundle}:/bundle:ro",
                       BASE, "bash", "-c", PREPARE, timeout=900)
        assert made.returncode == 0, made.stdout + made.stderr
        committed = _docker("commit", builder, tag)
        assert committed.returncode == 0, committed.stderr
    finally:
        _docker("rm", "-f", builder)
    yield tag
    _docker("image", "rm", "-f", tag)


@functools.cache
def _hop(bundle: Path, image: str, mode: str, old_shim: str, installed: str,
         source_shim: Path | None = None) -> dict[str, str]:
    """The facts shim_hop.sh reports, once per hop (tests only read them)."""
    runner = f"bmtest-shim-hop-{uuid.uuid4().hex[:10]}"
    extra = [] if source_shim is None else ["-v", f"{source_shim}:/oldshim:ro"]
    shim = f"/t/old_shims/{old_shim}" if source_shim is None else "/oldshim/boxmunge-upgrade"
    try:
        result = _docker("run", "--rm", "--name", runner,
                         "-v", f"{bundle}:/bundle:ro", "-v", f"{HERE}:/t:ro", *extra, image,
                         "bash", "/t/shim_hop.sh", mode, shim, installed)
    finally:
        _docker("rm", "-f", runner)
    assert result.returncode == 0, result.stdout + result.stderr
    facts = dict(re.findall(r"^([A-Z_]+)=(\S+)$", result.stdout, re.M))
    for step, rc in re.findall(r"^(HOP|BRIDGE|CLEAR) rc=(\d+)$", result.stdout, re.M):
        facts[f"{step.lower()}_rc"] = rc
    assert "hop_rc" in facts, result.stdout
    for name, rc, out in re.findall(r"^CMD (\S+) rc=(\d+) :: (.*)$", result.stdout, re.M):
        facts[f"{name}_rc"], facts[f"{name}_out"] = rc, out
    for name, rc, out in re.findall(r"^DURING (\S+) rc=(\d+) :: (.*)$", result.stdout, re.M):
        facts[f"during_{name}_rc"], facts[f"during_{name}_out"] = rc, out
    for name, text in re.findall(r"^--- (sudoers [a-z-]+)\n(.*?)(?=^--- )", result.stdout, re.M | re.S):
        facts[name.replace(" ", "_").replace("-", "_")] = text
    facts["log"] = result.stdout
    return facts


def test_bundle_ships_one_self_contained_shim(bundle: Path) -> None:
    scripts = bundle / "boxmunge" / "scripts"
    assert not (scripts / "boxmunge-upgrade.d").exists()
    assert not re.search(r"^# >>> boxmunge-upgrade\.d:", (scripts / "boxmunge-upgrade").read_text(), re.M)


@pytest.mark.parametrize(("old_shim", "installed", "stopped_at"), [
    ("boxmunge-upgrade-v0.12.8", "0.12.8", "readiness"),
    ("boxmunge-upgrade-v0.11.12", "0.11.12", "readiness"),
    ("boxmunge-upgrade-v0.11.10", "0.11.10", "readiness"),
    ("boxmunge-upgrade-v0.11.0", "0.11.0", "dry-run upgrade"),
    ("boxmunge-upgrade-v0.10.1", "0.10.1", "dry-run upgrade"),
    ("boxmunge-upgrade-v0.10.0", "0.10.0", "dry-run upgrade"),
    ("boxmunge-upgrade-v0.10.0", "0.9.16", "dry-run upgrade"),
    ("boxmunge-upgrade-v0.9.1", "0.9.1", "import test"),
    ("boxmunge-upgrade-v0.6.3", "0.6.3", "import test"),
])
def test_below_the_floor_the_release_is_refused_and_the_bridge_release_still_installs(
        bundle: Path, image: str, tagged_0128_shim: Path,
        old_shim: str, installed: str, stopped_at: str) -> None:
    source = tagged_0128_shim if installed == "0.12.8" else None
    facts = _hop(bundle, image, "floor", old_shim, installed, source)
    log = facts["log"]
    refusal = log.split("--- hop log\n")[1].split("--- bridge log\n")[0]
    # The operator is told, in the old shim's own output, by the one step of
    # that shim's pre-flight this release can fail.
    assert BRIDGE_COMMAND in refusal, log
    if stopped_at == "readiness":
        assert f"Not upgrading to {NEW}: its readiness check found what blocks it" in refusal, log
        assert f"{NEW} is not blocklisted" in refusal, log
        assert "Pre-flight FAILED" not in refusal, log
        assert "Type YES" not in refusal and "userns migrate" not in refusal, log
    else:
        assert f"sudo /opt/boxmunge/bin/boxmunge-upgrade clear-blocklist {NEW}" in refusal, log
        assert refusal.rstrip().endswith(f"Pre-flight FAILED: {stopped_at}"), log
    if stopped_at != "import test":
        assert f"boxmunge {NEW} cannot be installed over {installed}" in refusal, log
    # The box is as it was: its release live, its own shim, nothing installed
    # into the live venv, install.sh never run, no probation.
    assert facts["hop_rc"] == "1", log
    assert facts["SHIM_IS"] == (old_shim if source is None else "boxmunge-upgrade"), log
    assert facts["LIVE"] == "/opt/boxmunge/env-a" and facts["PROBATION"] == "no", log
    assert facts["INSTALL_SH_RAN"] == "no" and facts["ENV_A_PIP_CALLS"] == "0", log
    assert facts["USERNS_STEP_RAN"] == "no", log
    assert facts["USERNS_JOURNAL"] == "absent", log
    assert facts["USERNS_MARKER"] == "absent", log
    if source is not None:
        assert facts["SHIM_LIBRARIES_UNCHANGED"] == "yes", log
    assert facts["VERSION_RECORD"] == f"{installed}+abc1234", log
    # Readiness refuses without blocklisting; older shims blocklist their
    # failed pre-flight. Either way the bridge still installs with that shim.
    assert facts["BLOCKLIST"] == ("none" if stopped_at == "readiness" else NEW), log
    assert facts["bridge_rc"] == "0", log
    assert facts["BRIDGE_LIVE"] == "/opt/boxmunge/env-b" and facts["BRIDGE_PROBATION"] == "yes", log
    assert facts["BRIDGE_VERSION_RECORD"] == f"{BRIDGE_RELEASE}+abc1234", log
    assert facts["BRIDGE_SHIM_IS_THE_BRIDGE_RELEASES"] == "yes", log
    # Then the blocklist entry the refusal left is cleared as it said.
    assert facts["clear_rc"] == "0" and facts["CLEARED_BLOCKLIST"] == "none", log


# Keep the published shim fixture; only the recorded release models the new floor.
FLOOR_SHIM = ("boxmunge-upgrade-v0.12.8", BRIDGE_RELEASE)
# The units this release adds to 0.12.8's, and the ones it retires (none);
# shim_hop.sh's box starts with 0.12.8's.
ADDED = ("boxmunge-access-render.service", "boxmunge-apid-gate.service", "boxmunge-apid-gate.socket",
         "boxmunge-apid-worker.service", "boxmunge-apid-worker.socket",
         "boxmunge-apid@.service", "boxmunge-apid@.socket",
         "boxmunge-app-admin.service", "boxmunge-gate.service",
         "boxmunge-userns-commit.service", "boxmunge-userns-commit.timer")
RETIRED: tuple[str, ...] = ()


@pytest.mark.parametrize("mode", ["ok", "fail"])
@pytest.mark.parametrize(("old_shim", "installed"), [FLOOR_SHIM])
def test_old_shim_hop_leaves_a_working_shim(
        bundle: Path, image: str, old_shim: str, installed: str, mode: str) -> None:
    facts = _hop(bundle, image, mode, old_shim, installed)
    log = facts["log"]
    assert "Pre-flight FAILED" not in log, log
    assert "Dry-run complete. Nothing was written." in log, log
    # The box is already remapped: the 0.12.8 shim's userns step, run for a
    # target of 0.13 or later, has nothing to migrate.
    assert "already remapped; nothing to migrate" in log, log
    # What a missing library looks like: the source loader's refusal, or a
    # function that was never defined.
    assert "unbuilt source shim" not in log and "command not found" not in log, log
    assert facts["check-probation_rc"] == "0", log
    # 0.12.8's install made the jobs gate, deploy's; the hop leaves it so.
    assert facts["JOBS_GATE"] == "deploy:deploy:750,deploy:deploy:660", log
    # install.sh, run by the shim, leaves the previous release (the rollback
    # target) alone: nothing installed into it.
    assert facts["ENV_A_PIP_CALLS"] == "0", log
    if mode == "ok":
        assert facts["hop_rc"] == "0", log
        assert facts["SHIM_IS"] == "boxmunge-upgrade", log
        # Mid-hop, the old shim holds the upgrade lock; the new shim it
        # installed must not start a second upgrade or act on probation.
        assert facts["during_target_rc"] == "1", log
        assert "Another upgrade is in progress" in facts["during_target_out"], log
        assert facts["during_check-probation_rc"] == "0", log
        assert "the probation check waits for its next turn" in facts["during_check-probation_out"], log
        assert facts["LIVE"] == "/opt/boxmunge/env-b" and facts["PROBATION"] == "yes", log
        # The version is recorded only by the new release's apply.
        assert facts["VERSION_BEFORE_APPLY"] == f"{installed}+abc1234", log
        assert facts["VERSION_RECORD"] == f"{NEW}+abc1234", log
        # The new shim honours the probation the old one started.
        assert facts["run-next_rc"] == "0" and "is on probation" in facts["run-next_out"], log
        assert facts["target_rc"] == "1" and "is on probation" in facts["target_out"], log
        # A release below the one now live is a downgrade, refused first.
        assert facts["run_rc"] == "1" and "Refusing to downgrade" in facts["run_out"], log
        # install.sh had the new shim write deploy's rule, through visudo:
        # nothing else in it.
        after = [line for line in facts["sudoers_after_hop"].splitlines()
                 if line and not line.startswith("#")]
        assert after == RULE, log
        # The live units are this release's, and the new shim leaves them be.
        assert facts["UNITS"] == facts["UNITS_AFTER_INSTALL_SH"], log
        assert "restoring them" not in facts["check-probation_out"], log
        assert facts["UNITS_AFTER_COMMANDS"] == facts["UNITS"], log
    else:
        # install.sh failed: the upgrade stops before the swap, and the 0.12.8
        # shim puts itself back, so the next attempt runs the installed
        # release's shim, not an unproven new one.
        assert facts["hop_rc"] == "1", log
        assert facts["SHIM_IS"] == old_shim, log
        assert facts["LIVE"] == "/opt/boxmunge/env-a" and facts["PROBATION"] == "no", log
        assert facts["VERSION_RECORD"] == f"{installed}+abc1234", log
        # Upgrades still run: the next release up gets as far as the (absent) download.
        assert "Failed to download bundle" in facts["run_out"], log
        # So does a far later one: the box is remapped, so the timer has
        # no daemon migration to defer (an unremapped box's deferral is
        # tests/shim/test_userns_bridge.sh's).
        assert "Failed to download bundle" in facts["run-next_out"], log
        assert "migrates the Docker daemon" not in facts["run-next_out"], log


def test_a_failed_hop_from_the_floor_puts_the_previous_units_back(bundle: Path, image: str) -> None:
    """The apply fails after the swap: the 0.12.8 shim that started the
    upgrade rolls it back, and with it the units this release's install.sh
    put in place."""
    old_shim, installed = FLOOR_SHIM
    facts = _hop(bundle, image, "rollback", old_shim, installed)
    log = facts["log"]
    assert "apply failed (simulated)" in log and "Rollback complete" in log, log
    assert facts["hop_rc"] == "1" and facts["BLOCKLIST"] == NEW, log
    assert facts["LIVE"] == "/opt/boxmunge/env-a" and facts["PROBATION"] == "no", log
    assert facts["VERSION_RECORD"] == f"{installed}+abc1234", log
    # install.sh put this release's units in place before the swap...
    after_install = facts["UNITS_AFTER_INSTALL_SH"].split(",")
    assert set(ADDED) <= set(after_install) and not set(RETIRED) & set(after_install), log
    # ...and the rollback put back the previous release's: the added timers
    # disabled and removed, its own timers and paths (and any retired) back
    # and enabled. This rollback is run by the 0.12.8 shim, which has no
    # plugin code and leaves 0.13's sockets; rollback and heal retire them
    # (0.13 shim), so the installed 0.13 shim's heal removes them below.
    # Other additions are gone.
    old_units = set(facts["UNITS_BEFORE"].split(","))
    unknown_kinds = {u for u in ADDED if u.endswith(".socket")}
    assert set(facts["UNITS"].split(",")) == old_units | unknown_kinds, log
    assert set(facts["DISABLED"].split(",")) == {u for u in ADDED if u.endswith((".timer", ".path"))}, log
    old_watchers = {u for u in old_units if u.endswith((".timer", ".path"))}
    assert old_watchers | set(RETIRED) <= set(facts["ENABLED"].split(",")), log
    # ...which the new shim, on disk since before the swap, removes at its
    # first check-probation: the live slot's record does not have it.
    assert facts["SHIM_IS"] == "boxmunge-upgrade", log
    assert facts["check-probation_rc"] == "0", log
    assert "Removed boxmunge-apid-gate.socket: the release on slot a does not ship it" in \
        facts["check-probation_out"], log
    assert facts["UNITS_AFTER_COMMANDS"] == facts["UNITS_BEFORE"], log
    assert "boxmunge-legacy.socket" in old_units, log
    assert not set(ADDED) & set(facts["UNITS_AFTER_COMMANDS"].split(",")), log
