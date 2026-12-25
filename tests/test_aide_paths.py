# SPDX-License-Identifier: Apache-2.0
"""The rebaseline's list of installer-written paths cannot drift from the scripts."""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import pytest

from boxmunge.aide_paths import INSTALLER_WRITES, NOT_REWRITTEN, installer_writes, runtime_state

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = [REPO / "install.sh", *sorted((REPO / "bootstrap").glob("*.sh"))]
PATH_RE = re.compile(r"(?<![\w./-])(/etc|/usr/local/bin|/var/lib/boxmunge)/[A-Za-z0-9_./*{}$-]*")
# aide-dropin.sh's rules for the access record: regexes, which name no path of their own.
AIDE_RULE = re.compile(r"/var/lib/boxmunge/\S*\$ [df] \w")


def _named_paths() -> dict[str, str]:
    """Every /etc, /usr/local/bin and /var/lib/boxmunge path a script names (comments and
    AIDE_RULE lines skipped), with ${VAR} as `*`, a trailing `/` or `}` or `.` dropped; mapped to
    the first script naming it."""
    found: dict[str, str] = {}
    for script in SCRIPTS:
        for line in script.read_text().splitlines():
            if line.lstrip().startswith("#") or AIDE_RULE.match(line):
                continue
            for match in PATH_RE.finditer(line):
                path = re.sub(r"\$\{[^}]*\}", "*", match.group(0)).rstrip("}/.")
                if path and path not in ("/etc", "/usr/local/bin", "/var/lib/boxmunge"):
                    found.setdefault(path, script.name)
    return found


def _covered(path: str) -> bool:
    return installer_writes(path) or any(fnmatch.fnmatchcase(path, known) for known in NOT_REWRITTEN)


def test_every_path_the_scripts_name_is_allowed_or_deliberately_not() -> None:
    uncovered = {p: s for p, s in _named_paths().items() if not _covered(p)}
    assert not uncovered, (
        "install.sh/bootstrap name paths that src/boxmunge/aide_paths.py neither allows "
        f"(INSTALLER_WRITES) nor excludes with a reason (NOT_REWRITTEN): {uncovered}")


def test_every_path_boxmunge_keeps_outside_its_root_is_allowed() -> None:
    """The scripts do not name what Python code writes there (the access record, the owner's keys)."""
    from boxmunge.paths import DEFAULT_ROOT, BoxPaths
    kept = {name: path for name, path in vars(BoxPaths(DEFAULT_ROOT)).items()
            if isinstance(path, Path) and not path.is_relative_to(DEFAULT_ROOT)}
    assert {"access_state", "deploy_keys"} <= set(kept), "BoxPaths no longer holds them as attributes"
    uncovered = {name: str(path) for name, path in kept.items() if not _covered(str(path))}
    assert not uncovered, f"src/boxmunge/aide_paths.py does not cover these BoxPaths: {uncovered}"


def test_nothing_excluded_is_also_allowed() -> None:
    for path in NOT_REWRITTEN:
        assert not installer_writes(path.replace("*", "x")), f"{path} is both excluded and allowed"


def test_the_list_has_no_broad_prefixes() -> None:
    for pattern in INSTALLER_WRITES:
        assert not pattern.endswith(("/*", "/")) or pattern.count("/") > 3, pattern
        assert pattern not in ("/etc/*", "/etc/systemd/*", "/usr/local/bin/*"), pattern


def test_known_cases() -> None:
    for path in ("/etc/systemd/system/boxmunge-apid.service", "/etc/systemd/system/timers.target.wants/boxmunge-x.timer",
                 "/etc/systemd/system/crowdsec.service.d/boxmunge-limits.conf", "/etc/sudoers.d/boxmunge-deploy",
                 "/etc/sysctl.d/90-boxmunge.conf", "/etc/systemd/system", "/etc/sudoers.d", "/usr/local/bin/boxmunge-server",
                 "/etc/aide/aide.conf.d/90_boxmunge", "/etc/crowdsec/parsers/s02-enrich/boxmunge-operator-allowlist.yaml",
                 "/etc/audit/audit.rules.prev"):
        assert installer_writes(path), path
    for path in ("/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/ssh",
                 "/etc/systemd/system/sshd.service", "/etc/sudoers.d/other", "/etc/audit/audit.rules", "/etc/rc2.d/S01auditd", "/usr/local/bin/evil", "/etc/crontab"):
        assert not installer_writes(path), path


def test_systemctl_enable_and_mask_links_boxmunge_makes_are_forgiven_exactly() -> None:
    """auditd.sh's `systemctl enable auditd` and harden.sh's `systemctl mask ctrl-alt-del.target`."""
    for path in ("/etc/systemd/system/multi-user.target.wants/auditd.service",
                 "/etc/systemd/system/multi-user.target.wants/audit-rules.service",
                 "/etc/systemd/system/ctrl-alt-del.target",
                 "/etc/systemd/system/multi-user.target.wants"):
        assert installer_writes(path), path
    for path in ("/etc/systemd/system/multi-user.target.wants/ssh.service",
                 "/etc/systemd/system/multi-user.target.wants/auditd.service.bak",
                 "/etc/systemd/system/getty.target.wants/auditd.service",
                 "/etc/systemd/system/reboot.target", "/etc/systemd/system/ctrl-alt-del.target.d/x.conf"):
        assert not installer_writes(path), path


# The caches AIDE stops watching, frozen here: widening the list is a deliberate edit.
CACHES_FROZEN = (
    "/home/deploy/.cache/boxmunge-build", "/home/deploy/.cache/trivy",
    "/root/.cache/boxmunge-build", "/root/.cache/trivy",
    "/home/deploy/.docker/buildx", "/home/deploy/.docker/.token_seed", "/home/deploy/.docker/.token_seed.lock",
    "/root/.docker/buildx", "/root/.docker/.token_seed", "/root/.docker/.token_seed.lock",
    "/dev/disk/by-diskseq",
)


def _rules_exclusions(tmp_path) -> list[str]:
    from tests.test_memory_tuning_static import _dropin
    result, conf, _ = _dropin(tmp_path, BOXMUNGE_AIDE_RULES_ONLY="1")
    assert result.returncode == 0, result.stderr
    return [line[1:] for line in (conf / "90_boxmunge").read_text().splitlines() if line.startswith("!")]


def test_the_rules_exclude_exactly_docker_and_the_listed_caches(tmp_path) -> None:
    from boxmunge.aide_paths import CACHES
    assert CACHES == CACHES_FROZEN
    rules = _rules_exclusions(tmp_path)
    assert rules[:2] == ["/var/lib/docker", "/var/lib/containerd"]
    regexes = [re.compile(r) for r in rules[2:]]
    for path in CACHES:   # each cache, and (for a directory) what is under it, is excluded
        under = [] if ".token_seed" in path else [f"{path}/db/trivy.db"]
        for p in (path, *under):
            assert any(rx.match(p) for rx in regexes), p
    covered = {path for path in CACHES for rx in regexes if rx.match(path)}
    assert covered == set(CACHES)
    for rx in regexes:   # and no exclusion matches anything but a listed cache or its subtree
        assert any(rx.match(c) for c in CACHES), rx.pattern


def test_the_cache_exclusions_are_not_broad(tmp_path) -> None:
    regexes = [re.compile(r) for r in _rules_exclusions(tmp_path)]
    for path in ("/root", "/root/.docker", "/root/.docker/config.json", "/root/.cache", "/root/.cache/pip",
                 "/root/.bashrc", "/root/.ssh/authorized_keys", "/home/deploy", "/home/deploy/.cache",
                 "/home/deploy/.cache/trivy-other", "/home/deploy/.cache/boxmunge-builder",
                 "/home/deploy/.docker/config.json", "/home/deploy/.docker/.token_seed.bak",
                 "/home/deploy/.ssh/authorized_keys", "/home/other/.cache/trivy",
                 "/dev/disk", "/dev/disk/by-uuid/x", "/dev/disk/by-diskseq-other"):
        assert not any(rx.match(path) for rx in regexes), path


def test_the_directory_holding_a_cache_is_forgiven_but_nothing_beside_it() -> None:
    for path in ("/home/deploy/.cache", "/root/.cache", "/root/.docker", "/home/deploy/.docker", "/dev/disk"):
        assert installer_writes(path), path
    for path in ("/root/.docker/config.json", "/root", "/home/deploy", "/home/deploy/.cache/pip", "/dev"):
        assert not installer_writes(path), path


ACCESS = "/var/lib/boxmunge/access"


def test_the_access_records_own_names_are_the_installers_and_nothing_else_there_is() -> None:
    from boxmunge.access.migration import earlier_copy
    from boxmunge.paths import BoxPaths, DEFAULT_ROOT
    box = BoxPaths(DEFAULT_ROOT)
    for path in (box.access_state, box.access_state.parent, box.access_marker, box.access_tombstones,
                 box.access_requests, earlier_copy(box), box.deploy_keys, box.deploy_keys.parent):
        assert installer_writes(str(path)), path
    for path in ("/var/lib", "/var/lib/boxmunge/other", "/var/lib/boxmunge-userns", f"{ACCESS}/other",
                 f"{ACCESS}/migrated.bak", f"{ACCESS}/requests.jsonl/x", "/etc/boxmunge/ssh/other.keys"):
        assert not installer_writes(path), path


def test_the_access_records_runtime_files_keep_their_owner_and_mode_watched(tmp_path) -> None:
    from tests.test_memory_tuning_static import _dropin
    _, conf, _ = _dropin(tmp_path, BOXMUNGE_AIDE_RULES_ONLY="1")
    rules = [line.rsplit(" ", 2) for line in (conf / "90_boxmunge").read_text().splitlines() if line.startswith(ACCESS)]
    assert [rule[1:] for rule in rules] == [["d", "VarDir"], ["f", "VarFile+ANF"]]
    def matched(path: str) -> list[str]:
        return [kind for regex, kind, _ in rules if re.match(regex, path)]
    assert matched(ACCESS) == ["d"]
    assert matched(f"{ACCESS}/access-tombstones.jsonl") == matched(f"{ACCESS}/requests.jsonl") == ["f"]
    for path in ("/var/lib/boxmunge", f"{ACCESS}/migrated", f"{ACCESS}/downgraded.yml", f"{ACCESS}/requests.jsonl.x",
                 "/etc/boxmunge/ssh/deploy.keys", "/opt/bm/config/access.yml"):
        assert matched(path) == [], path


PRIVATE_TMP = "/tmp/systemd-private-9a972d246eeb4abd8bf772524414132d-boxmunge-apid@1110576.service-gBRpLD"


# Accepted by the rebuild because a running system rewrites them; still watched every day.
@pytest.mark.parametrize("path", [
    "/run/ufw.lock", "/run/systemd/network/10-netplan-ens3.link", "/dev/char", "/var/log/audit/audit.log.1",
    "/var/log/aide/aideinit.log", "/var/lib/systemd/timers/stamp-boxmunge-health.timer", "/var/lib/aide/aide.db.new",
    "/var/cache/apparmor/ac27e0ee.0", "/var/cache/apparmor/ac27e0ee.0/boxmunge-caddy",
    "/var/lib/cloud/data/status.json", "/var/lib/cloud/instances/box/user-data.txt.i",
    f"{PRIVATE_TMP}", f"{PRIVATE_TMP}/tmp", f"/var{PRIVATE_TMP}", f"/var{PRIVATE_TMP}/tmp",
    "/var/lib/apt/daily_lock", "/var/lib/apt/periodic/update-stamp", "/var/lib/apt/periodic/unattended-upgrades-stamp",
    "/var/lib/apt/lists/deb.debian.org_debian_dists_trixie-updates_InRelease",
    "/var/lib/apt/lists/auxfiles/_etc_apt_mirrors_debian.list", "/var/cache/apt/pkgcache.bin",
    "/var/cache/apt/srcpkgcache.bin", "/var/cache/apt/archives/linux-image-amd64_6.12.122-1_amd64.deb",
    "/var/lib/unattended-upgrades/kept-back"])
def test_state_a_running_system_rewrites_is_accepted(path) -> None:
    assert runtime_state(path) and not installer_writes(path)


@pytest.mark.parametrize("path", [
    "/running", "/var/logs/x", "/var/lib", "/var/lib/systemd/timers/other", "/var/lib/aide/aide.db",
    "/var/cache/apparmor/ac27e0ee.0/docker-default", "/var/lib/cloud/scripts/per-boot/x.sh",
    "/var/lib/cloud/scripts/per-once/x.sh", "/var/lib/cloud/scripts/per-instance/x.sh",
    "/var/lib/cloud/handlers/part.py", "/var/lib/cloud/seed/nocloud/user-data",
    "/var/lib/cloud/instances/box/scripts/runcmd", "/var/lib/cloud/instances/box/user-data.txt",
    "/var/lib/cloud/instances/box/obj.pkl",
    f"{PRIVATE_TMP}/tmp/x", f"{PRIVATE_TMP}/x", "/tmp/x", "/var/tmp/x", "/tmp/systemd-private-x",
    "/var/lib/dpkg/status", "/var/lib/dpkg/info/sudo.postinst", "/var/lib/dpkg/info/sudo.md5sums", "/var/lib/apt/x",
    "/var/lib/apt/lists/auxfiles/x/y", "/var/cache/apt/archives/x.sh", "/var/cache/apt/archives/x/y.deb",
    "/etc/apt/apt.conf.d/99x", "/etc/apt/sources.list", "/etc/apt/trusted.gpg.d/x.asc",
    "/etc/passwd", "/root/.bashrc", "/var/spool/cron/crontabs/root", "/usr/bin/sudo", "/boot/vmlinuz"])
def test_nothing_that_runs_after_a_restart_is_accepted_as_runtime_state(path) -> None:
    assert not runtime_state(path)
