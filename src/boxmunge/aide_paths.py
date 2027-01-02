# SPDX-License-Identifier: Apache-2.0
"""The host paths boxmunge's installer writes, for the AIDE rebaseline.

The rebaseline (aide_rebaseline) rebuilds AIDE's database only when every
difference AIDE reports is one boxmunge's own install or upgrade could have
made. A change anywhere else (passwd, shadow, sshd_config, sudoers itself,
anything outside this list) refuses the rebuild, since rebuilding would bless it.

INSTALLER_WRITES is derived from install.sh and bootstrap/*.sh; `*` matches
within one path segment (in NOT_REWRITTEN, anything). tests/test_aide_paths.py reads those scripts and fails
when one names an /etc, /usr/local/bin or /var/lib/boxmunge path that is neither covered
here nor in NOT_REWRITTEN, and checks every path of BoxPaths outside boxmunge's root too
(Python writes those), so the list cannot drift. No broad /etc prefixes: a directory is
allowed only as the parent of an allowed file (its mtime changes with it).
"""
from __future__ import annotations

import posixpath
import re

INSTALLER_WRITES: tuple[str, ...] = (
    # systemd: units, drop-ins (*.d) and enable links (*.wants), all boxmunge-named
    "/etc/systemd/system/boxmunge-*",
    "/etc/systemd/system/*.d/boxmunge-*",
    "/etc/systemd/system/*.wants/boxmunge-*",
    # bootstrap/auditd.sh's `systemctl enable auditd` and harden.sh's `systemctl mask`
    "/etc/systemd/system/multi-user.target.wants/auditd.service",
    "/etc/systemd/system/multi-user.target.wants/audit-rules.service",
    "/etc/systemd/system/ctrl-alt-del.target",
    "/etc/systemd/journald.conf.d/50-boxmunge-*",
    "/etc/tmpfiles.d/boxmunge-*",
    "/etc/sudoers.d/boxmunge*",
    "/etc/sysctl.d/*boxmunge*",
    "/etc/modprobe.d/boxmunge-*",
    "/etc/audit/rules.d/boxmunge*",
    "/etc/audit/audit.rules.prev",  # augenrules --load keeps the last rules here (audit.rules itself: aide_audit)
    "/etc/apparmor.d/boxmunge-*",
    "/etc/profile.d/boxmunge.sh",
    "/etc/cron.daily/boxmunge-*",
    "/etc/ssh/sshd_config.d/*boxmunge*",
    "/etc/boxmunge",
    "/etc/boxmunge/ssh/deploy.keys",
    # the access record (paths.access_state), by name; not the copies a repair keeps
    "/var/lib/boxmunge/access",
    "/var/lib/boxmunge/access/migrated",
    "/var/lib/boxmunge/access/access-tombstones.jsonl",
    "/var/lib/boxmunge/access/requests.jsonl",
    "/var/lib/boxmunge/access/downgraded.yml",  # what a rollback to 0.14.0 put aside
    "/etc/fail2ban/jail.local",
    "/etc/fail2ban/jail.d/boxmunge-*",
    "/etc/fail2ban/jail.d/zz-boxmunge-trusted.local",
    "/etc/aide/aide.conf.d/90_boxmunge*",
    # CrowdSec: boxmunge's own files, the hub items it installs or removes, and what it edits
    "/etc/crowdsec/acquis.yaml",
    "/etc/crowdsec/acquis.d/boxmunge-*",
    "/etc/crowdsec/profiles.yaml",
    "/etc/crowdsec/online_api_credentials.yaml",
    "/etc/crowdsec/scenarios/http-generic-bf.yaml",
    "/etc/crowdsec/parsers/*/boxmunge-*",
    "/etc/crowdsec/parsers/s01-boxmunge/*",
    "/etc/crowdsec/parsers/*/caddy-logs.yaml",
    "/etc/crowdsec/parsers/*/apache2-logs.yaml",
    "/etc/crowdsec/parsers/*/nginx-logs.yaml",
    "/etc/crowdsec/collections/caddy.yaml",
    "/etc/crowdsec/collections/apache2.yaml",
    "/etc/crowdsec/collections/nginx.yaml",
    "/etc/crowdsec/bouncers/boxmunge-*",
    "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml",
    # Docker and apt, as the engine, Trivy and CrowdSec steps write them
    "/etc/docker/daemon.json",
    "/etc/apt/sources.list.d/docker.list",
    "/etc/apt/sources.list.d/trivy.list",
    "/etc/apt/sources.list.d/crowdsec_crowdsec.list",
    "/etc/apt/keyrings/docker.gpg",
    "/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg",
    "/etc/apt/apt.conf.d/20auto-upgrades",
    "/etc/apt/apt.conf.d/50unattended-upgrades",
    "/etc/fstab",     # swap.sh adds the swap file's line
    # the wrappers and cosign
    "/usr/local/bin/boxmunge*",
    "/usr/local/bin/cosign",
)

# Paths the scripts name that an upgrade must not be excused for: read only, edited
# only by the one-time bootstrap (init-host), or inside a container. A difference
# here refuses the rebuild. Each has a reason; the guard test checks that none of
# them matches INSTALLER_WRITES.
NOT_REWRITTEN: dict[str, str] = {
    "/etc/passwd": "read; accounts change by hand, not by an upgrade",
    "/etc/shadow": "watched, never written by name",
    "/etc/group": "read; accounts change by hand",
    "/etc/sudoers": "watched; boxmunge writes only /etc/sudoers.d/boxmunge*",
    "/etc/subuid": "watched and read, never written by name",
    "/etc/audit/audit.rules": "augenrules --load writes it; blessed by aide_audit only when augenrules --check agrees",
    "/etc/subgid": "watched and read, never written by name",
    "/etc/os-release": "read",
    "/etc/ssh/sshd_config": "bootstrap only (init-host); an upgrade writes only sshd_config.d/*boxmunge*",
    "/etc/sysctl.conf": "named in a message only",
    "/etc/shells": "bootstrap only (init-host)",
    "/etc/motd": "bootstrap only (harden.sh)",
    "/etc/issue": "bootstrap only (harden.sh)",
    "/etc/issue.net": "bootstrap only (harden.sh)",
    "/etc/systemd/journald.conf": "read to see whether the operator set caps",
    "/etc/caddy/*": "paths inside the Caddy container (any depth)",
    "/etc/ssh": "AIDE watches it; an upgrade writes only sshd_config.d/*boxmunge*",
    "/etc/ssh/sshd_config.d/*.conf": "the Include glob and a read; an upgrade writes only *boxmunge*",
}

# Caches AIDE no longer watches (bootstrap/aide-dropin.sh excludes each, with its
# subtree; tests/test_aide_paths.py keeps the two lists equal). They churn with
# every build and scan. Deploy's are deploy-writable anyway (single owner); root's
# hold only build export staging, Trivy's DB and buildx state, while root's
# docker config.json stays watched. The directory holding each counts as the
# installer's (its mtime changes with it), as for INSTALLER_WRITES.
CACHES: tuple[str, ...] = (
    "/home/deploy/.cache/boxmunge-build",
    "/home/deploy/.cache/trivy",
    "/root/.cache/boxmunge-build",
    "/root/.cache/trivy",
    "/home/deploy/.docker/buildx",
    "/home/deploy/.docker/.token_seed",
    "/home/deploy/.docker/.token_seed.lock",
    "/root/.docker/buildx",
    "/root/.docker/.token_seed",
    "/root/.docker/.token_seed.lock",
    "/dev/disk/by-diskseq",
)

# What a running system rewrites by itself, so its content differs on every box that
# has been up for a while or has restarted since its database was made. The rebuild
# accepts it; the daily check still watches it. Trees: gone at a restart, or logs
# (nothing runs from them). What outlives a restart is named, and is data that nothing
# runs, with one exception: AppArmor loads our compiled profiles from its cache, and
# every release that changes a profile writes them. cloud-init's obj.pkl is loaded as
# code at boot, so aide_rebaseline accepts it only as the last boot left it.
RUNTIME_TREES: tuple[str, ...] = ("/run", "/dev", "/var/log")
RUNTIME_FILES: tuple[str, ...] = (
    "/var/lib/systemd/timers/stamp-*",
    "/var/lib/aide",
    "/var/lib/aide/aide.db.new",
    "/var/lib/aide/aide.db.boxmunge-new",
    "/var/lib/aide/.boxmunge-aide-*.conf",
    "/var/lib/aide/10_aide_rootrules_cache",
    "/var/cache/apparmor/*",             # the directory per kernel feature set
    "/var/cache/apparmor/*/boxmunge-*",  # our own profiles, compiled
    "/var/lib/cloud/data/status.json",
    "/var/lib/cloud/instances/*/boot-finished",
    # The processed form of the data beside each: written at every boot, never run.
    "/var/lib/cloud/instances/*/user-data.txt.i",
    "/var/lib/cloud/instances/*/vendor-data.txt.i",
    "/var/lib/cloud/instances/*/vendor-data2.txt.i",
    # The private /tmp systemd makes for a service (PrivateTmp) at each start and removes
    # at its stop: the two directories alone, never a file in them.
    "/tmp/systemd-private-*-*.service-*",
    "/tmp/systemd-private-*-*.service-*/tmp",
    "/var/tmp/systemd-private-*-*.service-*",
    "/var/tmp/systemd-private-*-*.service-*/tmp",
    # What Debian's two daily apt jobs write with nothing installed: the package lists, apt's
    # index of them, downloaded packages, and the jobs' lock, stamps and held-back list. apt
    # reads these when it installs. dpkg's own records (/var/lib/dpkg) are never accepted:
    # they hold scripts root runs, and the checksums aide_packages goes by.
    "/var/lib/apt/daily_lock",
    "/var/lib/apt/periodic/*-stamp",
    "/var/lib/apt/lists/*",
    "/var/lib/apt/lists/auxfiles/*",
    "/var/cache/apt/pkgcache.bin",
    "/var/cache/apt/srcpkgcache.bin",
    "/var/cache/apt/archives/*.deb",
    "/var/lib/unattended-upgrades/kept-back",
)


def _glob(pattern: str) -> re.Pattern[str]:
    return re.compile("".join("[^/]*" if c == "*" else re.escape(c) for c in pattern) + r"\Z")


_GLOBS = [_glob(pattern) for pattern in INSTALLER_WRITES]
_RUNTIME = [_glob(pattern) for pattern in RUNTIME_FILES]
_PARENTS = [_glob(posixpath.dirname(pattern)) for pattern in INSTALLER_WRITES] + [re.compile(re.escape(posixpath.dirname(c)) + r"\Z") for c in CACHES]


def installer_writes(path: str) -> bool:
    """Whether the installer could have changed `path`: one of its files, or the
    directory directly holding one (or holding one of the CACHES)."""
    path = path.rstrip("/")
    return any(rx.match(path) for rx in _GLOBS) or any(rx.match(path) for rx in _PARENTS)


def runtime_state(path: str) -> bool:
    """Whether a running system rewrites `path` by itself (RUNTIME_TREES, RUNTIME_FILES)."""
    path = path.rstrip("/")
    return (any(path == tree or path.startswith(f"{tree}/") for tree in RUNTIME_TREES)
            or any(rx.match(path) for rx in _RUNTIME))
