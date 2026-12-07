# SPDX-License-Identifier: Apache-2.0
"""A fake root with Debian 13's files as boxmunge finds them, back-dated log
fixtures, and a fake host that acts as the services would."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge.log_bounds.base import Layout
from boxmunge.paths import BoxPaths

NOW = datetime(2026, 12, 7, 4, 30, tzinfo=timezone.utc)
MID = "0123456789abcdef0123456789abcdef"
CROWDSEC_YAML = """common:
  daemonize: true
  log_media: file
  log_level: info
  log_dir: /var/log/
db_config:
  log_level: info
  type: sqlite
  db_path: /var/lib/crowdsec/data/crowdsec.db
  flush:
    max_items: 5000
    max_age: 7d
"""
# The same without the packaged flush, as an operator may have trimmed it.
CROWDSEC_YAML_NO_FLUSH = CROWDSEC_YAML.split("  flush:")[0]
AUDITD_CONF = """#
# This file controls the configuration of the audit daemon
#

local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 8
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ROTATE
space_left = 75
"""
BASE_CONFIG = "hostname: box.example.test\nadmin_email: ops@example.test\n"


def ago(days: float) -> float:
    return (NOW - timedelta(days=days)).timestamp()


def aged(path: Path, text: str, newest_days: float) -> Path:
    """Write `text`, last written `newest_days` ago (the file's newest line)."""
    path.write_text(text)
    when = ago(newest_days)
    os.utime(path, (when, when))
    return path


def logrus_line(when: float, msg: str = "Ip 192.0.2.10 performed 'x'") -> str:
    return f'time="{datetime.fromtimestamp(when):%d-%m-%Y %H:%M:%S}" level=info msg="{msg}"\n'


def fail2ban_line(when: float) -> str:
    return f"{datetime.fromtimestamp(when):%Y-%m-%d %H:%M:%S},123 fail2ban.actions [1]: NOTICE [sshd] Ban 192.0.2.10\n"


def audit_line(when: float) -> str:
    return f"type=USER_AUTH msg=audit({when:.3f}:42): pid=1 addr=192.0.2.10 res=failed\n"


def journal_header(head_us: int, *, state: int, entries: int = 10) -> bytes:
    data = bytearray(256)
    data[:8] = b"LPKSHHRH"
    data[16] = state
    struct.pack_into("<Q", data, 152, entries)
    struct.pack_into("<Q", data, 184, head_us)
    return bytes(data)


def archived_name(head_us: int, seq: int = 1, prefix: str = "system") -> str:
    return f"{prefix}@{'0' * 32}-{seq:016x}-{head_us:016x}.journal"


@dataclass
class FakeHost:
    """Records each call; acts as the service would on the fake root."""
    root: Path
    calls: list[str] = field(default_factory=list)
    logtarget: str = "/var/log/fail2ban.log"
    fail: set[str] = field(default_factory=set)
    seq: int = 100
    missing: set[str] = field(default_factory=set)   # commands not installed
    lapi: bool = True     # CrowdSec's API server on: it makes crowdsec_api.log

    invalid_crowdsec: str | None = None              # crowdsec -t's first error line
    inactive: set[str] = field(default_factory=set)  # units not active after a restart
    checks: list[str] = field(default_factory=list)  # validations and is-active checks
    containers: list = field(default_factory=list)   # retention.docker_logs.ContainerLog
    docker_lines: int = 1                            # what `docker logs` gives the canary
    canaries: list = field(default_factory=list)     # (container id, since, until)

    def docker_containers(self) -> list:
        return list(self.containers)

    def docker_root(self) -> str:
        return "/var/lib/docker"

    def docker_log_lines(self, container_id: str, since: float, until: float) -> int:
        self.canaries.append((container_id, since, until))
        return self.docker_lines

    def installed(self, command: str) -> bool:
        return command not in self.missing

    def crowdsec_check(self, config) -> None:
        self.checks.append("crowdsec -t")
        if self.invalid_crowdsec is not None:
            from boxmunge.log_bounds.base import InvalidConfig
            raise InvalidConfig(f"CrowdSec's configuration does not pass `crowdsec -t`: "
                                f"{self.invalid_crowdsec}")

    def ensure_active(self, unit: str) -> None:
        self.checks.append(f"active {unit}")
        if unit in self.inactive:
            from boxmunge.log_bounds.base import BoundsError
            raise BoundsError(f"{unit} is not active after boxmunge restarted or signalled it")

    def restart_checked(self, unit: str) -> None:
        self.restart(unit)
        self.ensure_active(unit)

    def _call(self, what: str) -> None:
        self.calls.append(what)
        if what in self.fail:
            from boxmunge.log_bounds.base import BoundsError
            raise BoundsError(f"{what} failed (test)")

    def restart(self, unit: str) -> None:
        self._call(f"restart {unit}")

    def reload(self, unit: str) -> None:
        self._call(f"reload {unit}")
        # CrowdSec makes crowdsec.log at start, crowdsec_api.log only with its API on.
        for name in ("crowdsec.log", "crowdsec_api.log") if self.lapi else ("crowdsec.log",):
            (self.root / "var/log" / name).touch()

    def signal_main(self, unit: str, signal: str) -> None:
        self._call(f"signal {signal} {unit}")
        if signal == "USR1":
            audit = self.root / "var/log/audit"
            rotated = sorted((int(p.name.rsplit(".", 1)[1]) for p in audit.glob("audit.log.*")),
                             reverse=True)
            for n in rotated:
                os.rename(audit / f"audit.log.{n}", audit / f"audit.log.{n + 1}")
            os.rename(audit / "audit.log", audit / "audit.log.1")
            (audit / "audit.log").touch()

    def journal_rotate(self) -> None:
        self._call("journal rotate")
        d = self.root / "var/log/journal" / MID
        for active in d.glob("*.journal"):
            if "@" in active.name:
                continue
            with open(active, "r+b") as f:        # journald archives in place, then renames
                head, = struct.unpack_from("<Q", f.read(192), 184)
                f.seek(16)
                f.write(b"\x02")
            self.seq += 1
            os.rename(active, d / archived_name(head, self.seq, active.stem))
            active.write_bytes(journal_header(0, state=1, entries=0))

    def fail2ban(self, *args: str) -> str:
        self._call("fail2ban " + " ".join(args))
        if args == ("get", "logtarget"):
            return f"Current logging target is:\n`- {self.logtarget}\n"
        if args == ("flushlogs",):
            (self.root / self.logtarget.lstrip("/")).touch()
        return "rolled over\n"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "fsroot"
    for d in ("etc/systemd", "etc/crowdsec", "etc/audit", "var/log/audit",
              f"var/log/journal/{MID}"):
        (r / d).mkdir(parents=True)
    (r / "etc/crowdsec/config.yaml").write_text(CROWDSEC_YAML)
    conf = r / "etc/audit/auditd.conf"
    conf.write_text(AUDITD_CONF)
    conf.chmod(0o640)
    (r / f"var/log/journal/{MID}/system.journal").write_bytes(
        journal_header(int(ago(0.2) * 1e6), state=1))
    (r / "var/log/crowdsec.log").write_text(logrus_line(ago(0.1)))
    (r / "var/log/fail2ban.log").write_text(fail2ban_line(ago(0.1)))
    (r / "var/log/audit/audit.log").write_text(audit_line(ago(0.1)))
    return r


@pytest.fixture
def layout(root: Path) -> Layout:
    return Layout.under(root)


@pytest.fixture
def host(root: Path) -> FakeHost:
    return FakeHost(root)


def set_age(paths: BoxPaths, age: str | None) -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    extra = "" if age is None else f"logging:\n  max_age: {age}\n"
    paths.config_file.write_text(BASE_CONFIG + extra)


def snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode)
            for p in sorted(root.rglob("*")) if p.is_file()}
