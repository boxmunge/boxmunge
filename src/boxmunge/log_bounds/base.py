# SPDX-License-Identifier: Apache-2.0
"""Where the bounded sources live, and how a run reports.

Layout holds every system path the sources read or write. Paths named inside
a service's own configuration (CrowdSec's log_dir, auditd's log_file,
fail2ban's logtarget) go through Layout.at, so a test runs a whole apply
against a fake root directory with back-dated fixtures.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# The first line of every file boxmunge writes for this feature.
MARK = "# Managed by boxmunge (logging.max_age in boxmunge.yml); rewritten by _retention-apply."


class BoundsError(Exception):
    """One source cannot be bounded as asked; the message says why and what to do."""


@dataclass(frozen=True)
class Layout:
    root: Path = Path("/")
    # (uid, gid) of the files written: root's on a box.
    owner: tuple[int, int] = (0, 0)

    def at(self, absolute: str | Path) -> Path:
        text = str(absolute)
        if not text.startswith("/"):
            raise BoundsError(f"{text} is not an absolute path")
        return self.root / text.lstrip("/")

    @property
    def journald_dropin(self) -> Path:
        return self.at("/etc/systemd/journald.conf.d/boxmunge-retention.conf")

    @property
    def journal_dirs(self) -> tuple[Path, ...]:
        return (self.at("/var/log/journal"), self.at("/run/log/journal"))

    @property
    def crowdsec_config(self) -> Path:
        return self.at("/etc/crowdsec/config.yaml")

    @property
    def crowdsec_local(self) -> Path:
        return self.at("/etc/crowdsec/config.yaml.local")

    @property
    def auditd_conf(self) -> Path:
        return self.at("/etc/audit/auditd.conf")

    @classmethod
    def box(cls) -> "Layout":
        return cls()

    @classmethod
    def under(cls, root: Path) -> "Layout":
        """A fake root for tests: files written are the test runner's own."""
        return cls(root=root, owner=(os.geteuid(), os.getegid()))


@dataclass
class Report:
    """What each source did, and each that could not be bounded."""
    done: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    changed: bool = False   # something written, removed, restarted or rotated

    def did(self, source: str, what: str) -> None:
        self.done.append(f"{source}: {what}")
        self.changed = True

    def note(self, source: str, what: str) -> None:
        """A fact for the report that changed nothing."""
        self.done.append(f"{source}: {what}")

    def problem(self, source: str, why: str) -> None:
        self.problems.append(f"{source}: {why}")
