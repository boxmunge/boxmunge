# SPDX-License-Identifier: Apache-2.0
"""journald: configured bound (journald.conf and drop-ins) and the first entry."""
from __future__ import annotations

import configparser
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxmunge.retention.rows import OWNER_DEBIAN, Row

JOURNALD_CONF = Path("/etc/systemd/journald.conf")
JOURNALD_DROPINS = Path("/etc/systemd/journald.conf.d")
KEYS = ("MaxRetentionSec", "MaxFileSec", "SystemMaxUse", "SystemMaxFileSize")
DEFAULT_BOUND = "size caps, no age (journald default: 10% of the filesystem, max 4 GiB)"
READ_TIMEOUT = 30


def journald_bound(conf: Path = JOURNALD_CONF, dropins: Path = JOURNALD_DROPINS) -> str:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str   # type: ignore[assignment]  # keys are case-sensitive
    try:
        files = [conf, *sorted(dropins.glob("*.conf"))]
        parser.read([f for f in files if f.exists()])   # later files win
    except (OSError, configparser.Error) as e:
        return f"unreadable: journald configuration ({type(e).__name__})"
    section = parser["Journal"] if parser.has_section("Journal") else {}
    set_keys = [f"{k}={section[k]}" for k in KEYS if k in section]
    if not set_keys:
        return DEFAULT_BOUND
    return ("age: " if "MaxRetentionSec" in section else "size caps, no age: ") + ", ".join(set_keys)


def first_entry() -> tuple[datetime | None, str]:
    """The time of the journal's oldest entry, read from the head of
    `journalctl -o json` (the process is stopped after one line)."""
    try:
        proc = subprocess.Popen(["journalctl", "-o", "json", "--no-pager", "-q",
                                 "--output-fields=MESSAGE"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
    except OSError as e:
        return None, f"cannot run journalctl: {e.strerror or e}"
    try:
        line = proc.stdout.readline(1 << 20)
    finally:
        proc.kill()
        err = proc.stderr.read(2000)
        proc.wait(READ_TIMEOUT)
    if not line:
        return None, f"journalctl returned no entry: {err.strip() or 'journal empty'}"
    try:
        micros = int(json.loads(line)["__REALTIME_TIMESTAMP"])
    except (ValueError, KeyError, TypeError) as e:
        return None, f"journalctl output not understood ({type(e).__name__})"
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=micros), ""


def collect(max_age: timedelta | None) -> Row:
    at, note = first_entry()
    return Row("journal (sshd, sudo, Docker, boxmunge timers)", OWNER_DEBIAN, journald_bound(),
               max_age, at, note)
