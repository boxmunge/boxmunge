# SPDX-License-Identifier: Apache-2.0
"""journald: configured bound (journald.conf and drop-ins) and the first entry."""
from __future__ import annotations

import configparser
import json
import os
import select
import subprocess
import time
from datetime import datetime, timedelta, timezone

from boxmunge.retention.rows import OWNER_DEBIAN, Row

KEYS = ("MaxRetentionSec", "MaxFileSec", "SystemMaxUse", "SystemMaxFileSize")
DEFAULT_BOUND = "size caps, no age (journald default: 10% of the filesystem, max 4 GiB)"
READ_TIMEOUT = 30
CONF_ENV = {"LC_ALL": "C", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
CONF_LIMIT = 256 << 10
VALUE_LIMIT = 40


def safe_text(value: str) -> str:
    """A configured value as shown: printable ASCII only, length-capped."""
    clean = "".join(c if " " <= c <= "~" else "?" for c in value)
    return clean[:VALUE_LIMIT] + ("..." if len(clean) > VALUE_LIMIT else "")


def _merged_conf() -> str:
    """journald's configuration as systemd merges it (/usr/lib, /usr/local/lib,
    /run and /etc drop-ins), or JournalConfigError."""
    try:
        done = subprocess.run(["systemd-analyze", "cat-config", "systemd/journald.conf"],
                              capture_output=True, text=True, timeout=READ_TIMEOUT, check=False,
                              env=CONF_ENV, cwd="/")
    except FileNotFoundError as e:
        raise JournalConfigError("journald config: not measured (systemd-analyze missing)") from e
    except (OSError, subprocess.TimeoutExpired) as e:
        raise JournalConfigError(f"unreadable: systemd-analyze ({type(e).__name__})") from e
    if done.returncode != 0:
        raise JournalConfigError(f"unreadable: systemd-analyze cat-config exited {done.returncode}")
    if len(done.stdout) > CONF_LIMIT:
        raise JournalConfigError(f"unreadable: journald configuration is over {CONF_LIMIT >> 10} KiB")
    return done.stdout


class JournalConfigError(Exception):
    """The message is the bound to show."""


def journald_bound() -> str:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str   # type: ignore[assignment]  # keys are case-sensitive
    try:
        parser.read_string(_merged_conf())
    except JournalConfigError as e:
        return str(e)
    except configparser.Error as e:
        return f"unreadable: journald configuration ({type(e).__name__})"
    section = parser["Journal"] if parser.has_section("Journal") else {}
    set_keys = [f"{k}={safe_text(section[k])}" for k in KEYS if section.get(k)]   # an empty value resets
    if not set_keys:
        return DEFAULT_BOUND
    aged = section.get("MaxRetentionSec", "") not in ("", "0")   # 0 turns the age limit off
    return ("age: " if aged else "size caps, no age: ") + ", ".join(set_keys)


def first_entry() -> tuple[datetime | None, str]:
    """The time of the journal's oldest entry, read from the head of
    `journalctl -o json` (the process is stopped after one line, or after
    READ_TIMEOUT seconds)."""
    try:
        proc = subprocess.Popen(["journalctl", "-o", "json", "--no-pager", "-q",
                                 "--output-fields=MESSAGE"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except OSError as e:
        return None, f"cannot run journalctl: {e.strerror or e}"
    buf, deadline = b"", time.monotonic() + READ_TIMEOUT
    try:
        while b"\n" not in buf and len(buf) < 1 << 20:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                return None, f"journalctl gave no entry within {READ_TIMEOUT}s"
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                break
            buf += chunk
    finally:
        proc.kill()
        err = proc.stderr.read(2000).decode(errors="replace")
        proc.wait(READ_TIMEOUT)
    line = buf.split(b"\n", 1)[0]
    if not line:
        return None, f"journalctl returned no entry: {err.strip() or 'journal empty'}"
    try:
        micros = int(json.loads(line)["__REALTIME_TIMESTAMP"])
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=micros), ""
    except (ValueError, KeyError, TypeError, OverflowError) as e:
        return None, f"journalctl output not understood ({type(e).__name__})"


def collect(max_age: timedelta | None) -> Row:
    at, note = first_entry()
    return Row("journal (sshd, sudo, Docker, boxmunge timers)", OWNER_DEBIAN, journald_bound(),
               max_age, at, note, whole_files=True)
