# SPDX-License-Identifier: Apache-2.0
"""One-off AIDE rebaseline, run by install.sh (as a background unit) the first
time boxmunge's AIDE rules take effect on a box.

Until then AIDE ran on its defaults (the drop-in was never read, see
bootstrap/aide-dropin.sh), so its database holds Docker's and containerd's data
and the daily report is noisy. The rebuild is only safe if the database is not
hiding anything: `aide --check` runs with the NEW rules against the old
database, and the database is rebuilt (`aide --init`, then moved into place,
as Debian's aideinit does) only when every difference it reports is under a
path the new rules exclude, under boxmunge's own root, or a file the installer
writes (aide_paths: the upgrade itself changes those). Any other
difference might be a real change that rebuilding would bless, so the database
is left alone and the root record says so; the AIDE health row shows it.

The record is upgrade-root/aide-rebaseline.json (root_record: root's alone).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from boxmunge import root_record
from boxmunge.aide_paths import installer_writes
from boxmunge.paths import BoxPaths

AIDE = os.environ.get("BOXMUNGE_AIDE", "aide")
CONFIG = Path(os.environ.get("BOXMUNGE_AIDE_CONFIG", "/etc/aide/aide.conf"))
RULES = Path(os.environ.get("BOXMUNGE_AIDE_RULES", "/etc/aide/aide.conf.d/90_boxmunge"))
# Debian's aide.conf, when it does not say (aideinit uses the same defaults).
DEFAULT_DB = Path("/var/lib/aide/aide.db")
DEFAULT_DB_NEW = Path("/var/lib/aide/aide.db.new")
CHECK_TIMEOUT = 3 * 3600
REFUSED = ("AIDE found changes outside boxmunge's paths; its database was not rebuilt. "
           "Review the AIDE report")
_SECTIONS = ("Added entries:", "Removed entries:", "Changed entries:")


class Skipped(Exception):
    """AIDE is not set up on this box; nothing to do."""


def reported_paths(report: str) -> list[str]:
    """Every path in the report's added, removed and changed entry lists.
    Raises ValueError when the counts in its summary do not match what was
    read, so a format this does not understand never passes as clean."""
    counts: dict[str, int] = {}
    paths: list[str] = []
    section = None
    for line in report.splitlines():
        head = re.match(r"^\s*(Added|Removed|Changed) entries:\s+(\d+)\s*$", line)
        if head:
            counts[head.group(1)] = int(head.group(2))
        elif line.strip() in _SECTIONS:
            section = line.strip()
        elif line.startswith("Detailed information"):
            section = None
        elif section and (entry := re.match(r"^[^/\s][^/]*?:\s(/.*)$", line)):
            paths.append(entry.group(1).strip())
    if sum(counts.values()) != len(paths):
        raise ValueError(f"the report counts {sum(counts.values())} difference(s) but lists {len(paths)}")
    return paths


def _exclusions() -> list[re.Pattern[str]]:
    try:
        lines = RULES.read_text().splitlines()
    except FileNotFoundError:
        return []
    return [re.compile(line[1:].strip()) for line in lines if line.startswith("!") and line[1:].strip()]


def outside(paths_found: list[str], root: Path) -> list[str]:
    """The paths neither excluded by the new rules, nor under boxmunge's root, nor files the installer writes."""
    exclusions = _exclusions()
    return [p for p in paths_found
            if not any(rx.match(p) for rx in exclusions) and p != str(root) and not p.startswith(f"{root}/")
            and not installer_writes(p)]


def _db_paths() -> tuple[Path, Path]:
    text = CONFIG.read_text()
    def find(key: str, default: Path) -> Path:
        m = re.search(rf"^\s*{key}=file:(\S+)", text, re.M)
        return Path(m.group(1)) if m else default
    return find("database_in", DEFAULT_DB), find("database_out", DEFAULT_DB_NEW)


def _record(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> None:
    root_record.write_json(paths, paths.aide_rebaseline, {
        "status": status, "message": message, "examples": (examples or [])[:5],
        "at": datetime.now(timezone.utc).isoformat()}, "the AIDE rebaseline record")


def rebaseline(paths: BoxPaths, root: Path) -> tuple[str, str]:
    """Do the check and, when it is safe, the rebuild. Returns (status, message);
    raises Skipped when AIDE is not there. The record is written for every
    outcome but a skip."""
    if shutil.which(AIDE) is None or not CONFIG.is_file():
        raise Skipped("AIDE is not installed on this box")
    db, db_new = _db_paths()
    if not db.is_file():
        raise Skipped(f"AIDE has no database at {db}; nothing to rebaseline")
    try:
        check = subprocess.run([AIDE, "--config", str(CONFIG), "--check"], capture_output=True,
                               text=True, timeout=CHECK_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return _done(paths, "failed", f"the AIDE check did not finish within {CHECK_TIMEOUT // 3600} hours; "
                                     "its database was not rebuilt")
    if check.returncode not in range(8):
        return _done(paths, "failed", f"the AIDE check failed (exit {check.returncode}): "
                                     f"{(check.stderr or check.stdout).strip()[-300:]}. Its database was not rebuilt")
    try:
        found = reported_paths(check.stdout)
    except ValueError as e:
        return _done(paths, "failed", f"the AIDE report could not be read ({e}); its database was not rebuilt")
    stray = outside(found, root)
    if stray:
        return _done(paths, "refused", REFUSED, stray)
    if not found:
        return _done(paths, "current", "the AIDE database already matches boxmunge's rules")
    init = subprocess.run([AIDE, "--config", str(CONFIG), "--init"], capture_output=True, text=True,
                          timeout=CHECK_TIMEOUT, check=False)
    if init.returncode != 0 or not db_new.is_file():
        return _done(paths, "failed", f"aide --init failed (exit {init.returncode}); the old database was kept")
    shutil.copystat(db, db_new)
    st = db.stat()
    os.chown(db_new, st.st_uid, st.st_gid)
    os.replace(db_new, db)
    return _done(paths, "rebuilt", f"the AIDE database was rebuilt under boxmunge's rules ({len(found)} "
                                  "difference(s) from the old one, all in Docker data or boxmunge's own files)")


def _done(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> tuple[str, str]:
    _record(paths, status, message, examples)
    return status, message


def problem(paths: BoxPaths) -> str | None:
    """What the AIDE health row says when the rebaseline did not finish well;
    None when it did, never ran, or the caller is not root (PermissionError
    from root_record is for the caller to treat as 'cannot see')."""
    doc = root_record.read_json(paths, paths.aide_rebaseline, "the AIDE rebaseline record")
    if doc.get("status") in ("refused", "failed"):
        examples = doc.get("examples") or []
        more = f" (for example {', '.join(map(str, examples[:3]))})" if examples else ""
        return f"{doc.get('message', REFUSED)}{more}"
    return None
