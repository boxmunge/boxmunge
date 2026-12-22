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


class ConfigError(Exception):
    """aide.conf could not be resolved to concrete database paths."""


def _config_text() -> str:
    """aide.conf plus the files its `@@x_include DIR REGEX` lines pull in, so a
    `@@define` or a database_* line in either is seen."""
    text = CONFIG.read_text()
    chunks = [text]
    for directory, regex in re.findall(r"^@@x_include\s+(\S+)\s+(\S+)\s*$", text, re.M):
        base = Path(directory)
        if base.is_dir():
            chunks += [f.read_text() for f in sorted(base.iterdir()) if f.is_file() and re.fullmatch(regex, f.name)]
    return "\n".join(chunks)


def _db_paths() -> tuple[Path, Path, Path]:
    """database_in, database_out and database_new, with @@{NAME} expanded from the
    `@@define NAME value` lines. Debian's own aide.conf writes plain paths (checked
    in aide 0.17, 0.18 and 0.19), but a box's may not. A value still holding `@@`
    raises ConfigError."""
    text = _config_text()
    defines = dict(re.findall(r"^@@define\s+(\S+)\s+(\S+)\s*$", text, re.M))

    def find(key: str, default: Path | None) -> Path:
        m = re.search(rf"^\s*{key}\s*=\s*file:(\S+)", text, re.M)
        if not m:
            if default is None:
                raise ConfigError(f"{CONFIG} sets no {key}")
            return default
        value = re.sub(r"@@\{(\w+)\}", lambda v: defines.get(v.group(1), v.group(0)), m.group(1))
        if "@@" in value:
            raise ConfigError(f"{key} is {m.group(1)!r}, which uses a @@ setting boxmunge cannot resolve")
        return Path(value)
    out = find("database_out", DEFAULT_DB_NEW)
    return find("database_in", DEFAULT_DB), out, find("database_new", out)


def _record(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> None:
    root_record.write_json(paths, paths.aide_rebaseline, {
        "status": status, "message": message, "examples": (examples or [])[:5],
        "at": datetime.now(timezone.utc).isoformat()}, "the AIDE rebaseline record")


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([AIDE, "--config", str(CONFIG), *args], capture_output=True, text=True,
                          timeout=CHECK_TIMEOUT, check=False)


def _differences(report: subprocess.CompletedProcess[str], root: Path, what: str) -> tuple[list[str], str | None]:
    """The paths in an aide report, or a reason it cannot be trusted (exit status
    outside AIDE's 0-7, or a summary its lists do not match)."""
    if report.returncode not in range(8):
        return [], f"the AIDE {what} failed (exit {report.returncode}): {(report.stderr or report.stdout).strip()[-300:]}"
    try:
        return reported_paths(report.stdout), None
    except ValueError as e:
        return [], f"the AIDE {what} report could not be read ({e})"


def rebaseline(paths: BoxPaths, root: Path) -> tuple[str, str]:
    """Do the check and, when it is safe, the rebuild. Returns (status, message);
    raises Skipped when AIDE is not there. The record is written for every
    outcome but a skip. The database is only ever replaced after a second look:
    `--init` walks the disk again, so what changed since the check is compared
    (old database against the new) and must pass the same filter."""
    if shutil.which(AIDE) is None or not CONFIG.is_file():
        raise Skipped("AIDE is not installed on this box")
    try:
        db, db_out, db_new = _db_paths()
    except ConfigError as e:
        return _done(paths, "failed", f"{e}; the AIDE database was not rebuilt")
    if db_new != db_out:
        return _done(paths, "failed", f"aide.conf's database_new ({db_new}) is not its database_out ({db_out}), so the "
                                     "new database cannot be compared before it is used; the old one was kept")
    if not db.is_file():
        if not db.parent.is_dir():
            raise Skipped(f"AIDE has no database directory {db.parent}")
        return _done(paths, "failed", f"AIDE's database {db} is missing, so its daily check has nothing to compare with; "
                                     "run aideinit to make one")
    try:
        check = _run("--check")
    except subprocess.TimeoutExpired:
        return _done(paths, "failed", f"the AIDE check did not finish within {CHECK_TIMEOUT // 3600} hours; "
                                     "its database was not rebuilt")
    found, problem_ = _differences(check, root, "check")
    if problem_:
        return _done(paths, "failed", f"{problem_}. Its database was not rebuilt")
    stray = outside(found, root)
    if stray:
        return _done(paths, "refused", REFUSED, stray)
    if not found:
        return _done(paths, "current", "the AIDE database already matches boxmunge's rules")
    replaced = False
    try:
        # A stale database_out (aideinit leaves one) must never stand in for this init's output.
        db_out.unlink(missing_ok=True)
        init = _run("--init")
        if init.returncode != 0 or not db_out.is_file():
            return _done(paths, "failed", f"aide --init failed (exit {init.returncode}); the old database was kept")
        # --compare reads database_new; stock aide.conf may not set it, so name it here.
        compare = _run("-B", f"database_new=file:{db_out}", "--compare")
        changed, problem_ = _differences(compare, root, "comparison of the new database")
        if problem_:
            return _done(paths, "failed", f"{problem_}. The old database was kept")
        stray = outside(changed, root)
        if stray:
            return _done(paths, "refused", REFUSED, stray)
        shutil.copystat(db, db_out)
        st = db.stat()
        os.chown(db_out, st.st_uid, st.st_gid)
        os.replace(db_out, db)
        replaced = True
    except subprocess.TimeoutExpired:
        return _done(paths, "failed", "the AIDE database build did not finish in time; the old database was kept")
    except OSError as e:
        return _done(paths, "failed", f"the new AIDE database could not be moved into place ({e}); the old one was kept")
    finally:
        if not replaced:
            # A database that was not accepted must not linger: health would count it as present.
            db_out.unlink(missing_ok=True)
    return _done(paths, "rebuilt", f"the AIDE database was rebuilt under boxmunge's rules ({len(found)} "
                                  "difference(s) from the old one, all in Docker data or boxmunge's own files)")


def _done(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> tuple[str, str]:
    _record(paths, status, message, examples)
    return status, message


def problem(paths: BoxPaths) -> str | None:
    """What the AIDE health row warns about: only a rebuild that FAILED. A refused
    rebuild (changes outside boxmunge's paths, which ordinary package updates make on
    most boxes) leaves AIDE exactly as it was before this release, and AIDE's own daily
    report stays the tamper signal, so it is recorded but not raised as a warning.
    None when it did, never ran, or the caller is not root (PermissionError from
    root_record is for the caller to treat as 'cannot see')."""
    doc = root_record.read_json(paths, paths.aide_rebaseline, "the AIDE rebaseline record")
    if doc.get("status") == "failed":
        examples = doc.get("examples") or []
        more = f" (for example {', '.join(map(str, examples[:3]))})" if examples else ""
        return f"{doc.get('message', REFUSED)}{more}"
    return None
