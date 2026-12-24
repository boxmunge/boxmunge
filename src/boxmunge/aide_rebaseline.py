# SPDX-License-Identifier: Apache-2.0
"""One-off AIDE rebaseline, run by install.sh (as a background unit) the first
time boxmunge's AIDE rules take effect on a box, and once more when a release
bumps GENERATION.

Until then AIDE ran on its defaults (the drop-in was never read, see
bootstrap/aide-dropin.sh), so its database holds Docker's and containerd's data
and the daily report is noisy. The rebuild is only safe if the database is not
hiding anything: `aide --check` runs with the NEW rules against the old
database, and the database is rebuilt (`aide --init`, then moved into place,
as Debian's aideinit does) only when every difference it reports is under a
path the new rules exclude, under boxmunge's own root, a file the installer
writes (aide_paths: the upgrade itself changes those), what a running system
rewrites by itself (aide_paths.RUNTIME_*), or a package's own unmodified file or
directory (aide_packages: dpkg vouches for it). Any other
difference might be a real change that rebuilding would bless, so the database
is left alone and the root record says so (the health row's detail repeats it);
AIDE's daily report stays the signal.

The new database is written to a file of its own (PRIVATE_NAME, beside the
database), never to aide.conf's database_out: Debian's daily check
(dailyaidecheck) writes that file and may run at the same time. --init and
--compare run with a private copy of aide.conf whose database_out and
database_new name that file; every other line, database_in and the
@@x_include of aide.conf.d included, is kept. No reliance on -A/-B ordering.

A fresh install has no old database to compare with. While its own mark
(paths.aide_first_build, made by bootstrap/aide.sh only where AIDE had no database)
says so, the first database is built without a check. A database missing
without that mark is a failure, never rebuilt.

The record is upgrade-root/aide-rebaseline.json (root_record: root's alone).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from boxmunge import root_record
from boxmunge.aide_audit import blessed as audit_blessed
from boxmunge.aide_packages import unmodified
from boxmunge.aide_paths import installer_writes, runtime_state
from boxmunge.paths import BoxPaths
from boxmunge.printable_text import one_line

AIDE = os.environ.get("BOXMUNGE_AIDE", "aide")
CONFIG = Path(os.environ.get("BOXMUNGE_AIDE_CONFIG", "/etc/aide/aide.conf"))
RULES = Path(os.environ.get("BOXMUNGE_AIDE_RULES", "/etc/aide/aide.conf.d/90_boxmunge"))
# Debian's aide.conf, when it does not say (aideinit uses the same default).
DEFAULT_DB = Path("/var/lib/aide/aide.db")
# Debian's own command for taking the box as it is now as the new starting point.
ACCEPT = "sudo aideinit -y -f"
# The rebuild's own output, beside the database (same filesystem, so the move is atomic).
PRIVATE_NAME = "aide.db.boxmunge-new"
CHECK_TIMEOUT = 3 * 3600
PROC_STAT = Path("/proc/stat")
BOOT_LIMIT = 3600   # seconds cloud-init may take to finish a boot
# What the marker (paths.aide_rules_written) records once a rebaseline reaches a
# verdict. Bumped by a release that changes the rules or widens what may be blessed,
# so a box from an earlier generation runs it once more (bootstrap/aide-dropin.sh
# holds the same number; tests/test_aide_rearm.py keeps them equal).
# 2: 0.13.7 (auditd's rules and links, systemctl enable and mask links).
# 3: 0.14.1 (the owner's keys in /etc/boxmunge, the access record in /var/lib/boxmunge).
GENERATION = 3
# Puts back what may have been removed; without the option dpkg leaves a deleted
# aide.conf (a conffile) deleted.
PUT_BACK = "sudo apt-get install --reinstall -o Dpkg::Options::=--force-confmiss aide aide-common"
# A build without them would take in Docker's data and still count as done.
NO_RULES = (f"boxmunge's rules file {RULES} is missing. Run the installer again, or wait for the next "
            "upgrade: either writes the file and then builds the database")
REFUSED = ("AIDE found changes outside boxmunge's paths; its database was not rebuilt. "
           "Review the AIDE report")
_SECTIONS = ("Added entries:", "Removed entries:", "Changed entries:")


class Skipped(Exception):
    """Nothing to do: AIDE is not set up, or the release this belongs to is not live."""


def _times_only(attributes: str) -> bool:
    """Whether a changed entry differs in its times alone (`f =.... mc..... .`): AIDE
    compared the content (the H column; a link's target) and it is the same, and no
    other column holds a letter. Every boot touches cloud-init's files like this."""
    compared = {"f": 12, "l": 1}.get(attributes[:1])
    return (attributes[:1] in ("f", "d", "l") and set(attributes[1:]) <= set(" .=mc")
            and (compared is None or attributes[compared:compared + 1] == "."))


def reported_paths(report: str) -> tuple[list[str], int]:
    """Every path in the report's added, removed and changed entry lists, except
    those whose times alone changed; and how many entries it lists, those included.
    Raises ValueError when the counts in its summary do not match what was
    read, so a format this does not understand never passes as clean."""
    counts: dict[str, int] = {}
    paths: list[str] = []
    listed = 0
    section = None
    for line in report.splitlines():
        head = re.match(r"^\s*(Added|Removed|Changed) entries:\s+(\d+)\s*$", line)
        if head:
            counts[head.group(1)] = int(head.group(2))
        elif line.strip() in _SECTIONS:
            section = line.strip()
        elif line.startswith("Detailed information"):
            section = None
        elif section and (entry := re.match(r"^([^/\s][^/]*?):\s(/.*)$", line)):
            listed += 1
            if section != "Changed entries:" or not _times_only(entry.group(1)):
                paths.append(entry.group(2).strip())
    if sum(counts.values()) != listed:
        raise ValueError(f"the report counts {sum(counts.values())} difference(s) but lists {listed}")
    return paths, listed


def _exclusions() -> list[re.Pattern[str]]:
    try:
        lines = RULES.read_text().splitlines()
    except FileNotFoundError:
        return []
    return [re.compile(line[1:].strip()) for line in lines if line.startswith("!") and line[1:].strip()]


_CLOUD_CACHE = re.compile(r"/var/lib/cloud/instances/[^/]+/obj\.pkl\Z")


def _boot_time() -> int:
    """When the kernel started, in seconds since the epoch."""
    m = re.search(r"^btime (\d+)$", PROC_STAT.read_text(), re.M)
    if m is None:
        raise ValueError(f"{PROC_STAT} does not say when this box started")
    return int(m.group(1))


def _as_booted(path: str) -> bool:
    """Whether `path` is cloud-init's cache, untouched since cloud-init finished the
    last boot. It rewrites the cache at every boot and loads it at the next one, so a
    later change (its ctime, which `touch` can't set back) is not cloud-init's.
    boot-finished must date from the boot too, or writing it again would cover one."""
    if not _CLOUD_CACHE.match(path):
        return False
    try:
        cache = os.lstat(path).st_ctime_ns
        finished = os.lstat(f"{os.path.dirname(path)}/boot-finished").st_ctime_ns
    except FileNotFoundError:
        return False
    return cache <= finished <= (_boot_time() + BOOT_LIMIT) * 10**9


def outside(paths_found: list[str], root: Path) -> list[str]:
    """The paths neither excluded by the new rules, nor under boxmunge's root, nor
    files the installer writes, nor what a running system rewrites by itself, nor a
    package's own unmodified files and directories."""
    exclusions = _exclusions()
    left = [p for p in paths_found
            if not any(rx.match(p) for rx in exclusions) and p != str(root) and not p.startswith(f"{root}/")
            and not installer_writes(p) and not runtime_state(p)
            and not _as_booted(p)]
    vouched = (unmodified(left) | audit_blessed(left)) if left else set()
    return [p for p in left if p not in vouched]


class ConfigError(Exception):
    """aide.conf could not be resolved to concrete database paths."""


_OUT_NEW = re.compile(r"^[ \t]*database_(?:out|new)[ \t]*=.*\n?", re.M)


def _config_parts() -> tuple[str, list[str]]:
    """aide.conf, and the files its `@@x_include DIR REGEX` lines pull in, so a
    `@@define` or a database_* line in either is seen."""
    text = CONFIG.read_text()
    included = []
    for directory, regex in re.findall(r"^@@x_include\s+(\S+)\s+(\S+)\s*$", text, re.M):
        base = Path(directory)
        if base.is_dir():
            included += [f.read_text() for f in sorted(base.iterdir()) if f.is_file() and re.fullmatch(regex, f.name)]
    return text, included


def _private_config(main: str, included: list[str], db_out: Path) -> str:
    """aide.conf's text with its database_out and database_new lines replaced by
    db_out. A setting made in an included file would come back through the
    include, so that raises ConfigError instead."""
    if any(_OUT_NEW.search(text) for text in included):
        raise ConfigError("a file aide.conf includes sets database_out or database_new, so the rebuild cannot "
                          "write a database of its own")
    body = _OUT_NEW.sub("", main)
    return f"{body}{'' if body.endswith(chr(10)) else chr(10)}database_out=file:{db_out}\ndatabase_new=file:{db_out}\n"


def _write_config(directory: Path, text: str) -> Path:
    """The private aide.conf, 0600, beside the database (root's directory)."""
    fd, name = tempfile.mkstemp(prefix=".boxmunge-aide-", suffix=".conf", dir=directory)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return Path(name)


def _database(main: str, included: list[str]) -> Path:
    """database_in, with @@{NAME} expanded from the `@@define NAME value` lines.
    Debian's own aide.conf writes a plain path (checked in aide 0.17, 0.18 and
    0.19), but a box's may not. A value still holding `@@` raises ConfigError."""
    text = "\n".join([main, *included])
    defines = dict(re.findall(r"^@@define\s+(\S+)\s+(\S+)\s*$", text, re.M))
    m = re.search(r"^\s*database_in\s*=\s*file:(\S+)", text, re.M)
    if not m:
        return DEFAULT_DB
    value = re.sub(r"@@\{(\w+)\}", lambda v: defines.get(v.group(1), v.group(0)), m.group(1))
    if "@@" in value:
        raise ConfigError(f"database_in is {m.group(1)!r}, which uses a @@ setting boxmunge cannot resolve")
    return Path(value)


def _record(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> None:
    root_record.write_json(paths, paths.aide_rebaseline, {
        "status": status, "message": message, "count": len(examples or []), "examples": (examples or [])[:5],
        "at": datetime.now(timezone.utc).isoformat()}, "the AIDE rebaseline record")


def _run(*args: str, config: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([AIDE, "--config", str(config or CONFIG), *args], capture_output=True, text=True,
                          timeout=CHECK_TIMEOUT, check=False)


def _differences(report: subprocess.CompletedProcess[str], root: Path, what: str) -> tuple[list[str], int, str | None]:
    """What reported_paths reads in an aide report, or a reason it cannot be trusted (exit status
    outside AIDE's 0-7, or a summary its lists do not match)."""
    if report.returncode not in range(8):
        return [], 0, f"the AIDE {what} failed (exit {report.returncode}): {(report.stderr or report.stdout).strip()[-300:]}"
    try:
        return *reported_paths(report.stdout), None
    except ValueError as e:
        return [], 0, f"the AIDE {what} report could not be read ({e})"


def first_build_due(paths: BoxPaths) -> bool:
    """This box was installed without an AIDE database, and its first is not built yet."""
    return (root_record.dir_ok(paths, create=False, what="the mark of AIDE's first build")
            and paths.aide_first_build.exists())


def _missing(paths: BoxPaths, what: str, skip: str) -> tuple[str, str]:
    """AIDE cannot run here. While the first database is due that is a failure, and
    health says what to put back; on any other box there is nothing to do."""
    if not first_build_due(paths):
        raise Skipped(skip)
    return _done(paths, "failed", f"{what} is missing; first put it back with '{PUT_BACK}'")


def _first_build(paths: BoxPaths, db: Path, private_conf: str) -> tuple[str, str]:
    """Build the first database and move it into place, then drop the mark: from
    here on this box's database is compared before it is ever replaced."""
    if not RULES.is_file():
        return _done(paths, "failed", NO_RULES)
    db_out = db.with_name(PRIVATE_NAME)
    conf: Path | None = None
    try:
        db_out.unlink(missing_ok=True)
        conf = _write_config(db.parent, private_conf)
        init = _run("--init", config=conf)
        if init.returncode != 0 or not db_out.is_file():
            return _done(paths, "failed", f"aide --init failed (exit {init.returncode}): "
                                          f"{(init.stderr or init.stdout).strip()[-300:]}")
        db_out.chmod(0o600)
        st = db.parent.stat()   # Debian's daily check runs as the directory's owner
        os.chown(db_out, st.st_uid, st.st_gid)
        os.replace(db_out, db)
    except subprocess.TimeoutExpired:
        return _done(paths, "failed", f"aide --init did not finish within {CHECK_TIMEOUT // 3600} hours")
    except OSError as e:
        return _done(paths, "failed", f"the new database could not be moved into place ({e})")
    finally:
        if conf is not None:
            conf.unlink(missing_ok=True)
        db_out.unlink(missing_ok=True)
    paths.aide_first_build.unlink()
    return _done(paths, "built", "AIDE's first database was built under boxmunge's rules")


def rebaseline(paths: BoxPaths, root: Path) -> tuple[str, str]:
    """Do the check and, when it is safe, the rebuild. Returns (status, message);
    raises Skipped when AIDE is not there and no first build is due (_missing). The
    record is written for every outcome but a skip. The database is only ever replaced after a second look:
    `--init` walks the disk again, so what changed since the check is compared
    (old database against the new) and must pass the same filter."""
    if shutil.which(AIDE) is None or not CONFIG.is_file():
        what = "the aide program" if shutil.which(AIDE) is None else f"AIDE's config {CONFIG}"
        return _missing(paths, what, "AIDE is not installed on this box")
    try:
        main, included = _config_parts()
        db = _database(main, included)
        private_conf = _private_config(main, included, db.with_name(PRIVATE_NAME))
    except ConfigError as e:
        return _done(paths, "failed", f"{e}; the AIDE database was not rebuilt")
    db_out = db.with_name(PRIVATE_NAME)
    if not db.is_file():
        if not db.parent.is_dir():
            return _missing(paths, f"AIDE's database directory {db.parent}", f"AIDE has no database directory {db.parent}")
        if first_build_due(paths):
            return _first_build(paths, db, private_conf)
        return _done(paths, "failed", f"AIDE's database {db} is missing, so its daily check has nothing to compare with; "
                                     "run aideinit to make one")
    if first_build_due(paths):
        paths.aide_first_build.unlink()   # there is a database after all, so it is checked like any other
    try:
        check = _run("--check")
    except subprocess.TimeoutExpired:
        return _done(paths, "failed", f"the AIDE check did not finish within {CHECK_TIMEOUT // 3600} hours; "
                                     "its database was not rebuilt")
    found, total, problem_ = _differences(check, root, "check")
    if problem_:
        return _done(paths, "failed", f"{problem_}. Its database was not rebuilt")
    stray = outside(found, root)
    if stray:
        return _done(paths, "refused", REFUSED, stray)
    if not total:
        return _done(paths, "current", "the AIDE database already matches boxmunge's rules")
    replaced = False
    conf: Path | None = None
    try:
        # A stale output (an interrupted run's) must never stand in for this init's.
        db_out.unlink(missing_ok=True)
        conf = _write_config(db.parent, private_conf)
        init = _run("--init", config=conf)
        if init.returncode != 0 or not db_out.is_file():
            return _done(paths, "failed", f"aide --init failed (exit {init.returncode}); the old database was kept")
        compare = _run("--compare", config=conf)
        changed, _, problem_ = _differences(compare, root, "comparison of the new database")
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
        if conf is not None:
            conf.unlink(missing_ok=True)
        if not replaced:
            # A database that was not accepted must not linger: health would count it as present.
            db_out.unlink(missing_ok=True)
    return _done(paths, "rebuilt", f"the AIDE database was rebuilt under boxmunge's rules ({total} difference(s) "
                                  "from the old one, all in Docker data, boxmunge's own files, runtime state or times alone)")


def _done(paths: BoxPaths, status: str, message: str, examples: list[str] | None = None) -> tuple[str, str]:
    _record(paths, status, message, examples)
    return status, message


def failed(paths: BoxPaths, message: str) -> tuple[str, str]:
    """Record that no verdict was reached, for health; returns what rebaseline would."""
    return _done(paths, "failed", message)


def first_build_row(paths: BoxPaths, running: bool) -> tuple[str, str]:
    """(status, detail) for the AIDE health row while the first database is due."""
    if running:
        return "ok", "AIDE installed; its first database is being built in the background"
    if CONFIG.is_file() and not RULES.is_file():
        return "warn", f"AIDE checks nothing yet, because its first database was not built: {NO_RULES}"
    doc = root_record.read_json(paths, paths.aide_rebaseline, "the AIDE rebaseline record")
    why = doc.get("message") if doc.get("status") == "failed" else None
    return "warn", ("AIDE checks nothing yet, because its first database was not built: "
                    f"{one_line(why, 500) if why else 'the build was cut off'}. "
                    "Build it with: sudo boxmunge-server _aide-rebaseline")


def _database_since(at: object) -> bool:
    """Whether AIDE's database was made after `at`, a record's time: the owner has run
    aideinit, so the record is history. (A rebuild keeps the old database's time.)"""
    try:
        return DEFAULT_DB.stat().st_mtime > datetime.fromisoformat(str(at)).timestamp()
    except (FileNotFoundError, ValueError):
        return False


def health_row(paths: BoxPaths) -> tuple[str, str] | None:
    """(status, detail) for the AIDE health row from root's record. Only a rebuild
    that FAILED warns. A refused one leaves AIDE exactly as it was before this
    release and AIDE's own daily report stays the tamper signal, so the row stays
    OK and says why the database was not rebuilt and how to accept the changes. None
    when it was rebuilt, was current, was made anew since, or never ran (PermissionError from root_record is for the caller to
    treat as 'cannot see')."""
    doc = root_record.read_json(paths, paths.aide_rebaseline, "the AIDE rebaseline record")
    if doc.get("status") in ("failed", "refused") and _database_since(doc.get("at")):
        return None
    examples = ", ".join(one_line(str(e), 200) for e in (doc.get("examples") or [])[:3])
    if doc.get("status") == "failed":
        message = doc.get("message")
        if not isinstance(message, str) or not message.strip():
            return "warn", "the AIDE rebuild failed, and its record does not say why"
        return "warn", f"{one_line(message, 500)}{f' (for example {examples})' if examples else ''}"
    if doc.get("status") == "refused":
        return "ok", (f"AIDE installed with database; database not rebuilt under boxmunge's rules: "
                      f"{doc.get('count', 0)} change(s) outside boxmunge's paths, e.g. {examples}. "
                      "AIDE's daily report lists them. Once you have looked through it, take the box as it "
                      f"is now as the new starting point with: {ACCEPT}")
    return None
