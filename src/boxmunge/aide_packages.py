# SPDX-License-Identifier: Apache-2.0
"""Package files dpkg vouches for, for the AIDE rebaseline.

aideinit builds AIDE's first database before boxmunge's installer adds its
packages (apparmor, apparmor-utils, auditd and so on), so their files show up
as differences. dpkg keeps a digest of every file a package ships and of every
conffile, so a regular file dpkg names an owner for, that `dpkg --verify` does
not list as modified, is that package's own unmodified content. A directory a
package owns is forgiven too (dpkg verifies files, not directories; a file
added inside one is reported on its own). Everything else stays unforgiven:
unowned paths (/etc/passwd is made by base-passwd's scripts, not shipped),
symlinks and other non-regular files (dpkg keeps no digest for them), missing
paths, diverted paths, and every path when dpkg cannot answer.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys

DPKG = os.environ.get("BOXMUNGE_DPKG", "dpkg")
TIMEOUT = 900
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
# dpkg-query(1) --search: one "pkg1, pkg2: /path" line per owned path, exit 1 and
# this message on stderr for each path no package owns.
_NOT_OWNED = re.compile(r"^dpkg-query: no path found matching pattern (/.*)$")
_PACKAGE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$")
# dpkg(1) --verify, rpm format: nine check characters, a space, 'c' for a
# conffile or a space, a space, the path; a missing file reads "missing  "
# instead and has " (error)" after the path.
_VERIFY = re.compile(r"^(?:[?.0-9A-Za-z]{9}|missing  ) [c ] (/.*)$")
_PATTERN_CHARS = set("*?[]\\\n")


class DpkgError(Exception):
    """dpkg gave an answer this module does not trust."""


def _dpkg(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([DPKG, *args], capture_output=True, text=True, timeout=TIMEOUT,
                          check=False, env=_ENV)


def _call(*args: str) -> subprocess.CompletedProcess[str]:
    try:
        return _dpkg(*args)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise DpkgError(f"dpkg {args[0]} could not run ({e})") from e


def _owners(paths: list[str]) -> dict[str, set[str]]:
    """{path: owning packages} for the paths a package ships; one dpkg -S call.
    A diverted path is left out (its owner line names the original package)."""
    result = _call("-S", *paths)
    wanted = set(paths)
    stderr = [line for line in result.stderr.splitlines() if line.strip()]
    if result.returncode not in (0, 1) or not all(_NOT_OWNED.match(line) for line in stderr) \
            or (result.returncode == 1) != bool(stderr):
        raise DpkgError(f"dpkg -S failed (exit {result.returncode}): {result.stderr.strip()[-300:]}")
    owners: dict[str, set[str]] = {}
    diverted: set[str] = set()
    for line in result.stdout.splitlines():
        head, sep, rest = line.partition(": /")
        path = f"/{rest}"
        if sep and head.startswith(("diversion by ", "local diversion ")):
            # "diversion by dash from: /bin/sh", then "... to: /bin/sh.distrib"
            if head.endswith(" from"):
                diverted.add(path)
            continue
        if not sep or path not in wanted:
            raise DpkgError(f"dpkg -S printed a line this does not understand: {line[:200]!r}")
        packages = set(head.split(", "))
        if not all(_PACKAGE.match(p) for p in packages):
            raise DpkgError(f"dpkg -S named an unexpected package: {line[:200]!r}")
        owners.setdefault(path, set()).update(packages)
    return {p: pkgs for p, pkgs in owners.items() if p not in diverted}


def _modified(package: str) -> list[str]:
    """What `dpkg --verify` lists for one package (each entry: a path, maybe with
    " (error)" after it). Raises DpkgError on anything but a clean listing."""
    result = _call("--verify", package)
    if result.returncode not in (0, 1) or result.stderr.strip():
        raise DpkgError(f"dpkg --verify {package} failed (exit {result.returncode}): {result.stderr.strip()[-300:]}")
    listed = []
    for line in result.stdout.splitlines():
        m = _VERIFY.match(line)
        if not m:
            raise DpkgError(f"dpkg --verify {package} printed a line this does not understand: {line[:200]!r}")
        listed.append(m.group(1))
    return listed


def _kind(path: str) -> str | None:
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return None
    return "dir" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else None


def unmodified(paths: list[str]) -> set[str]:
    """The paths that are a package's own unmodified files or its directories.
    Any dpkg failure forgives nothing (said on stderr, which the unit's journal keeps)."""
    candidates = [p for p in dict.fromkeys(paths) if p.startswith("/") and not set(p) & _PATTERN_CHARS
                  and _kind(p) is not None]
    if not candidates:
        return set()
    try:
        owners = _owners(candidates)
        files = {p: pkgs for p, pkgs in owners.items() if _kind(p) == "file"}
        listed: list[str] = []
        for package in sorted(set().union(*files.values())):
            listed += _modified(package)
    except DpkgError as e:
        print(f"AIDE rebaseline: {e}; no package file is taken as unmodified", file=sys.stderr)
        return set()
    changed = {p for p in files if any(entry == p or entry.startswith(f"{p} (") for entry in listed)}
    return {p for p in owners if p not in changed}
