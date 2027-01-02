# SPDX-License-Identifier: Apache-2.0
"""Package files dpkg vouches for, for the AIDE rebaseline.

aideinit builds AIDE's first database before boxmunge's installer adds its
packages (apparmor, apparmor-utils, auditd and so on), so their files show up
as differences. dpkg keeps a digest of every file a package ships and of every
conffile. A regular file is forgiven only when all of these hold:
  - dpkg names a package that owns it (`dpkg -S`);
  - that package's md5sums or conffiles list names it, so dpkg really checks it;
  - `dpkg --verify` does not list it as modified;
  - it is root's, not setuid or setgid, and not world-writable (dpkg checks
    digests only, so a `chmod u+s` on a stock binary would otherwise pass).
A directory a package owns is forgiven when it is root's and not
world-writable unless sticky, and no owning package records a file at that path
(dpkg verifies files, not directories; a file added inside one is reported on
its own). Everything else stays unforgiven:
unowned paths (/etc/passwd is made by base-passwd's scripts, not shipped),
symlinks and other file types, missing paths, diverted paths, and every path
when dpkg cannot answer.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

DPKG = os.environ.get("BOXMUNGE_DPKG", "dpkg")
INFO = Path(os.environ.get("BOXMUNGE_DPKG_INFO", "/var/lib/dpkg/info"))
ROOT_UID = 0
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
# <pkg>.md5sums: "<32 hex digits>  <path without the leading slash>".
_MD5SUMS = re.compile(r"^[0-9a-f]{32}  (.+)$")
_PATTERN_CHARS = set("*?[]\\\n")
# Merged /usr: /bin is /usr/bin and so on, and dpkg may know a file by either name.
# Only where the top-level link really exists: on an unmerged host /bin/x and
# /usr/bin/x are different files.
_MERGED = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def _is_merged(top: str) -> bool:
    return os.path.islink(top.rstrip("/"))


class DpkgError(Exception):
    """dpkg gave an answer this module does not trust."""


def spellings(path: str) -> set[str]:
    """The path and, under a merged-/usr directory, its other name."""
    for top in _MERGED:
        if path.startswith(top) and _is_merged(top):
            return {path, f"/usr{path}"}
        if path.startswith(f"/usr{top}") and _is_merged(top):
            return {path, path[4:]}
    return {path}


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
    dpkg may answer with the path's merged-/usr name. A diverted path is left out
    (its owner line names the original package)."""
    result = _call("-S", *paths)
    lookup = {alias: p for p in paths for alias in spellings(p)}
    lookup.update({p: p for p in paths})
    stderr = [line for line in result.stderr.splitlines() if line.strip()]
    if result.returncode not in (0, 1) or not all(_NOT_OWNED.match(line) for line in stderr) \
            or (result.returncode == 1) != bool(stderr):
        raise DpkgError(f"dpkg -S failed (exit {result.returncode}): {result.stderr.strip()[-300:]}")
    owners: dict[str, set[str]] = {}
    diverted: set[str] = set()
    for line in result.stdout.splitlines():
        head, sep, rest = line.partition(": /")
        path = lookup.get(f"/{rest}") if sep else None
        if sep and head.startswith(("diversion by ", "local diversion ")):
            # "diversion by dash from: /bin/sh", then "... to: /bin/sh.distrib"
            if head.endswith(" from"):
                if path is None:
                    raise DpkgError(f"dpkg -S named a diversion this did not ask about: {line[:200]!r}")
                diverted.add(path)
            continue
        if path is None:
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


def _recorded(package: str) -> set[str]:
    """The paths dpkg holds a digest for: the package's md5sums and conffiles lists
    (/var/lib/dpkg/info, root's). A package without them has none recorded."""
    found: set[str] = set()
    try:
        for line in (INFO / f"{package}.md5sums").read_text().splitlines():
            m = _MD5SUMS.match(line)
            if not m:
                raise DpkgError(f"{package}.md5sums has a line this does not understand: {line[:200]!r}")
            found.add(f"/{m.group(1)}")
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError) as e:
        raise DpkgError(f"{package}.md5sums could not be read ({e})") from e
    try:
        # One path per line, maybe after a flag such as "remove-on-upgrade".
        found |= {line.split()[-1] for line in (INFO / f"{package}.conffiles").read_text().splitlines() if line.strip()}
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError) as e:
        raise DpkgError(f"{package}.conffiles could not be read ({e})") from e
    return found


def _kind(path: str) -> str | None:
    """"file" or "dir" when the path's type, owner and mode allow forgiving it at all."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if st.st_uid != ROOT_UID:
        return None
    if stat.S_ISDIR(st.st_mode):
        return "dir" if not st.st_mode & stat.S_IWOTH or st.st_mode & stat.S_ISVTX else None
    if stat.S_ISREG(st.st_mode) and not st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH):
        return "file"
    return None


def unmodified(paths: list[str]) -> set[str]:
    """The paths that are a package's own unmodified files or its directories.
    Any dpkg failure forgives nothing (said on stderr, which the unit's journal keeps)."""
    kinds = {p: _kind(p) for p in dict.fromkeys(paths) if p.startswith("/") and not set(p) & _PATTERN_CHARS}
    kinds = {p: k for p, k in kinds.items() if k is not None}   # one look per path: it cannot change type midway
    candidates = list(kinds)
    if not candidates:
        return set()
    try:
        owners = _owners(candidates)
        files = {p: pkgs for p, pkgs in owners.items() if kinds[p] == "file"}
        packages = sorted(set().union(*files.values()))
        listed = {pkg: _modified(pkg) for pkg in packages}
        recorded = {pkg: _recorded(pkg) for pkg in sorted(set().union(*owners.values()))}
    except DpkgError as e:
        print(f"AIDE rebaseline: {e}; no package file is taken as unmodified", file=sys.stderr)
        return set()

    def vouched(path: str, pkgs: set[str]) -> bool:
        names = spellings(path)
        shipped_as_file = any(names & recorded[pkg] for pkg in pkgs)
        if path not in files:
            return not shipped_as_file
        entries = [e for pkg in pkgs for e in listed[pkg]]
        return (shipped_as_file
                and not any(e in names or any(e.startswith(f"{n} (") for n in names) for e in entries))
    return {p for p, pkgs in owners.items() if vouched(p, pkgs)}
