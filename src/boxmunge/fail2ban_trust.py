# SPDX-License-Identifier: Apache-2.0
"""fail2ban never bans the addresses in boxmunge.yml's `crowdsec.allowlist`.

They go in fail2ban's `ignoreip`, in a boxmunge-owned file read after every
other one (jail.d/*.local, by name). fail2ban keeps only the last `ignoreip` it
reads, so the file repeats whatever the operator's own files set, for [DEFAULT]
and for each jail with its own, and adds the trusted addresses. With nothing
trusted there is no file, and fail2ban's configuration is as the operator left it.
"""
from __future__ import annotations

import configparser
import subprocess
from pathlib import Path

from boxmunge.crowdsec_files import sync_file

FAIL2BAN_DIR = Path("/etc/fail2ban")
NAME = "zz-boxmunge-trusted.local"
_OPTION = "ignoreip"


class Fail2banError(Exception):
    """fail2ban does not follow the trusted addresses; the message says why."""


def _configured(directory: Path, own: Path) -> dict[str, str]:
    """Each section's own `ignoreip` as the other files set it, [DEFAULT]
    included, in the order fail2ban reads them (the last one wins)."""
    files = [directory / "jail.conf", *sorted((directory / "jail.d").glob("*.conf")),
             directory / "jail.local", *sorted((directory / "jail.d").glob("*.local"))]
    found: dict[str, str] = {}
    for path in files:
        if path == own or not path.is_file():
            continue
        # No default section, so an inherited value is not taken for a jail's own.
        # Values are copied as written: a %(name)s resolves the same in our file.
        parser = configparser.ConfigParser(interpolation=None, strict=False,
                                           default_section="", allow_no_value=True)
        try:
            parser.read_string(path.read_text(encoding="utf-8"), source=str(path))
        except (OSError, UnicodeDecodeError, configparser.Error) as e:
            raise Fail2banError(f"cannot read {path}: {e}") from e
        for section in parser.sections():
            if parser.has_option(section, _OPTION):
                found[section] = " ".join((parser.get(section, _OPTION) or "").split())
    return found


def trusted_text(configured: dict[str, str], entries: tuple[str, ...]) -> str | None:
    """The file's text, or None (no file) with nothing trusted."""
    if not entries:
        return None
    out = ["# Managed by boxmunge (boxmunge.yml 'crowdsec.allowlist'); rewritten by",
           "# `sudo boxmunge-server trust-ip apply`. Run that after changing an ignoreip",
           "# in another file: this one repeats them, as fail2ban keeps only the last."]
    for section in ["DEFAULT", *(s for s in configured if s != "DEFAULT")]:
        items = dict.fromkeys([*configured.get(section, "").replace(",", " ").split(), *entries])
        out += [f"[{section}]", f"{_OPTION} = {' '.join(items)}"]
    return "\n".join(out) + "\n"


def _client(*args: str) -> str:
    try:
        result = subprocess.run(["fail2ban-client", *args], capture_output=True, text=True,
                                check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail2banError(f"fail2ban-client {args[0]} did not run: {e}") from e
    if result.returncode != 0:
        raise Fail2banError(f"fail2ban-client {args[0]} failed (exit {result.returncode}): "
                            f"{(result.stderr or result.stdout).strip() or '(no output)'}")
    return result.stdout.strip()


def _running() -> bool:
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", "fail2ban"],
                              check=False, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail2banError(f"cannot tell whether fail2ban is running: {e}") from e


def apply(entries: tuple[str, ...], *, directory: Path = FAIL2BAN_DIR) -> bool:
    """Make fail2ban follow `entries`; whether anything changed. A reload keeps
    the bans in force. When it fails the file goes back to what it was, so the
    next run tries again. A stopped fail2ban reads the file when it starts."""
    own = directory / "jail.d" / NAME
    if not own.parent.is_dir():
        if not entries:
            return False
        raise Fail2banError(f"fail2ban is not installed: {own.parent} does not exist")
    try:
        before = own.read_text(encoding="utf-8") if own.is_file() else None
        changed = sync_file(own, trusted_text(_configured(directory, own), entries)
                            if entries else None)
    except (OSError, UnicodeDecodeError) as e:
        raise Fail2banError(f"{own} was not written: {e}") from e
    if not changed:
        return False
    try:
        if _running():
            _client("reload")
    except Fail2banError:
        sync_file(own, before)
        raise
    return True


def lift(ip: str) -> int:
    """Lift fail2ban's bans on ip, in every jail. How many there were."""
    if not _running():
        return 0
    count = _client("unban", ip)
    if not count.isdecimal():
        raise Fail2banError(f"unrecognised fail2ban-client output: {count[:200] or '(none)'}")
    return int(count)
