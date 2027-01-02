# SPDX-License-Identifier: Apache-2.0
"""fail2ban never bans the addresses in boxmunge.yml's `crowdsec.allowlist`.

They go in each jail's `ignoreip`, in a boxmunge-owned file read after every
other one (jail.d/*.local, by name). fail2ban keeps only the last `ignoreip` it
reads, so the file must repeat the ones already in effect. Those are never read
from the files here: fail2ban's own dump (`fail2ban-client -d`, which needs no
running server) says what each jail ends up with, includes, comments and
references resolved. The new file is tried in a copy of the configuration first
and goes live only if every jail there keeps what it had and gains the trusted
addresses. [DEFAULT] is treated the same, for a jail enabled later. With nothing
trusted there is no file.
"""
from __future__ import annotations

import ast
import shutil
import subprocess
import tempfile
from pathlib import Path

from boxmunge.crowdsec_files import sync_file

FAIL2BAN_DIR = Path("/etc/fail2ban")
NAME = "zz-boxmunge-trusted.local"
_LISTED = "# Trusted: "
_SCRATCH = ".boxmunge-fail2ban-"
# A jail that sets no ignoreip shows what [DEFAULT] gives one, resolved. It
# exists only in the copy, never in the live configuration.
_PROBE = "boxmunge-probe"
_PROBE_TEXT = (f"[{_PROBE}]\nenabled = true\nbackend = polling\nfilter = sshd\naction =\n"
               "logpath = /dev/null\n")


class Fail2banError(Exception):
    """fail2ban does not follow the trusted addresses; the message says why."""


def _client(*args: str) -> str:
    said = f"fail2ban-client {' '.join(args)}"
    try:
        result = subprocess.run(["fail2ban-client", *args], capture_output=True, text=True,
                                check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail2banError(f"{said} did not run: {e}") from e
    if result.returncode != 0:
        raise Fail2banError(f"{said} failed (exit {result.returncode}): "
                            f"{(result.stderr or result.stdout).strip() or '(no output)'}")
    return result.stdout.strip()


def _running() -> bool:
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", "fail2ban"],
                              check=False, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail2banError(f"cannot tell whether fail2ban is running: {e}") from e


def effective(directory: Path) -> dict[str, list[str]]:
    """Each enabled jail's exempt addresses, as fail2ban itself reads `directory`."""
    jails: dict[str, list[str]] = {}
    for line in _client("-c", str(directory), "-d").splitlines():
        if not line.startswith("["):
            continue
        try:
            words = [str(w) for w in ast.literal_eval(line)]
        except (ValueError, SyntaxError) as e:
            raise Fail2banError(f"unrecognised fail2ban-client -d output: {line[:200]}") from e
        if words[:1] == ["add"] and len(words) > 1:
            jails.setdefault(words[1], [])
        elif words[:1] == ["set"] and words[2:3] == ["addignoreip"]:
            jails.setdefault(words[1], []).extend(words[3:])
    return jails


def trusted_text(jails: dict[str, list[str]], entries: tuple[str, ...]) -> str:
    out = ["# Managed by boxmunge (boxmunge.yml 'crowdsec.allowlist'); rewritten by",
           "# `sudo boxmunge-server trust-ip apply`. fail2ban keeps only the last ignoreip it",
           "# reads, so this file repeats each jail's: run that after changing an ignoreip in",
           "# another file, or after enabling a jail that sets its own.",
           _LISTED + " ".join(entries)]
    for jail, own in jails.items():
        items = " ".join(dict.fromkeys([*own, *entries])).replace("%", "%%")
        out += [f"[{'DEFAULT' if jail == _PROBE else jail}]", f"ignoreip = {items}"]
    return "\n".join(out) + "\n"


def listed(directory: Path = FAIL2BAN_DIR) -> list[str]:
    """The trusted addresses the live file was written for; [] without one."""
    own = directory / "jail.d" / NAME
    if not own.is_file():
        return []
    for line in own.read_text(encoding="utf-8").splitlines():
        if line.startswith(_LISTED):
            return line.removeprefix(_LISTED).split()
    return []


def _proven_text(directory: Path, entries: tuple[str, ...]) -> str:
    """The file's text, after fail2ban read it in a copy of `directory` and lost
    nothing. The copy is beside the original, so a relative include still works."""
    scratch = Path(tempfile.mkdtemp(prefix=_SCRATCH, dir=directory.parent))
    try:
        shutil.copytree(directory, scratch, dirs_exist_ok=True, ignore_dangling_symlinks=True)
        (scratch / "jail.d" / f"zy-{_PROBE}.local").write_text(_PROBE_TEXT, encoding="utf-8")
        trial = scratch / "jail.d" / NAME
        trial.unlink(missing_ok=True)
        before = effective(scratch)
        text = trusted_text(before, entries)
        trial.write_text(text, encoding="utf-8")
        after = effective(scratch)
        for jail, own in before.items():
            lost = [i for i in [*own, *entries] if i not in after.get(jail, [])]
            if lost:
                raise Fail2banError(
                    f"fail2ban's {'[DEFAULT]' if jail == _PROBE else f'jail {jail}'} would not exempt "
                    f"{', '.join(lost)}, so nothing was changed. Add the trusted addresses to its "
                    f"ignoreip under "
                    f"{directory} by hand")
        return text
    finally:
        shutil.rmtree(scratch)


def _clear_scratch(directory: Path) -> None:
    """Remove copies an interrupted run left (the caller holds the settings lock)."""
    for left in directory.parent.glob(_SCRATCH + "*"):
        if left.is_dir() and not left.is_symlink():
            shutil.rmtree(left)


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
        _clear_scratch(directory)
        text = _proven_text(directory, entries) if entries else None
        before = own.read_text(encoding="utf-8") if own.is_file() else None
        if not sync_file(own, text):
            return False
    except (OSError, UnicodeDecodeError, shutil.Error) as e:
        raise Fail2banError(f"{own} was not written: {e}") from e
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
