# SPDX-License-Identifier: Apache-2.0
"""Verify the server's SSH host key before server-setup sends it anything.

A host already in known_hosts is checked by ssh itself (StrictHostKeyChecking
=yes). For a new host, the key offered by the server must match a
--host-key-fingerprint given on the command line, or be confirmed by a person
at a terminal after seeing its fingerprint. Only the key that was verified is
recorded. Without either, server-setup stops: it never trusts on first use
silently.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable

from boxmunge_cli.server_setup.remote import Target
from boxmunge_cli.ssh import host_pattern
from boxmunge_cli.server_setup.ssh_key import fingerprint as key_fingerprint

# Preference order when a person is asked to confirm one key.
_PREFERRED = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
              "ecdsa-sha2-nistp521", "rsa-sha2-512", "ssh-rsa")

Confirm = Callable[[str], bool]


class HostKeyError(Exception):
    """Raised when the server's host key cannot be verified."""


def fingerprint(key_b64: str) -> str:
    try:
        return key_fingerprint(key_b64)
    except ValueError as e:
        raise HostKeyError(f"Malformed host key from ssh-keyscan: {e}") from e


def _lookup(target: Target, port: int, host: str | None = None) -> list[tuple[str, str]]:
    """Known (type, key) pairs for host:port (default target.host) in target.known_hosts."""
    if not target.known_hosts.is_file():
        return []
    result = subprocess.run(
        ["ssh-keygen", "-F", host_pattern(host or target.host, port), "-f", str(target.known_hosts)],
        capture_output=True, text=True, check=False,
    )
    keys = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if line.startswith("#") or len(parts) < 3 or parts[0].startswith("@"):
            continue
        keys.append((parts[1], parts[2]))
    return keys


# Only the types server-setup can record, asked for one per call, best first.
# A single call asking for several types opens one connection per type, and a
# reset on any of them used to kill ssh-keyscan before it printed anything.
_SCAN_TYPES = ("ed25519", "ecdsa", "rsa")
_ATTEMPTS = 2
_RETRY_PAUSE = 1.0  # seconds before asking a type again after a failed attempt


def _exit_text(result: subprocess.CompletedProcess[str]) -> str:
    rc = result.returncode
    if rc < 0:
        try:
            name = signal.Signals(-rc).name
        except ValueError:
            return f"killed by signal {-rc}"
        extra = " (a connection was reset)" if name == "SIGPIPE" else ""
        return f"killed by {name}{extra}"
    return f"exit {rc}"


def _scan_type(target: Target, scan_type: str) -> tuple[list[tuple[str, str]], str | None]:
    """Ask for one key type; return its keys and, when it failed, what went wrong.

    A server without this type answers with no keys and no error: that is not
    a failure. An attempt that fails (non-zero exit, or output on stderr) is
    repeated once after a pause.
    """
    problem = None
    for attempt in range(_ATTEMPTS):
        if attempt:
            time.sleep(_RETRY_PAUSE)
        # restore_signals=False: Python ignores SIGPIPE, and the child keeps
        # that, so a reset connection is reported on stderr instead of
        # killing ssh-keyscan silently.
        result = subprocess.run(
            ["ssh-keyscan", "-T", "15", "-t", scan_type, "-p", str(target.port), target.host],
            capture_output=True, text=True, check=False, restore_signals=False,
        )
        keys = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if line.startswith("#") or len(parts) < 3:
                continue
            keys.append((parts[1], parts[2]))
        if keys:
            return keys, None
        # `# host:port banner` lines are comments, not errors.
        stderr = "\n".join(line for line in result.stderr.splitlines()
                           if line.strip() and not line.startswith("#"))
        if result.returncode == 0 and not stderr:
            return [], None
        problem = f"{scan_type}: {stderr or '(nothing on stderr)'} ({_exit_text(result)})"
    return [], problem


def _scan(target: Target) -> tuple[list[tuple[str, str]], list[str]]:
    """Every host key the server offers, and what went wrong asking for the rest."""
    keys: list[tuple[str, str]] = []
    problems: list[str] = []
    for scan_type in _SCAN_TYPES:
        found, problem = _scan_type(target, scan_type)
        keys.extend(k for k in found if k not in keys)
        if problem:
            problems.append(problem)
    if not keys:
        skip = (
            "Retry in a minute (with --host-key-fingerprint SHA256:... so the retry "
            "needs no prompt), or skip the scan: add the server's "
            "/etc/ssh/ssh_host_ed25519_key.pub (from its console) to "
            f"{target.known_hosts} as "
            f"'{host_pattern(target.host, target.port)} ssh-ed25519 AAAA...'."
        )
        where = f"{target.host}:{target.port}"
        if not problems:
            raise HostKeyError(
                f"Could not read the SSH host key of {where}: ssh-keyscan reported no "
                "error and no key, so the server offered no ed25519, ecdsa or rsa key "
                f"or did not answer within 15 seconds. {skip}")
        raise HostKeyError(
            f"Could not read the SSH host key of {where}.\nssh-keyscan said:\n  "
            + "\n  ".join(problems) + "\n"
            "Likely causes: nothing is listening on that port, a firewall, or the "
            "connection was reset on the way (by the network or by sshd limiting "
            f"connections from this address). {skip}")
    return keys, problems


def _append(known_hosts: Path, pattern: str, keys: list[tuple[str, str]]) -> None:
    known_hosts.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(known_hosts, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as f:
        for key_type, key in keys:
            f.write(f"{pattern} {key_type} {key}\n")


def _rank(key_type: str) -> int:
    return _PREFERRED.index(key_type) if key_type in _PREFERRED else len(_PREFERRED)


def ensure_trusted(target: Target, expected: str | None, confirm: Confirm | None) -> None:
    """Make sure target's host key is verified and recorded in known_hosts.

    confirm is None when nobody can be asked (non-interactive or --yes).
    """
    if _lookup(target, target.port):
        print(f"Host key for {target.host}:{target.port} is already in "
              f"{target.known_hosts}; ssh will verify it.")
        return
    offered, problems = _scan(target)
    if expected is not None:
        trusted = [k for k in offered if fingerprint(k[1]) == expected]
        if not trusted:
            seen = ", ".join(f"{t} {fingerprint(k)}" for t, k in offered)
            if problems:
                raise HostKeyError(
                    f"The host key offered by {target.host}:{target.port} does not match "
                    f"--host-key-fingerprint {expected} (offered: {seen}), but some key "
                    "types could not be scanned, so the key you expect may be one of "
                    "them:\n  " + "\n  ".join(problems) + "\nRetry in a minute.")
            raise HostKeyError(
                f"The host key offered by {target.host}:{target.port} does not match "
                f"--host-key-fingerprint {expected}. Offered: {seen}. Do not continue "
                "until you know why: this is what a man-in-the-middle looks like."
            )
    elif confirm is not None:
        key_type, key = sorted(offered, key=lambda k: _rank(k[0]))[0]
        print(f"The server {target.host}:{target.port} is not in {target.known_hosts}.")
        if problems:
            print("Some key types could not be scanned, so this may not be the server's "
                  "preferred key:\n  " + "\n  ".join(problems))
        print(f"  {key_type} key fingerprint: {fingerprint(key)}")
        print("Compare it with the fingerprint your VPS provider shows, or with\n"
              "  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n"
              "run on the server's console.")
        if not confirm("Trust this host key? [y/N] "):
            raise HostKeyError("Host key not trusted; nothing was changed on the server.")
        trusted = [(key_type, key)]
    else:
        raise HostKeyError(
            f"{target.host}:{target.port} is not in {target.known_hosts} and its host key "
            "cannot be confirmed non-interactively. Pass --host-key-fingerprint "
            "SHA256:... (from your VPS provider, or 'ssh-keygen -lf "
            "/etc/ssh/ssh_host_ed25519_key.pub' on the server's console)."
        )
    _append(target.known_hosts, host_pattern(target.host, target.port), trusted)


def record_for_port(target: Target, new_port: int, hostname: str | None = None) -> list[str]:
    """After setup moves sshd to new_port, trust the same verified key there.

    The key is recorded for the target and, when it differs (an IP target
    with a --hostname), for hostname too: that is the name the operator is
    told to connect to. Returns the patterns now present in known_hosts.
    """
    keys = _lookup(target, target.port)
    if not keys:
        raise HostKeyError(f"No verified host key for {target.host}:{target.port} to copy.")
    patterns = []
    for host in dict.fromkeys([target.host, *([hostname] if hostname else [])]):
        pattern = host_pattern(host, new_port)
        patterns.append(pattern)
        if not _lookup(target, new_port, host):
            _append(target.known_hosts, pattern, keys)
    return patterns
