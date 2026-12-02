# SPDX-License-Identifier: Apache-2.0
"""SSH and SCP command building and execution.

Commands run locally with shell=False. ssh sends the remote command to the
server as one string that the server parses again, so the command and its
arguments are joined with shlex.join: an argument with spaces or quotes
reaches the server as one argument. The deploy user's restricted shell then
splits it with shlex and runs only allowlisted commands.

The server's host key must already be in known_hosts (server-setup records
it): an unknown or changed key fails the connection, it is never accepted
silently. '--' ends ssh's option parsing before the destination.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
from typing import Any

from boxmunge_cli.exitcodes import CONNECTION, FAILURE, SSH_CONNECTION_FAILED


def build_ssh_cmd(config: dict[str, Any], command: str, *args: str,
                  batch: bool = False, tty: bool = False) -> list[str]:
    """Build an SSH command list from config and arguments.

    batch: never prompt (for callers with no person at a terminal).
    tty: give the remote command a terminal (-t), so it can ask the
    operator here.
    """
    return [
        "ssh",
        "-p", str(config["port"]),
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=15",
        *(["-o", "BatchMode=yes"] if batch else []),
        *(["-t"] if tty else []),
        "--",
        f"{config['user']}@{config['server']}",
        shlex.join([command, *args]),
    ]


def scp_host(server: str) -> str:
    """scp needs an IPv6 address in brackets (ssh does not)."""
    return f"[{server}]" if ":" in server else server


def build_scp_cmd(config: dict[str, Any], local_path: str) -> list[str]:
    """Build an SCP upload command list.

    -O selects the legacy scp protocol. The deploy user has no SFTP
    subsystem, and since OpenSSH 9 plain scp uses SFTP, so uploads need -O
    (available since OpenSSH 8.7).
    """
    return [
        "scp", "-O",
        "-P", str(config["port"]),
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=15",
        "--",
        local_path,
        f"{config['user']}@{scp_host(config['server'])}:",
    ]


HOST_KEY_HELP = (
    "The server's SSH host key is not trusted by this machine, or it has changed. "
    "Nothing was sent. If you ran 'boxmunge server-setup' from this machine, run "
    "it against the same name; otherwise compare the key's fingerprint with the "
    "one your VPS provider shows (or 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' "
    "on the server's console) and record it with:\n"
    "  ssh -o StrictHostKeyChecking=ask -p {port} {user}@{server} true\n"
    "If ssh reported that the key CHANGED, do not continue until you know why; once "
    "you do, remove the old entry with: ssh-keygen -R '{pattern}'"
)


def host_pattern(host: str, port: int) -> str:
    """How known_hosts names host:port (no brackets for port 22)."""
    return host if port == 22 else f"[{host}]:{port}"


def host_key_help(config: dict[str, Any]) -> str:
    return HOST_KEY_HELP.format(**config, pattern=host_pattern(config["server"], config["port"]))


def _exit_code(returncode: int) -> int:
    """ssh's own failure (255) becomes CONNECTION; anything else is the remote's."""
    return CONNECTION if returncode == SSH_CONNECTION_FAILED else returncode


def run_ssh(config: dict[str, Any], command: str, *args: str, tty: bool = False,
            stdin_bytes: bytes | None = None, forward_stdin: bool = False) -> int:
    """Execute an SSH command. Returns the remote exit code (4 if ssh failed).

    ssh forwards its stdin to the remote command, so the remote command
    reads: stdin_bytes (then end of file), for a value that must be in no
    process's argv; this CLI's own stdin with tty (a person answers the
    server) or forward_stdin (a passthrough command may read it); else
    nothing, so a command never consumes input meant for a later one.
    """
    if stdin_bytes is not None:
        stdin = {"input": stdin_bytes}
    elif tty or forward_stdin:
        stdin = {}
    else:
        stdin = {"stdin": subprocess.DEVNULL}
    result = subprocess.run(build_ssh_cmd(config, command, *args, tty=tty),
                            check=False, **stdin)
    return _exit_code(result.returncode)


# How OpenSSH older than 8.7 rejects -O.
_NO_LEGACY_FLAG = ("unknown option -- O", "illegal option -- O")


def run_scp(config: dict[str, Any], local_path: str) -> int:
    """Upload a file via SCP. Returns the exit code."""
    result = subprocess.run(build_scp_cmd(config, local_path), check=False,
                            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    sys.stderr.write(result.stderr)
    if result.returncode != 0 and any(m in result.stderr for m in _NO_LEGACY_FLAG):
        print("ERROR: this scp does not support -O (the legacy scp protocol), which "
              "uploads to the boxmunge deploy user require. Upgrade OpenSSH to 8.7 or "
              "newer.", file=sys.stderr)
        return FAILURE
    return _exit_code(result.returncode)
