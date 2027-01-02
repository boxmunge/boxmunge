# SPDX-License-Identifier: Apache-2.0
"""Running a command the way the deploy shell runs it.

The deploy shell hands its commands only the variables below. Code that
runs on the host from a project is deploy's (TRUST_MODEL.md): the
manifest's pre_deploy hook, and git in the project's repository, whose
config can run filters. It gets the same environment, and when boxmunge
runs as root (an operator's sudo) it drops to deploy rather than run as root.
"""
from __future__ import annotations

import os
import pwd
import signal
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from boxmunge.fs_walk import running_as_root

# Variables the shell passes on to the commands it runs. Anything else an SSH
# client got through (BASH_ENV, ENV, PYTHONPATH...) could run code in one of
# those commands before it does its job, so it is dropped here. This cannot
# undo what already acted when /bin/sh and python started this shell: the
# dynamic loader's LD_PRELOAD, LD_LIBRARY_PATH or GCONV_PATH. Against those
# the boundary is sshd, which accepts only LANG, LC_*, COLORTERM and NO_COLOR
# from deploy (src/boxmunge/sshd/00-boxmunge.conf, checked by install.sh and
# `health`). The proxy and TZ variables are machine-wide settings (pam_env)
# that deploy's outbound calls (image pulls, version checks) rely on.
KEPT_ENV = frozenset({"TERM", "LANG", "COLORTERM", "NO_COLOR",
                      "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SSH_ORIGINAL_COMMAND",
                      "SSH_USER_AUTH",   # the file naming the key that opened the session
                      "http_proxy", "https_proxy", "no_proxy",
                      "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "TZ"})
SHELL_PATH = "/usr/local/bin:/usr/bin:/bin"


class NoDeployUser(RuntimeError):
    """Root was asked to run deploy's code and there is no deploy user."""


def shell_environment(source: Mapping[str, str], account: pwd.struct_passwd) -> dict[str, str]:
    """KEPT_ENV and LC_* from `source`, account variables, and fixed Python settings."""
    env = {name: value for name, value in source.items()
           if name in KEPT_ENV or name.startswith("LC_")}
    env.update(PATH=SHELL_PATH, HOME=account.pw_dir, USER=account.pw_name,
               LOGNAME=account.pw_name, SHELL=account.pw_shell,
               PYTHONSAFEPATH="1", PYTHONDONTWRITEBYTECODE="1")
    return env


def deploy_account() -> pwd.struct_passwd:
    """The deploy user. Raises NoDeployUser on a host without one."""
    try:
        return pwd.getpwnam("deploy")
    except KeyError as e:
        raise NoDeployUser("running as root, deploy's code runs as the deploy user, "
                           "and this host has no deploy user") from e


def deploy_spawn_args(*, supplementary_groups: bool) -> dict[str, Any]:
    """subprocess arguments that run a command as the deploy shell would.

    As root they switch to deploy's uid and gid, and to deploy's
    supplementary groups (docker, for a hook) or none. Either way the
    command gets the shell's environment, no stdin, and its own session:
    without a controlling terminal it cannot push input into the terminal
    of a root operator (TIOCSTI). Raises NoDeployUser as root with no
    deploy user, rather than run the command as root.
    """
    if not running_as_root():
        return {"env": shell_environment(os.environ, pwd.getpwuid(os.getuid())),
                "stdin": subprocess.DEVNULL, "start_new_session": True}
    account = deploy_account()
    groups = os.getgrouplist(account.pw_name, account.pw_gid) if supplementary_groups else []
    return {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": groups,
            "env": shell_environment(os.environ, account),
            "stdin": subprocess.DEVNULL, "start_new_session": True}


def run_as_deploy(argv: Sequence[str], cwd: Path, *, supplementary_groups: bool,
                  timeout: float | None = None,
                  check: bool = True) -> subprocess.CompletedProcess:
    """Run argv with deploy_spawn_args, capturing its output as text.

    In its own session, a terminal's Ctrl-C or hangup reaches only
    boxmunge, so whatever stops boxmunge here (an interrupt, a timeout, an
    error) first kills the command's whole process group: nothing it
    started keeps running after the project lock is released. Raises
    TimeoutExpired, CalledProcessError on a non-zero exit when `check`,
    NoDeployUser, or OSError when the command cannot start.
    """
    proc = subprocess.Popen(list(argv), shell=False, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            **deploy_spawn_args(supplementary_groups=supplementary_groups))
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # the group has already gone
        proc.wait()
        raise
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, proc.args, stdout, stderr)
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)


_STDERR_KEPT = 64 * 1024


class OverLimit(RuntimeError):
    """A command wrote more than the caller would read; it was stopped."""


def read_as_deploy(argv: Sequence[str], cwd: Path, *, supplementary_groups: bool,
                   limit: int, timeout: float) -> subprocess.CompletedProcess:
    """run_as_deploy, with stdout read as bytes and at most `limit` of them:
    past that the command's process group is killed and OverLimit raised,
    so nothing more than `limit` bytes is ever held. stderr is kept up to
    64 KiB. Raises TimeoutExpired (the group killed), NoDeployUser or
    OSError as run_as_deploy does."""
    proc = subprocess.Popen(list(argv), shell=False, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            **deploy_spawn_args(supplementary_groups=supplementary_groups))
    try:
        stdout, stderr = _read_bounded(proc, list(argv), limit, timeout)
        proc.wait(timeout=timeout)
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # the group has already gone (macOS: EPERM for a group of zombies)
        proc.wait()
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout,
                                       stderr.decode(errors="replace"))


def _read_bounded(proc: subprocess.Popen, argv: list[str], limit: int,
                  timeout: float) -> tuple[bytes, bytes]:
    import selectors
    import time
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ, out)   # type: ignore[arg-type]
        sel.register(proc.stderr, selectors.EVENT_READ, err)   # type: ignore[arg-type]
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            for key, _ in sel.select(remaining):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                elif key.data is out:
                    out += chunk
                    if len(out) > limit:
                        raise OverLimit(f"{argv[0]} wrote more than {limit} bytes")
                elif len(err) < _STDERR_KEPT:
                    err += chunk[:_STDERR_KEPT - len(err)]
    return bytes(out), bytes(err)
