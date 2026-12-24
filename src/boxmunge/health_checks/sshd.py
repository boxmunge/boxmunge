# SPDX-License-Identifier: Apache-2.0
"""Health check: is boxmunge's sshd drop-in installed as this release ships it?

install.sh (bootstrap/sshd-hardening.sh) installs the package's
sshd/00-boxmunge.conf as /etc/ssh/sshd_config.d/00-boxmunge.conf and proves
sshd enforces it. Without it a cloud image's drop-in turns password logins
back on, and deploy's key could forward the Docker socket past the
restricted shell, so a missing file is an error. A file that differs from
this release's copy is judged by what sshd enforces: a box rolled back from a
later release keeps that release's drop-in, which still enforces everything
this one needs.

The file alone does not say what sshd does with it: AcceptEnv values add up
across Match blocks, so a later drop-in can widen what deploy accepts, and a
drop-in sorting before it could drop the ForceCommand that keeps an SFTP
subsystem (internal-sftp) from serving deploy past the restricted shell. The
second check asks sshd (`sshd -T`, root only) for deploy's effective
settings.
"""
from __future__ import annotations

import os
import pwd
import subprocess
from importlib.resources import files
from pathlib import Path

from boxmunge.commands.health_cmd import HealthCheck

NAME = "sshd-hardening"
ENV_NAME = "sshd-deploy-env"
SSHD = "/usr/sbin/sshd"
# What `sshd -T` must report, as bootstrap/sshd-hardening.sh checks (a test
# keeps the two lists equal). Every account gets AUTH; deploy gets the rest.
AUTH = ("PasswordAuthentication no", "KbdInteractiveAuthentication no",
        "PermitRootLogin no")
FORWARDING = ("X11Forwarding no", "AllowTcpForwarding no",
              "AllowStreamLocalForwarding no", "AllowAgentForwarding no",
              "PermitTunnel no", "GatewayPorts no")
SESSION = ("PermitUserEnvironment no",)
# The files rendered from the access store (access/keys_file.py), and no other.
KEY_FILES = "/etc/boxmunge/ssh/deploy.keys /opt/boxmunge/env-active/project.keys"
DEPLOY_ONLY = ("DisableForwarding yes", "PermitUserRC no",
               "ForceCommand /opt/boxmunge/bin/boxmunge-shell", "ExposeAuthInfo yes",
               f"AuthorizedKeysFile {KEY_FILES}", "AuthorizedKeysCommand none")
DEPLOY_ACCEPTENV = ("COLORTERM", "LANG", "LC_*", "NO_COLOR")
DEPLOY_FORCECOMMAND = "/opt/boxmunge/bin/boxmunge-shell"
INSTALLED = Path("/etc/ssh/sshd_config.d/00-boxmunge.conf")
_FIX = ("re-run the installer as root (`sudo bash boxmunge-install.sh`, from this "
        "version's GitHub release); it rewrites the file and checks sshd enforces it")


def shipped_dropin() -> str:
    return files("boxmunge").joinpath("sshd/00-boxmunge.conf").read_text()


def check_sshd_hardening(installed: Path = INSTALLED, run=subprocess.run) -> HealthCheck:
    try:
        text = installed.read_text()
    except FileNotFoundError:
        return HealthCheck(NAME, "error", f"{installed} is missing: {_FIX}")
    except (OSError, UnicodeDecodeError) as e:
        return HealthCheck(NAME, "error", f"cannot read {installed} ({e}): {_FIX}")
    if text == shipped_dropin():
        return HealthCheck(NAME, "ok", f"{installed} as shipped")
    if os.geteuid() != 0:
        return HealthCheck(NAME, "warn",
                           f"{installed} differs from the copy this release ships; "
                           f"root's health timer checks what sshd enforces")
    differs = f"{installed} differs from the copy this release ships"
    try:
        missing = _ineffective(run)
    except _SshdFailed as e:
        return HealthCheck(NAME, "warn" if isinstance(e, _SshdSilent) else "error",
                           f"{differs}, and {e}: {_FIX}")
    if missing:
        return HealthCheck(NAME, "error",
                           f"{differs}, and sshd does not enforce {'; '.join(missing)}: {_FIX}")
    return HealthCheck(NAME, "warn",
                       f"{differs}, but sshd still enforces every setting this release "
                       f"needs. This is expected after a rollback from a later release; "
                       f"to install this release's copy: {_FIX}")


class _SshdFailed(Exception):
    pass


class _SshdSilent(_SshdFailed):
    """No answer at all, on a busy box say: it tells nothing about the settings, so it only warns."""


def _effective(run, user: str) -> list[str]:
    """sshd's effective settings for `user`, one lower-cased line each."""
    try:
        result = run([SSHD, "-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"],
                     capture_output=True, text=True, check=False, timeout=30)
    except subprocess.TimeoutExpired as e:
        raise _SshdSilent(f"`{SSHD} -T` did not answer for {user} within {e.timeout:g}s") from e
    except OSError as e:
        raise _SshdSilent(f"`{SSHD} -T` could not be run for {user} ({e})") from e
    if result.returncode != 0:
        raise _SshdFailed(f"`sshd -T` failed for {user} "
                          f"({result.stderr.strip() or result.returncode})")
    return result.stdout.splitlines()


def _ineffective(run) -> list[str]:
    """The settings sshd does not give deploy and supervisor, as the installer proves them."""
    deploy = _effective(run, "deploy")
    missing = [f"deploy: {s}" for s in AUTH + FORWARDING + SESSION + DEPLOY_ONLY
               if s.lower() not in deploy]
    supervisor = _effective(run, "supervisor")
    missing += [f"supervisor: {s}" for s in AUTH if s.lower() not in supervisor]
    if _accepted(deploy) != list(DEPLOY_ACCEPTENV):
        missing.append("deploy: AcceptEnv " + " ".join(DEPLOY_ACCEPTENV) + " and nothing more")
    return missing


def _accepted(lines: list[str]) -> list[str]:
    return sorted(line.split(" ", 1)[1] for line in lines if line.startswith("acceptenv "))


def _keys_note(lines: list[str]) -> str | None:
    """A warning when sshd reads deploy's keys from anywhere but KEY_FILES."""
    read = [line.split(" ", 1)[1] for line in lines if line.startswith("authorizedkeysfile ")]
    if not read or read[0] == KEY_FILES:
        return None
    try:
        pwd.getpwnam("deploy")
    except KeyError:
        return None
    return (f"sshd reads deploy's keys from {read[0]}, not {KEY_FILES}: keys added or revoked "
            f"in the access file change nothing while this is so")


def check_sshd_deploy_env(run=subprocess.run) -> HealthCheck:
    if os.geteuid() != 0:
        return HealthCheck(ENV_NAME, "skip",
                           "needs root to ask sshd; root's health timer checks it")
    try:
        lines = _effective(run, "deploy")
    except _SshdFailed as e:  # it could not tell: no sign of a widened setting
        return HealthCheck(ENV_NAME, "warn",
                           f"{e}, so deploy's effective settings could not be checked. "
                           f"`sudo sshd -t` names a config error; otherwise {_FIX}")
    accepted = _accepted(lines)
    problems = []
    if tuple(accepted) != DEPLOY_ACCEPTENV:
        problems.append(f"deploy accepts {', '.join(accepted) or 'nothing'} from clients, "
                        f"not exactly {', '.join(DEPLOY_ACCEPTENV)}")
    if "permituserenvironment no" not in lines:
        problems.append("PermitUserEnvironment is not no")
    forced = [line.split(" ", 1)[1] for line in lines if line.startswith("forcecommand ")]
    if forced != [DEPLOY_FORCECOMMAND]:
        problems.append(f"ForceCommand is {', '.join(forced) or 'unset'}, not "
                        f"{DEPLOY_FORCECOMMAND}, so a session (an SFTP subsystem) can "
                        f"bypass deploy's restricted shell")
    if problems:
        return HealthCheck(ENV_NAME, "error",
                           "; ".join(problems) + ". Remove the sshd setting that widens it "
                           "(`sudo sshd -T -C user=deploy,host=localhost,addr=127.0.0.1` "
                           "shows the result) and reload sshd; install.sh refuses such a "
                           "box, so this changed after install")
    note = _keys_note(lines)
    if note:
        return HealthCheck(ENV_NAME, "warn", note)
    return HealthCheck(ENV_NAME, "ok", "deploy accepts only LANG, LC_*, COLORTERM, NO_COLOR; "
                                       "every deploy session runs the restricted shell")
