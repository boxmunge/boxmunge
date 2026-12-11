# SPDX-License-Identifier: Apache-2.0
"""Enable the UI through the existing supervisor SSH/sudo transport."""
import argparse
import subprocess
import sys

from boxmunge_cli.exitcodes import CliExit, CONNECTION
from boxmunge_cli.server_setup.remote import Target, default_known_hosts
from boxmunge_cli.server_setup.validate import dns_hostname, login_user, ssh_host
from boxmunge_cli.ssh import _exit_code


def _port(value):
    try:
        port = int(value)
        if 1 <= port <= 65535:
            return port
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("SSH port must be between 1 and 65535")


def _enable(args):
    try:
        host = dns_hostname(args.host)
        target = Target(login_user(args.user), ssh_host(args.server), args.port, default_known_hosts())
    except ValueError as exc:
        raise CliExit(2, str(exc)) from exc
    if target.user == "deploy":
        raise CliExit(2, "UI enable needs a supervisor SSH account with passwordless sudo; deploy cannot enable it.")
    command = target.ssh(["boxmunge-server", "ui", "enable", host], sudo=True)
    if sys.stdin is not None and sys.stdin.isatty():
        command.insert(1, "-t")
    try:
        return _exit_code(subprocess.run(command, check=False).returncode)
    except OSError as exc:
        raise CliExit(CONNECTION, f"Cannot reach the supervisor over SSH: {exc}") from exc


def register(subparsers):
    parser = subparsers.add_parser("ui", help="Turn on the optional UI through supervisor SSH")
    commands = parser.add_subparsers(dest="ui_command", required=True)
    enable = commands.add_parser("enable", help="Check DNS, install the pinned starter and print enrollment",
                                description="Run sudo boxmunge-server ui enable over supervisor SSH. "
                                "The UI stays off until explicitly enabled. If this server release has no "
                                "published starter pin, it refuses without changing state and gives manual steps.")
    enable.add_argument("host", help="Passkey authentication hostname (for example auth.example.com)")
    enable.add_argument("--server", required=True, help="Box SSH hostname or IP address")
    enable.add_argument("--port", type=_port, default=922, help="SSH port (default 922)")
    enable.add_argument("--user", default="supervisor", help="SSH account with passwordless sudo (default supervisor)")
    enable.set_defaults(func=_enable)
