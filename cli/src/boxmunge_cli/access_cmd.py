# SPDX-License-Identifier: Apache-2.0
"""access: who may work on the box, run on the server as `access <verb>`.

One thing happens here. With --new, `add` and `request key` make the key pair on
this machine and send only its public line. The private key stays in a directory
that only you can read, and its path is printed to hand over.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from boxmunge_cli.exitcodes import FAILURE, USAGE, CliExit
from boxmunge_cli.remote_cmds import connect
from boxmunge_cli.ssh import run_ssh
from boxmunge_cli.ulid import generate_ulid

NEW = "--new"
SINCE = "'access'"                       # handshake.FEATURE_SINCE


def _directory() -> Path:
    """The private directory for the keys made here: yours, and closed to others."""
    directory = Path.home() / ".config" / "boxmunge" / "keys"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    found = directory.lstat()
    if not directory.is_dir() or directory.is_symlink() or found.st_uid != os.getuid() or found.st_mode & 0o077:
        raise CliExit(FAILURE, f"{directory} must be your own directory with mode 0700. No key was made. "
                               f"Fix it with: chmod 700 '{directory}'")
    return directory


def _new_key() -> tuple[Path, str]:
    """A new key pair: the private key's path, and the public line."""
    private = _directory() / f"boxmunge-{generate_ulid().lower()}"
    try:
        made = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "boxmunge", "-f", str(private)],
                              check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as e:
        raise CliExit(FAILURE, f"Cannot run ssh-keygen: {e}. No key was made.") from e
    if made.returncode != 0:
        raise CliExit(FAILURE, f"ssh-keygen could not make a key: {made.stderr.strip()}")
    return private, Path(f"{private}.pub").read_text(encoding="utf-8").strip()


def _takes_new(args: list[str]) -> bool:
    return args[:1] == ["add"] or args[:2] == ["request", "key"]


def _cmd_access(args: argparse.Namespace) -> int:
    sent = [args.verb, *args.args]
    if NEW not in sent:
        return run_ssh(connect(features=(SINCE,)), "access", *sent)
    if not _takes_new(sent) or sent.count(NEW) > 1:
        raise CliExit(USAGE, "--new is given once, to 'access add' or 'access request key'.")
    if "--public-key" in sent:
        raise CliExit(USAGE, "Give --new, or --public-key with a key that exists, not both.")
    config = connect(features=(SINCE,))
    private, public = _new_key()
    at = sent.index(NEW)
    code = run_ssh(config, "access", *sent[:at], "--public-key", public, *sent[at + 1:])
    if code == 0:
        print(f"The private key is on this machine only, without a passphrase:\n  {private}\n"
              "Give that file to whoever will use the key, over a private channel.")
    else:
        print(f"ERROR: the server did not confirm this key. It is kept at {private}, in case the server did add it: "
              "'boxmunge access whoami' shows the keys, and 'boxmunge access requests' the requests. "
              "Delete it and its .pub file if it is in neither.", file=sys.stderr)
    return code


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "access", help="Give a project key, ask for access, or see who has it",
        description="Run 'access <verb>' on the server with your key. 'whoami' shows what your key may do; "
                    "'request' asks the owner for access and 'requests' lists what was asked; the owner's "
                    "'add <project> --label TEXT' makes a project key and 'revoke ID' ends one. "
                    "With --new, 'add' and 'request key' make the key pair on this machine: the private key is "
                    "never sent. 'boxmunge remote help access' shows every option. "
                    "Needs boxmunge-server 0.14.1 or newer.")
    p.add_argument("verb", help="whoami, request, requests, add or revoke")
    p.add_argument("args", nargs=argparse.REMAINDER, metavar="...", help="The verb's own arguments")
    p.set_defaults(func=_cmd_access)
