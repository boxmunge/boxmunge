# SPDX-License-Identifier: Apache-2.0
"""Which address, if any, the new server exempts from its automatic bans.

The address offered is the one the server itself sees this connection come
from (sshd's SSH_CONNECTION), never one a lookup service reports. Every way
through says what was decided: nothing is trusted, or left out, silently.
"""

from __future__ import annotations

import subprocess
import tarfile

from boxmunge_cli.server_setup import validate
from boxmunge_cli.server_setup.args import ServerSetupArgs
from boxmunge_cli.server_setup.release import VerifiedInstaller
from boxmunge_cli.server_setup.remote import Target

# The first server release whose installer takes --trust-ip; an older one
# refuses the flag and stops.
TRUST_IP_SINCE = "0.14.1"
ADD_LATER = "sudo boxmunge-server trust-ip add <ip>"


def _version(tag: str) -> tuple[int, ...]:
    return tuple(int(part) for part in tag.removeprefix("v").split("."))


def _bundle_takes_it(path: str) -> bool:
    """Whether a local bundle's installer knows the flag (it has no tag to go by)."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                if member.isfile() and member.name.endswith("/bootstrap/init-host.sh"):
                    script = tar.extractfile(member)
                    return script is not None and b"--trust-ip)" in script.read()
    except (OSError, EOFError, tarfile.TarError):
        pass   # the upload or the install says what is wrong with the bundle
    return False


def seen_address(target: Target) -> str | None:
    """The address the server sees us connect from, or None. Asked without
    sudo, which drops SSH_CONNECTION."""
    result = subprocess.run(target.ssh(["sh", "-c", 'printf "%s" "$SSH_CONNECTION"']),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    fields = result.stdout.split()
    if result.returncode != 0 or len(fields) != 4:
        return None
    try:
        return validate.trusted_ip(fields[0])
    except ValueError:
        return None


def _ask(address: str) -> bool:
    while True:
        answer = input(f"Trust your current IP {address} and exclude it from automatic bans? "
                       "[Y/n] ").strip().lower()
        if answer in ("", "y", "yes"):
            return True
        if answer in ("n", "no"):
            return False


def choose_trusted_ip(target: Target, setup_args: ServerSetupArgs,
                      installer: VerifiedInstaller | None) -> str | None:
    """The address to pass to the installer as --trust-ip, or None."""
    takes_it = (_version(installer.tag) >= _version(TRUST_IP_SINCE) if installer is not None
                else _bundle_takes_it(setup_args.local_bundle or ""))
    if not takes_it:
        asked = f"{setup_args.trust_ip} was NOT trusted" if setup_args.trust_ip else "none"
        print(f"\nTrusted address: {asked}. This release cannot exempt an address from automatic "
              f"bans during setup (boxmunge {TRUST_IP_SINCE} and newer can). Once the server runs "
              f"one that does: {ADD_LATER}")
        return None
    if setup_args.trust_ip is not None:
        print(f"\nTrusted address: {setup_args.trust_ip} (exempt from automatic bans)")
        return setup_args.trust_ip
    if setup_args.yes:
        print("\nTrusted address: none (--yes trusts no address by itself). Pass --trust-ip IP, "
              f"or later on the server: {ADD_LATER}")
        return None
    address = seen_address(target)
    if address is None:
        print("\nTrusted address: none (the server did not say which address you connect from). "
              f"Later, on the server: {ADD_LATER}")
        return None
    print("\nThe server bans addresses that look like scanners or password guessers, on every "
          "port, SSH included.\nTrust yours only if it is your own: everyone behind it is exempt, "
          "so not on a VPN, a jump host\nor public Wi-Fi. A home address can change; "
          "`trust-ip` on the server updates the list.")
    if _ask(address):
        print(f"Trusted address: {address}")
        return address
    print(f"Trusted address: none. Later, on the server: {ADD_LATER}")
    return None
