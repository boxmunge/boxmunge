# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing through OpenSSH's ssh-keygen (`-Y sign`, `-Y verify`).

ssh-keygen is on every box (sshd's openssh-client), so signing needs no
Python cryptography library. It runs with a fixed argv, no shell, from /,
with only PATH and LC_ALL in its environment (no SSH_AUTH_SOCK: the key is
always the file, never an agent). The private key is only ever a path, in
root's 0700 directory, which the caller has checked through descriptors; it
is never on the command line as data. The message goes on stdin; for a
verify, the allowed-signers line and the signature go through pipes
(/dev/fd/N), so nothing is written to a temporary file.

The namespace is ssh-keygen's domain separation: a signature made for one
namespace never verifies for another (git's or a file signature).
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

SSH_ENV: Mapping[str, str] = MappingProxyType({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                               "LC_ALL": "C"})
TIMEOUT = 30
PRINCIPAL = "boxmunge"
_ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----"
_ARMOR_END = "-----END SSH SIGNATURE-----"


_PRIVATE_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
_PRIVATE_END = "-----END OPENSSH PRIVATE KEY-----"


class SshKeygenError(Exception):
    """ssh-keygen is missing, or failed to make a key or a signature."""


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


class Wire:
    """SSH wire-format fields, read strictly. Raises ValueError for a short
    read or (end) bytes left over."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def uint32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def string(self) -> bytes:
        return self.take(self.uint32())

    def end(self) -> None:
        if self.at != len(self.data):
            raise ValueError("bytes after the end")


def private_key_public_blob(text: bytes) -> bytes:
    """The public key blob of an unencrypted OpenSSH private key file
    holding one key, which must match the copy in its private section.
    Raises ValueError."""
    lines = text.decode("ascii").strip().splitlines()
    if len(lines) < 3 or lines[0] != _PRIVATE_BEGIN or lines[-1] != _PRIVATE_END:
        raise ValueError("not an OpenSSH private key file")
    wire = Wire(base64.b64decode("".join(lines[1:-1]), validate=True))
    if wire.take(15) != b"openssh-key-v1\0":
        raise ValueError("not an OpenSSH private key")
    if (wire.string(), wire.string(), wire.string(), wire.uint32()) != (b"none", b"none", b"", 1):
        raise ValueError("encrypted, or more than one key")
    public = wire.string()
    private = Wire(wire.string())
    wire.end()
    if private.uint32() != private.uint32():
        raise ValueError("its check numbers differ")
    kind, pub = private.string(), private.string()
    secret = private.string()   # Ed25519: the seed, then the public key again
    if ssh_string(kind) + ssh_string(pub) != public or len(secret) != 64 or secret[32:] != pub:
        raise ValueError("its private part is not the key its header names")
    return public


def _exe() -> str:
    exe = shutil.which("ssh-keygen", path=SSH_ENV["PATH"])
    if exe is None:
        raise SshKeygenError("ssh-keygen is not installed (it comes with OpenSSH): "
                             "apt-get install openssh-client")
    return exe


def _run(args: list[str], *, stdin: bytes = b"", pass_fds: tuple[int, ...] = ()
         ) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run([_exe(), *args], input=stdin, capture_output=True, cwd="/",
                              env=dict(SSH_ENV), pass_fds=pass_fds, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise SshKeygenError(f"ssh-keygen did not finish within {TIMEOUT} seconds") from None


def _failed(what: str, proc: subprocess.CompletedProcess[bytes]) -> SshKeygenError:
    said = " ".join(proc.stderr.decode("utf-8", errors="replace").split())[-300:]
    return SshKeygenError(f"ssh-keygen could not {what} (exit {proc.returncode}): "
                          f"{said or 'it said nothing'}")


def generate(path: Path) -> None:
    """A new unencrypted Ed25519 key at `path` (0600, the caller's), and its
    public half at `path`.pub. Nothing may be at either name yet."""
    proc = _run(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path)])
    if proc.returncode != 0:
        raise _failed(f"make a key at {path}", proc)


def armor(blob_b64: str) -> bytes:
    lines = [blob_b64[i:i + 70] for i in range(0, len(blob_b64), 70)]
    return "\n".join([_ARMOR_BEGIN, *lines, _ARMOR_END, ""]).encode("ascii")


def sign(key_path: Path, message: bytes, namespace: str) -> str:
    """The SSH signature of `message` by the key at `key_path`: its base64
    body (the armour's lines joined). Raises SshKeygenError."""
    proc = _run(["-Y", "sign", "-f", str(key_path), "-n", namespace, "-O", "hashalg=sha512"],
                stdin=message)
    if proc.returncode != 0:
        raise _failed("sign", proc)
    lines = proc.stdout.decode("ascii", errors="replace").strip().splitlines()
    if len(lines) < 3 or lines[0] != _ARMOR_BEGIN or lines[-1] != _ARMOR_END:
        raise SshKeygenError("ssh-keygen -Y sign printed something other than a signature")
    return "".join(lines[1:-1])


def _pipe(data: bytes) -> int:
    """The read end of a pipe already holding `data` (small: under any pipe buffer)."""
    r, w = os.pipe()
    try:
        os.write(w, data)
    finally:
        os.close(w)
    return r


def verify(ssh_public_line: str, sig_b64: str, message: bytes, namespace: str) -> bool:
    """Whether `sig_b64` is a valid `namespace` signature of `message` by
    exactly the key `ssh_public_line` ("ssh-ed25519 AAAA..."). Raises
    SshKeygenError only when ssh-keygen cannot run at all."""
    allowed = _pipe(f'{PRINCIPAL} namespaces="{namespace}" {ssh_public_line}\n'.encode("ascii"))
    try:
        sig = _pipe(armor(sig_b64))
        try:
            proc = _run(["-Y", "verify", "-f", f"/dev/fd/{allowed}", "-I", PRINCIPAL,
                         "-n", namespace, "-s", f"/dev/fd/{sig}"],
                        stdin=message, pass_fds=(allowed, sig))
        finally:
            os.close(sig)
    finally:
        os.close(allowed)
    return proc.returncode == 0
