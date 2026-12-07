# SPDX-License-Identifier: Apache-2.0
"""A stand-in for root's backup signer, for every test not marked `real_signer`.

The real signer is root's, reached through sudo (signer_client); no test
box has it. Here signer_client.check and signer_client.sign answer
in-process: sign hashes the temp and signs a real statement with one key
made for the session by ssh-keygen, so every sidecar a backup publishes in
a test verifies with backup_signing.verify against `FakeSigner.trusted`.
A test makes it refuse by setting `fail_check` or `fail_sign` to a
SignerError (or a callable raising one), makes it sign the wrong thing
with `tamper`, and reads what it was asked in `checks` and `signed`.
snapshot_publish checks each signature it is given with ssh-keygen. Tests of signer_client itself are marked
`real_signer`.

ssh-keygen runs through subprocess.Popen as it was when this plugin
loaded: many tests replace subprocess.run (or Popen) with a fake that
refuses any command it does not expect, and the signer is not theirs.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import signer_client, snapshot_publish, ssh_signing
from boxmunge.backup_signing import (
    FORMAT_VERSION, NAMESPACE, PublicKey, Statement, canonical, encode_sidecar,
    new_box_id, project_scope, public_from_ssh_blob,
)
from boxmunge.backup_signing_key import utc_text
from boxmunge.paths import BoxPaths
from boxmunge.signer_client import SignerError, SignerInfo

_POPEN = subprocess.Popen


def _ssh_keygen(args: list[str], stdin: bytes = b"") -> bytes:
    exe = shutil.which("ssh-keygen")
    assert exe is not None, "the fake backup signer needs ssh-keygen (OpenSSH)"
    with _POPEN([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE) as proc:
        out, err = proc.communicate(stdin, timeout=30)
    assert proc.returncode == 0, f"ssh-keygen {args[0]} failed: {err!r}"
    return out


def _verify(ssh_public_line: str, sig_b64: str, message: bytes, namespace: str) -> bool:
    """ssh_signing.verify's answer, made with the real subprocess.Popen."""
    with tempfile.TemporaryDirectory() as d:
        allowed, sig = Path(d) / "allowed", Path(d) / "sig"
        allowed.write_text(f'{ssh_signing.PRINCIPAL} namespaces="{namespace}" '
                           f'{ssh_public_line}\n')
        sig.write_bytes(ssh_signing.armor(sig_b64))
        exe = shutil.which("ssh-keygen")
        assert exe is not None
        with _POPEN([exe, "-Y", "verify", "-f", str(allowed), "-I", ssh_signing.PRINCIPAL,
                     "-n", namespace, "-s", str(sig)], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            proc.communicate(message, timeout=30)
        return proc.returncode == 0


def _sign(key_path: Path, message: bytes) -> str:
    """ssh_signing.sign's answer, made with the real subprocess.run."""
    armour = _ssh_keygen(["-Y", "sign", "-f", str(key_path), "-n", NAMESPACE,
                          "-O", "hashalg=sha512"], message)
    return "".join(armour.decode("ascii").strip().splitlines()[1:-1])


class _SessionKey:
    """One signing key for the session, made by the first test that signs."""

    def __init__(self, directory: Callable[[], Path]) -> None:
        self._directory = directory
        self._made: tuple[Path, PublicKey] | None = None

    def get(self) -> tuple[Path, PublicKey]:
        if self._made is None:
            path = self._directory() / "backup-signing.key"
            _ssh_keygen(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path)])
            blob = ssh_signing.private_key_public_blob(path.read_bytes())
            self._made = (path, public_from_ssh_blob(blob))
        return self._made


@dataclass
class FakeSigner:
    session_key: _SessionKey
    box: str
    fail_check: SignerError | None = None
    fail_sign: SignerError | Callable[[Path], None] | None = None
    tamper: Callable[[Statement], Statement] | None = None   # a signer defect
    checks: int = 0
    signed: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def key(self) -> PublicKey:
        return self.session_key.get()[1]

    @property
    def trusted(self) -> dict[str, PublicKey]:
        return {self.key.text: self.key}

    def check(self, paths: BoxPaths) -> SignerInfo:
        self.checks += 1
        if self.fail_check is not None:
            raise self.fail_check
        return SignerInfo(box=self.box, fingerprint=self.key.fingerprint,
                          public_key=self.key.text)

    def sign(self, paths: BoxPaths, project: str, temp: str, final: str) -> bytes:
        self.signed.append((project, temp, final))
        where = paths.project_backups(project) / temp
        if callable(self.fail_sign):
            self.fail_sign(where)
        elif self.fail_sign is not None:
            raise self.fail_sign
        with os.fdopen(os.open(where, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
            data = f.read()
        now = utc_text()
        stmt = Statement(v=FORMAT_VERSION, scope=project_scope(project), name=final,
                         sha256=hashlib.sha256(data).hexdigest(), size=len(data), box=self.box,
                         created=now, adopted=False, signed_at=now)
        if self.tamper is not None:
            stmt = self.tamper(stmt)
        text = canonical(stmt)
        sig = _sign(self.session_key.get()[0], text.encode("ascii"))
        return encode_sidecar(text, self.key, sig)


@pytest.fixture(scope="session")
def _fake_signer_key(tmp_path_factory) -> _SessionKey:
    return _SessionKey(lambda: tmp_path_factory.mktemp("fake-signer"))


@pytest.fixture(autouse=True)
def fake_signer(request, monkeypatch, _fake_signer_key) -> FakeSigner | None:
    """The fake signer, in place of signer_client's check and sign."""
    if request.node.get_closest_marker("real_signer"):
        return None
    fake = FakeSigner(session_key=_fake_signer_key, box=new_box_id())
    monkeypatch.setattr(signer_client, "check", fake.check)
    monkeypatch.setattr(signer_client, "sign", fake.sign)
    real_statement = snapshot_publish.signed_statement

    def signed_statement(raw, info):
        with patch.object(ssh_signing, "verify", _verify):
            return real_statement(raw, info)
    monkeypatch.setattr(snapshot_publish, "signed_statement", signed_statement)
    return fake
