# SPDX-License-Identifier: Apache-2.0
"""How callers reach the signer (signer_client): deploy through sudo, root
directly without any SUDO_* variable, and every failure named with its fix.

The wrapper is stood in for by a fake subprocess.run that does what
bin/boxmunge-backup-sign does: env -i, passing on SUDO_UID alone, then the
entry as root."""
from __future__ import annotations

import os
import subprocess

import pytest

from boxmunge import backup_sign_entry, signer_client
from boxmunge.backup_signing import parse_sidecar
from boxmunge.backup_signing_key import ensure

pytestmark = pytest.mark.real_signer

P = "myapp"
TEMP = ".encrypt-0123456789ab.tmp"
FINAL = "myapp-2026-12-01T020000-0a1b2c3d-predeploy.tar.gz.age"
ME = os.getuid()


@pytest.fixture
def box(paths):
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    ensure(paths)
    paths.project_backups(P).mkdir(parents=True)
    (paths.project_backups(P) / TEMP).write_bytes(b"ciphertext")
    return paths


@pytest.fixture
def calls(box, monkeypatch, capfd):
    """Every run's argv and env; the wrapper's behaviour behind it."""
    seen: list[tuple[list[str], dict | None]] = []
    real = subprocess.run
    wrapper = str(box.backup_sign_wrapper)

    def run(argv, **kwargs):
        if wrapper not in argv:   # ssh-keygen, run by the signer itself
            return real(argv, **kwargs)
        env = kwargs["env"]
        seen.append((argv, env))
        args = argv[3:] if argv[0] == "sudo" else argv[1:]
        passed = {} if env is None else env
        if argv[0] == "sudo":   # sudo resets the environment and sets SUDO_UID itself
            passed = {"SUDO_UID": str(ME)}
        wrapper_env = {k: v for k, v in passed.items() if k == "SUDO_UID"}
        rc = backup_sign_entry.run(args, wrapper_env, box, 0)
        out, err = capfd.readouterr()
        return subprocess.CompletedProcess(argv, rc, out.encode(), err.encode())
    monkeypatch.setattr(signer_client.subprocess, "run", run)
    return seen


def test_root_env_drops_every_sudo_variable() -> None:
    env = {"PATH": "/bin", "SUDO_UID": "1001", "SUDO_USER": "supervisor", "SUDO_COMMAND": "x"}
    assert signer_client.root_env(env) == {"PATH": "/bin"}


def test_root_reached_by_a_supervisors_sudo_signs_as_root(box, calls, monkeypatch) -> None:
    """`sudo boxmunge prod-deploy` leaves the supervisor's SUDO_UID in root's
    environment; passed on, the signer would log the supervisor as the caller."""
    monkeypatch.setattr(signer_client, "running_as_root", lambda: True)
    monkeypatch.setenv("SUDO_UID", str(ME + 1))
    monkeypatch.setenv("SUDO_USER", "supervisor")
    sidecar = signer_client.sign(box, P, TEMP, FINAL)
    assert parse_sidecar(sidecar)
    argv, env = calls[0]
    assert argv == [str(box.backup_sign_wrapper), "sign", P, TEMP, FINAL]
    assert env is not None and not any(k.startswith("SUDO_") for k in env)
    assert "for root (uid 0)" in box.log_file.read_text()


def test_deploy_goes_through_sudo_without_a_prompt(box, calls, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: False)
    info = signer_client.check(box)
    assert calls[0][0] == ["sudo", "-n", str(box.backup_sign_wrapper), "check"]
    assert info.fingerprint.startswith("SHA256:") and len(info.box) == 26


def test_a_sudo_refusal_names_install_sudoers(box, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: False)
    monkeypatch.setattr(signer_client.subprocess, "run", lambda argv, **_k: (
        subprocess.CompletedProcess(argv, 1, b"", b"sudo: a password is required\n")))
    with pytest.raises(signer_client.SignerError) as e:
        signer_client.check(box)
    assert "install-sudoers" in e.value.fix and "backup signer" in e.value.cause


def test_a_signer_refusal_carries_its_reason(box, calls, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: True)
    box.backup_signing_key.chmod(0o644)
    with pytest.raises(signer_client.SignerError) as e:
        signer_client.sign(box, P, TEMP, FINAL)
    assert "boxmunge-backup-sign: key:" in e.value.cause and "exit 78" in e.value.cause
    assert "signing key" in e.value.fix


def test_a_missing_wrapper_says_the_installer_writes_it(box, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: True)

    def missing(argv, **_k):
        raise FileNotFoundError(2, "No such file or directory")
    monkeypatch.setattr(signer_client.subprocess, "run", missing)
    with pytest.raises(signer_client.SignerError, match="installer writes it"):
        signer_client.check(box)


def test_a_timeout_is_a_signer_error(box, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: True)

    def slow(argv, **kwargs):
        assert kwargs["timeout"] > backup_sign_entry.time_limit(len(b"ciphertext"))
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
    monkeypatch.setattr(signer_client.subprocess, "run", slow)
    with pytest.raises(signer_client.SignerError, match="did not answer"):
        signer_client.sign(box, P, TEMP, FINAL)


def test_output_that_is_not_a_sidecar_is_refused(box, monkeypatch) -> None:
    monkeypatch.setattr(signer_client, "running_as_root", lambda: True)
    monkeypatch.setattr(signer_client.subprocess, "run", lambda argv, **_k: (
        subprocess.CompletedProcess(argv, 0, b"not json", b"")))
    with pytest.raises(signer_client.SignerError, match="not a signature file"):
        signer_client.sign(box, P, TEMP, FINAL)
