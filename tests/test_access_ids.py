# SPDX-License-Identifier: Apache-2.0
"""The ids and the public keys of the access files."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.access.ids import (
    KEY_KINDS, IdKind, check_id, format_time, is_id, is_service_id, mint, parse_public_key, parse_time,
    service_id, timer_id,
)

ULID = "01jf0000000000000000000000"


def test_the_prefixes_are_fixed():
    assert {kind.name: kind.value for kind in IdKind} == {
        "PRINCIPAL": "pr", "CREDENTIAL": "cr", "GRANT": "gr", "PROJECT": "pj", "PAIRING": "pa",
        "REQUEST": "rq", "RECEIPT": "ap"}


@pytest.mark.parametrize("kind", IdKind)
def test_a_minted_id_is_lowercase_and_of_its_own_kind_only(kind):
    value = mint(kind)
    assert value == value.lower() and value != mint(kind)
    assert [other for other in IdKind if is_id(other, value)] == [kind]


@pytest.mark.parametrize("value", [
    f"pr_{ULID.upper()}", f"PR_{ULID}", f"pr_{ULID}\n", f" pr_{ULID}", f"pr_{ULID}0", f"pr_{ULID[:-1]}",
    f"pr-{ULID}", ULID, f"pr_8{ULID[1:]}", *(f"pr_{ULID[:-1]}{letter}" for letter in "ilou"),
    f"pr_{ULID[:-1]}٠", "", None, 7, "svc:gate"])
def test_anything_else_is_refused_and_the_field_named(value):
    assert not is_id(IdKind.PRINCIPAL, value)
    with pytest.raises(ValueError, match="grants\\[0\\].principal must be a principal id"):
        check_id(IdKind.PRINCIPAL, value, "grants[0].principal")


def test_service_ids():
    assert service_id("job-worker") == "svc:job-worker"
    assert timer_id("boxmunge-backup") == "svc:timer:boxmunge-backup"
    assert all(map(is_service_id, ("svc:gate", "svc:upgrade-shim", "svc:timer:x")))
    for value in ("gate", "svc:", "svc:other", "svc:timer:", "svc:timer:A", "svc:timer:x\n", "svc:gate\n", None):
        assert not is_service_id(value)
    with pytest.raises(ValueError, match="Unknown platform service 'other'"):
        service_id("other")
    with pytest.raises(ValueError, match="Invalid timer unit"):
        timer_id("x.timer")


def test_times_are_whole_utc_seconds():
    moment = datetime(2026, 1, 31, 10, 0, 0, 999, tzinfo=timezone(timedelta(hours=1)))
    assert format_time(moment) == "2026-01-31T09:00:00Z"
    assert parse_time("2026-01-31T09:00:00Z") == datetime(2026, 1, 31, 9, tzinfo=timezone.utc)
    for value in ("2026-01-31", "2026-02-31T00:00:00Z", "2026-01-31T09:00:00+00:00", "2026-01-31T09:00:00Z\n",
                  datetime(2026, 1, 31), None):
        with pytest.raises(ValueError, match="expires_at must be a quoted UTC time"):
            parse_time(value, "expires_at")
    with pytest.raises(ValueError, match="time zone"):
        format_time(datetime(2026, 1, 31))


def _encoded(*parts: bytes) -> str:
    return base64.b64encode(b"".join(len(part).to_bytes(4, "big") + part for part in parts)).decode()


def test_a_fingerprint_is_the_one_ssh_keygen_prints():
    # ssh-keygen -lf on this public key.
    key = parse_public_key("ssh-ed25519", _encoded(b"ssh-ed25519", bytes(range(32))))
    assert key.line == ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f")
    assert key.fingerprint == "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"


@pytest.mark.parametrize("kind, parts", [
    ("ssh-rsa", (b"\x01\x00\x01", b"\x00" + b"\xff" * 256)),
    ("ecdsa-sha2-nistp256", (b"nistp256", b"\x04" * 65)),
    ("ecdsa-sha2-nistp384", (b"nistp384", b"\x04" * 97)),
    ("ecdsa-sha2-nistp521", (b"nistp521", b"\x04" * 133)),
    ("sk-ssh-ed25519@openssh.com", (b"k" * 32, b"ssh:")),
    ("sk-ecdsa-sha2-nistp256@openssh.com", (b"nistp256", b"\x04" * 65, b"ssh:")),
])
def test_every_supported_key_type_parses(kind, parts):
    assert kind in KEY_KINDS
    assert parse_public_key(kind, _encoded(kind.encode(), *parts)).kind == kind


GOOD = _encoded(b"ssh-ed25519", b"k" * 32)


@pytest.mark.parametrize("kind, encoded", [
    ("ssh-dss", GOOD), (None, GOOD), ("ssh-rsa", GOOD), ("ssh-ed25519", None), ("ssh-ed25519", ""),
    ("ssh-ed25519", GOOD + " comment"), ("ssh-ed25519", GOOD[:-4]), ("ssh-ed25519", GOOD + "\n"),
    ("ssh-ed25519", _encoded(b"ssh-ed25519", b"k" * 31)),
    ("ssh-ed25519", _encoded(b"ssh-ed25519", b"k" * 32, b"more")),
    ("ecdsa-sha2-nistp256", _encoded(b"ecdsa-sha2-nistp256", b"nistp384", b"\x04" * 65)),
    ("ssh-ed25519", "é"),
])
def test_an_unsound_key_is_refused(kind, encoded):
    with pytest.raises(ValueError, match="credential key"):
        parse_public_key(kind, encoded, "credential key")
