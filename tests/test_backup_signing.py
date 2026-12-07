# SPDX-License-Identifier: Apache-2.0
"""The signed statement and its sidecar (backup_signing, over ssh_signing):
what verifies, and everything a forger, a truncation or a newer release
could hand it. Signatures are real: ssh-keygen makes and checks them."""
from __future__ import annotations

import base64
import dataclasses
import json
from pathlib import Path

import pytest

from boxmunge import backup_signing as bs
from boxmunge import ssh_signing

BOX = "01JAAAAAAAAAAAAAAAAAAAAAAA"


def _stmt(**over) -> bs.Statement:
    fields = dict(v=1, scope="project:myapp",
                  name="myapp-2026-12-01T020000-0a1b2c3d-nightly.tar.gz.age",
                  sha256="a" * 64, size=1234, box=BOX, created="2026-12-01T02:00:05Z",
                  adopted=False, signed_at="2026-12-01T02:00:05Z")
    fields.update(over)
    return bs.Statement(**fields)


def _make_key(where: Path) -> tuple[Path, bs.PublicKey]:
    ssh_signing.generate(where)
    blob = ssh_signing.private_key_public_blob(where.read_bytes())
    return where, bs.public_from_ssh_blob(blob)


@pytest.fixture
def key(tmp_path) -> tuple[Path, bs.PublicKey]:
    return _make_key(tmp_path / "k")


@pytest.fixture
def other(tmp_path) -> tuple[Path, bs.PublicKey]:
    return _make_key(tmp_path / "other")


def _sidecar(key, stmt: bs.Statement | None = None, *, text: str | None = None,
             namespace: str = bs.NAMESPACE) -> bytes:
    path, pub = key
    text = text if text is not None else bs.canonical(stmt or _stmt())
    return bs.encode_sidecar(text, pub, ssh_signing.sign(path, text.encode(), namespace))


def _trusted(*keys) -> dict:
    return {pub.text: pub for _path, pub in keys}


def _raw(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _blob(raw: bytes) -> bytes:
    return base64.b64decode(json.loads(raw)["sig"])


def _with_blob(raw: bytes, blob: bytes) -> bytes:
    return _raw(json.loads(raw) | {"sig": base64.b64encode(blob).decode()})


def test_a_signed_sidecar_round_trips(key) -> None:
    raw = bs.encode_sidecar(bs.canonical(_stmt()), key[1], bs.sign(key[0], _stmt()))
    assert len(raw) <= bs.MAX_SIDECAR and raw.endswith(b"\n")
    assert bs.verify(bs.parse_sidecar(raw), _trusted(key)) == _stmt()


def test_canonical_form_is_stable_and_sorted() -> None:
    text = bs.canonical(_stmt())
    assert text == bs.canonical(_stmt()) and " " not in text and text.isascii()
    assert list(json.loads(text)) == sorted(json.loads(text))


@pytest.mark.parametrize("field,value", [
    ("scope", "project:other"), ("name", "myapp-2026-12-01T020000-0a1b2c3d-manual.tar.gz.age"),
    ("sha256", "b" * 64), ("size", 1235), ("box", "01JBBBBBBBBBBBBBBBBBBBBBBB"),
    ("created", "2026-12-02T02:00:05Z"), ("adopted", True), ("signed_at", "2026-12-02T02:00:05Z"),
])
def test_each_tampered_statement_field_is_refused(key, field, value) -> None:
    doc = json.loads(_sidecar(key))
    doc["statement"] = bs.canonical(dataclasses.replace(_stmt(), **{field: value}))
    with pytest.raises(bs.SignatureRefused) as e:
        bs.verify(bs.parse_sidecar(_raw(doc)), _trusted(key))
    assert e.value.reason == "bad-signature"


def test_a_key_this_box_does_not_trust_is_refused(key, other) -> None:
    with pytest.raises(bs.SignatureRefused) as e:
        bs.verify(bs.parse_sidecar(_sidecar(other)), _trusted(key))
    assert e.value.reason == "unknown-key" and other[1].fingerprint in str(e.value)


def test_a_sidecar_naming_a_trusted_key_but_signed_by_another_is_refused(key, other) -> None:
    raw = _raw(json.loads(_sidecar(other)) | {"key": key[1].text})
    with pytest.raises(bs.SignatureRefused, match="another key"):
        bs.parse_sidecar(raw)
    # The forger also puts the trusted key inside the signature: it no longer verifies.
    blob = _blob(raw).replace(other[1].raw, key[1].raw)
    with pytest.raises(bs.SignatureRefused) as e:
        bs.verify(bs.parse_sidecar(_with_blob(raw, blob)), _trusted(key))
    assert e.value.reason == "bad-signature"


def test_a_signature_in_another_namespace_is_refused(key) -> None:
    with pytest.raises(bs.SignatureRefused, match="not a boxmunge backup signature"):
        bs.parse_sidecar(_sidecar(key, namespace="file"))
    # The same length, rewritten to ours inside the signature: it no longer verifies.
    raw = _sidecar(key, namespace="boxmunge-backup-signature-v0")
    blob = _blob(raw).replace(b"signature-v0", b"signature-v1")
    with pytest.raises(bs.SignatureRefused) as e:
        bs.verify(bs.parse_sidecar(_with_blob(raw, blob)), _trusted(key))
    assert e.value.reason == "bad-signature"


@pytest.mark.parametrize("cut", [1, 4, 40])
def test_a_truncated_signature_is_refused(key, cut) -> None:
    raw = _sidecar(key)
    with pytest.raises(bs.SignatureRefused, match="truncated"):
        bs.parse_sidecar(_with_blob(raw, _blob(raw)[:-cut]))


def test_trailing_bytes_after_the_signature_are_refused(key) -> None:
    raw = _sidecar(key)
    with pytest.raises(bs.SignatureRefused, match="after its end|truncated"):
        bs.parse_sidecar(_with_blob(raw, _blob(raw) + b"\0"))


def test_a_truncated_sidecar_or_statement_is_refused(key) -> None:
    raw = _sidecar(key)
    with pytest.raises(bs.SignatureRefused):
        bs.parse_sidecar(raw[: len(raw) // 2])
    doc = json.loads(raw)
    doc["statement"] = doc["statement"][:-10]
    with pytest.raises(bs.SignatureRefused):
        bs.verify(bs.parse_sidecar(_raw(doc)), _trusted(key))


def test_an_oversize_sidecar_is_refused_before_it_is_parsed(monkeypatch) -> None:
    monkeypatch.setattr(bs.json, "loads", lambda *_a, **_k: pytest.fail("parsed"))
    with pytest.raises(bs.SignatureRefused) as e:
        bs.parse_sidecar(b" " * (bs.MAX_SIDECAR + 1))
    assert e.value.reason == "oversize"


@pytest.mark.parametrize("raw", ["{\"v\":1}é".encode(), b'{"statement":"\\u00e9"}'])
def test_non_ascii_is_refused(raw) -> None:
    with pytest.raises(bs.SignatureRefused):
        bs.parse_sidecar(raw)


def test_unknown_versions_are_refused_naming_the_release_needed(key) -> None:
    doc = json.loads(_sidecar(key))
    with pytest.raises(bs.SignatureRefused, match="upgrade this box") as e:
        bs.parse_sidecar(_raw(doc | {"v": 2}))
    assert e.value.reason == "bad-version"
    text = json.dumps(json.loads(bs.canonical(_stmt())) | {"v": 2}, sort_keys=True,
                      separators=(",", ":"))
    with pytest.raises(bs.SignatureRefused, match="format version 2"):
        bs.verify(bs.parse_sidecar(_sidecar(key, text=text)), _trusted(key))


@pytest.mark.parametrize("over", [
    {"extra": 1}, {"size": -1}, {"size": True}, {"size": "1"}, {"adopted": 1},
    {"box": "not-a-ulid"}, {"created": "2026-12-01 02:00:05"}, {"sha256": "A" * 64},
    {"scope": "project:../x"}, {"scope": "projects:myapp"}, {"name": "../x"},
])
def test_a_signed_but_malformed_statement_is_refused(key, over) -> None:
    text = json.dumps(json.loads(bs.canonical(_stmt())) | over, sort_keys=True,
                      separators=(",", ":"))
    with pytest.raises(bs.SignatureRefused) as e:
        bs.verify(bs.parse_sidecar(_sidecar(key, text=text)), _trusted(key))
    assert e.value.reason == "malformed"


def test_a_signed_but_non_canonical_statement_is_refused(key) -> None:
    text = json.dumps(json.loads(bs.canonical(_stmt())), sort_keys=True)   # with spaces
    with pytest.raises(bs.SignatureRefused, match="canonical"):
        bs.verify(bs.parse_sidecar(_sidecar(key, text=text)), _trusted(key))


def test_host_scope_is_a_valid_statement_scope() -> None:
    assert bs.parse_statement(bs.canonical(_stmt(scope="host"))).scope == "host"


@pytest.mark.parametrize("text", [
    "bmsig-ed25519:", "ed25519:" + "A" * 43, "bmsig-ed25519:" + "A" * 42,
    "bmsig-ed25519:" + "A" * 43 + "=", "bmsig-ed25519:" + "+" * 43,
    "bmsig-ed25519:" + "A" * 42 + "B",
])
def test_key_text_is_refused_unless_canonical(text) -> None:
    with pytest.raises(bs.SignatureRefused):
        bs.parse_key_text(text)


def test_key_text_line_and_fingerprint_match_openssh(key, tmp_path) -> None:
    path, pub = key
    assert bs.parse_key_text(pub.text) == pub and len(pub.text) == len("bmsig-ed25519:") + 43
    assert pub.ssh_line == " ".join((tmp_path / "k.pub").read_text().split()[:2])
    listed = ssh_signing._run(["-l", "-f", str(tmp_path / "k.pub")]).stdout.decode()
    assert pub.fingerprint in listed


def test_sidecar_fields_are_exactly_v_statement_key_sig(key) -> None:
    doc = json.loads(_sidecar(key))
    for extra in ({"label": "x"}, {"sig": None}):
        with pytest.raises(bs.SignatureRefused):
            bs.parse_sidecar(_raw(doc | extra))


def test_an_encrypted_or_foreign_private_key_file_is_refused(tmp_path) -> None:
    ssh_signing._run(["-q", "-t", "ed25519", "-N", "secret", "-C", "", "-f",
                      str(tmp_path / "enc")])
    with pytest.raises(ValueError, match="encrypted"):
        ssh_signing.private_key_public_blob((tmp_path / "enc").read_bytes())
    with pytest.raises(ValueError):
        ssh_signing.private_key_public_blob(b"-----BEGIN PRIVATE KEY-----\nAAAA\n"
                                            b"-----END PRIVATE KEY-----\n")
