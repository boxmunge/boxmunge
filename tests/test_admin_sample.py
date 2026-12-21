# SPDX-License-Identifier: Apache-2.0
"""The runnable admin example preserves private refusal diagnostics."""
import hashlib
import importlib.util
import io
import json
import logging
import sqlite3
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from boxmunge.app_envelope import sign

SAMPLE = Path(__file__).resolve().parents[1] / "sample-project/admin/app.py"
PROJECT = "12345678-1234-4234-8234-123456789abc"


def load_sample(monkeypatch, database):
    monkeypatch.syspath_prepend(str(SAMPLE.parents[2] / "sdk/python"))
    monkeypatch.setenv("ADMIN_DATABASE", str(database))
    spec = importlib.util.spec_from_file_location("admin_sample", SAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def sample(monkeypatch, tmp_path):
    module = load_sample(monkeypatch, tmp_path / "admin.sqlite")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setattr(module, "load_project_keys", lambda: {
        "audience": PROJECT, "keys": {hashlib.sha256(public).hexdigest(): public}})
    return module, key


def call(module, *, method="GET", path="/admin/stats", body=b"", headers=()):
    response = {}
    def start(status, headers):
        response["status"] = status
    raw = b"".join(module.app({"REQUEST_METHOD": method, "PATH_INFO": path,
        "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
        "boxmunge.raw_target": path, "boxmunge.headers": headers}, start))
    return response["status"], json.loads(raw)


def signed(key, method="GET", path="/admin/stats", body=b"", **kwargs):
    return list(sign(key, method, path, body, PROJECT, "plugin:dashboard",
                     "-" if method == "GET" else "01JAAAAAAAAAAAAAAAAAAAAAAA", **kwargs).items())


def test_unsigned_refusal_logs_reason_without_request_secrets(sample, caplog):
    module, _ = sample
    with caplog.at_level(logging.ERROR, logger="sample.admin"):
        status, result = call(module, headers=[("Authorization", "private-header-secret")])
    assert status == "403 Forbidden"
    assert "Missing signed request headers" in caplog.text
    assert "private-header-secret" not in caplog.text
    assert "Missing signed request headers" not in json.dumps(result)


def test_clock_refusal_remains_available_in_private_logs(sample, caplog):
    module, key = sample
    status, _ = call(module, headers=signed(key, now=int(time.time()) + 20))
    assert status == "403 Forbidden"
    assert "Request expired or its clock is wrong" in caplog.text


def test_replay_refusal_logs_distinct_reason_and_success_changes_data(sample, caplog):
    module, key = sample
    body = b'{"amount":2}'
    headers = signed(key, "POST", "/admin/increment", body)
    args = {"method": "POST", "path": "/admin/increment", "body": body, "headers": headers}
    assert call(module, **args) == ("200 OK", {"count": 2})
    assert call(module, **args)[0] == "403 Forbidden"
    assert "Request was replayed or replay storage is full" in caplog.text
    assert call(module, headers=signed(key)) == ("200 OK", {"count": 2})


def test_key_configuration_failure_is_service_unavailable(sample, monkeypatch, caplog):
    module, _ = sample
    def missing_keys():
        raise FileNotFoundError("public key mount is absent")
    monkeypatch.setattr(module, "load_project_keys", missing_keys)
    status, result = call(module)
    assert status == "503 Service Unavailable"
    assert "BOXMUNGE_ADMIN_KEYS" in caplog.text
    assert "public key mount is absent" in caplog.text
    assert "public key mount is absent" not in json.dumps(result)


def test_database_failure_has_separate_status_and_private_remedy(sample, monkeypatch, caplog):
    module, key = sample
    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("database is read-only")
    # A signed read makes no replay writes through this patched module API.
    monkeypatch.setattr(module, "replay", lambda *args: True)
    monkeypatch.setattr(module.sqlite3, "connect", unavailable)
    status, _ = call(module, headers=signed(key))
    assert status == "503 Service Unavailable"
    assert "database is read-only" in caplog.text
    assert "inspect the durable store before retrying" in caplog.text


def test_replay_store_failure_is_service_unavailable(sample, monkeypatch, caplog):
    module, key = sample
    def unavailable(*args):
        raise sqlite3.OperationalError("store is unavailable")
    monkeypatch.setattr(module, "replay", unavailable)
    status, _ = call(module, headers=signed(key))
    assert status == "503 Service Unavailable"
    assert "Replay storage did not commit" in caplog.text


def test_missing_database_parent_explains_startup_remedy(monkeypatch, tmp_path, caplog):
    with pytest.raises(SystemExit, match="parent directory.*numeric UID/GID"):
        load_sample(monkeypatch, tmp_path / "missing" / "admin.sqlite")
    assert "Admin database initialization failed" in caplog.text


def test_private_diagnostic_is_one_bounded_line(sample, caplog):
    module, _ = sample
    module.log_failure("Admin failure", ValueError("reason\nforged line" + "x" * 1000))
    message = caplog.records[-1].getMessage()
    assert "\n" not in message and "\r" not in message
    assert len(message) <= len("Admin failure: ") + 300
