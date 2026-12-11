# SPDX-License-Identifier: Apache-2.0
import pytest

from boxmunge.api import ui_digest
from boxmunge.api.webauthn import decode
from tests.api.test_plugin_authorization import PLUGIN

from tests.api import test_plugin_authorization as shared

system = shared.system


def test_digest_must_be_durable_before_approval(system, monkeypatch):
    _, auth, device, _, _ = system
    result = auth.ceremonies.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    record = auth.ceremonies.pending(result["approval_id"], "approve")
    def fail(*_):
        raise OSError("digest disk full")
    monkeypatch.setattr(ui_digest, "record", fail)
    with pytest.raises(OSError, match="digest disk full"):
        auth.ceremonies.complete(record["id"], "approve", device.response(decode(record["challenge"]), counter=2))
    assert auth.ceremonies.pending(record["id"], "approve")["status"] == "pending"


def test_nightly_digest_is_one_batch_and_failed_delivery_stays_pending(paths, monkeypatch):
    paths.audit_log.touch()
    (paths.config / "ui.json").write_text("{}")  # approvals only exist with a UI
    notifications = []
    for identifier in ("first", "second"):
        ui_digest.record(paths, {"id": identifier, "payload": {"action": "project.pause",
            "params": {"project": identifier}, "plan": {"targets": {}}}})
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **kw: notifications.append((a, kw)) or False)
    ui_digest.send_nightly(paths)
    assert len(notifications) == 1 and len(ui_digest.read(paths)) == 2
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **kw: notifications.append((a, kw)) or True)
    ui_digest.send_nightly(paths)
    assert len(notifications) == 2 and not ui_digest.read(paths)
    assert all(n[1]["priority"] == -1 for n in notifications)
    assert "Project: first" in notifications[-1][0][2] and "Project: second" in notifications[-1][0][2]
