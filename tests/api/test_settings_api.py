# SPDX-License-Identifier: Apache-2.0
"""Box settings through the plugin API: UI role, a passkey per write, secrets never read back."""
from __future__ import annotations

import json

import pytest
import yaml

import boxmunge.offsite_probe as offsite_probe
from boxmunge.api.principal import Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.sessions import make_proof
from boxmunge.api.webauthn import VerificationError, decode
from boxmunge.setup_lane import client, server
from tests.api import test_plugin_authorization as shared
from tests.test_commands.test_backup_remote import KEY, KEY_ID, OTHER, YML, FakeRemote
from tests.test_setup_lane import ALERTS, APP_TOKEN, OFFSITE, SECRETS, USER_KEY, Sent

system = shared.system
WRITES = ("settings.set_offsite", "settings.clear_offsite", "settings.set_alerts",
          "settings.clear_alerts", "settings.set_alert_channel", "settings.clear_alert_channel")


@pytest.fixture(autouse=True)
def box(paths, monkeypatch):
    paths.audit_log.touch()
    key = paths.config / "ui-proof.key"
    key.write_bytes(b"s" * 32)
    key.chmod(0o600)
    paths.config_file.write_text(YML)
    paths.config_file.chmod(0o640)
    paths.rclone_config_dir.mkdir()
    paths.rclone_config.write_text(OTHER)
    paths.rclone_config.chmod(0o640)

    def in_process(operation, params, binding):
        """The worker's call, answered by the helper's own dispatch."""
        reply = server.answer(paths, {"operation": operation, "params": params,
                                      "binding": binding})
        if not reply["ok"]:
            raise client.LaneError(reply["code"], reply["message"])
        return reply["result"]
    monkeypatch.setattr("boxmunge.api.settings_operations.client.call", in_process)
    return paths


@pytest.fixture
def ui(system, paths):
    doc = system[-1]
    doc["plugins"]["dashboard"]["release"] = {"role": "ui"}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    return system


@pytest.fixture
def remote(monkeypatch) -> FakeRemote:
    fake = FakeRemote()
    monkeypatch.setattr(offsite_probe, "connect", lambda _paths: fake)
    return fake


@pytest.fixture
def sent(monkeypatch):
    calls = Sent()
    monkeypatch.setattr("boxmunge.alerts_settings.send_notification", calls)
    return calls


def approval(system, name, params):
    _, auth, device, _, _ = system
    result = auth.ceremonies.request_approval(shared.PLUGIN, name, params)
    pending = auth.ceremonies.pending(result["approval_id"], "approve")
    counter = getattr(device, "_settings_counter", 1) + 1
    device._settings_counter = counter
    auth.ceremonies.complete(pending["id"], "approve",
                             device.response(decode(pending["challenge"]), counter=counter))
    return {"approval_id": pending["id"]}


def proof(system):
    return make_proof(shared.KEY, system[3], "dashboard")


def config_files(paths):
    return paths.config_file.read_bytes(), paths.rclone_config.read_bytes()


def leaks(paths, *texts):
    """Secrets anywhere but the two files that must hold them, or in `texts`."""
    keep = {paths.config_file, paths.rclone_config}
    blob = "".join(texts) + "".join(
        p.read_bytes().decode("utf-8", "replace") for p in paths.root.rglob("*")
        if p.is_file() and p not in keep)
    return [s for s in SECRETS if s in blob]


def test_policy_tables():
    from boxmunge.api.actions import build_registry
    from boxmunge.api.plans import PLUGIN_READY
    from boxmunge.api.security_ceremony import INLINE_CEREMONIES, SESSION_CALLS, SETTINGS_OPERATIONS
    from boxmunge.api.settings_operations import LANE_OPERATIONS
    from boxmunge.plugin_policy import BOX_WIDE_ACTIONS, UI_ROLE_OPERATIONS
    registry = build_registry()
    assert SETTINGS_OPERATIONS == set(WRITES) == set(LANE_OPERATIONS)
    for name in WRITES:
        action = registry.get(name)
        assert action.tier is Tier.OPERATE and action.risk is Risk.HIGH and not action.job
        assert name in INLINE_CEREMONIES & PLUGIN_READY & BOX_WIDE_ACTIONS
    session = ("settings.get", "settings.test_alerts", "settings.test_alert_channel")
    for name in WRITES + session:
        assert UI_ROLE_OPERATIONS[name] == "ui"
    assert set(session) <= SESSION_CALLS
    for secret in ("key_id", "key"):
        assert registry.get("settings.set_offsite").params["properties"][secret]["secret"] is True


def _configure(paths):
    paths.rclone_config.write_text(OTHER + f"\n[offsite]\ntype = b2\naccount = {KEY_ID}\n"
                                           f"key = {KEY}\nhard_delete = true\n")
    paths.config_file.write_text(YML.replace('backup_remote: ""', 'backup_remote: "offsite:'
                                             'my-bucket/box1"\nbackup_remote_max_age: "35d"')
                                 .replace('user_key: ""', f'user_key: "{USER_KEY}"')
                                 .replace('app_token: ""', f'app_token: "{APP_TOKEN}"'))


def test_get_is_redacted_on_the_server(ui, box):
    _configure(box)
    data = ui[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(ui)).data
    assert data["offsite"] | {"last_success": None} == {
        "configured": True, "inline": False, "remote": "offsite", "backend": "b2",
        "bucket": "my-bucket", "path": "box1", "region": None, "provider": None,
        "endpoint": None, "key_id": "****0001", "key": "set", "max_age": "35d",
        "lifecycle_external": False, "default_path": "box1.example.com",
        "last_success": None, "failing_since": None}
    assert data["alerts"] == {"configured": True, "user_key": "****" + USER_KEY[-4:],
                              "app_token": "set"}
    assert leaks(box, json.dumps(data)) == []


def test_an_inline_remote_is_not_shown(ui, box):
    box.config_file.write_text(YML.replace('backup_remote: ""',
                                           f'backup_remote: ":b2,account={KEY_ID},key={KEY}:b/p"'))
    data = ui[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(ui)).data
    assert data["offsite"]["inline"] is True and data["offsite"]["bucket"] is None
    assert leaks(box, json.dumps(data)) == []


def test_non_ui_plugins_are_refused(system, box, sent):
    with pytest.raises(ActionError, match="UI-role"):
        system[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(system))
    with pytest.raises((ActionError, VerificationError), match="UI-role"):
        approval(system, "settings.set_alerts", ALERTS)
    assert sent == []


def test_a_write_without_a_passkey_is_refused(ui, box, sent):
    before = config_files(box)
    for name, params in (("settings.set_alerts", ALERTS), ("settings.clear_offsite", {})):
        with pytest.raises(ActionError) as refused:
            ui[0].invoke(name, params, shared.PLUGIN, session_proof=proof(ui))
        assert refused.value.code is ErrorCode.APPROVAL_REQUIRED
    assert config_files(box) == before and sent == []
    assert leaks(box) == []


def test_alerts_set_end_to_end_single_use_and_no_secret_anywhere(ui, box, sent):
    approved = approval(ui, "settings.set_alerts", ALERTS)
    assert leaks(box) == []   # the ceremony store and digest hold keyed hashes only
    result = ui[0].invoke("settings.set_alerts", ALERTS, shared.PLUGIN, approval=approved)
    assert result.data == {"replaced": False}
    assert yaml.safe_load(box.config_file.read_text())["pushover"] == ALERTS
    with pytest.raises(ActionError):
        ui[0].invoke("settings.set_alerts", ALERTS, shared.PLUGIN, approval=approved)
    audit = box.audit_log.read_text()
    assert "settings.set_alerts" in audit and "<redacted>" in audit
    assert leaks(box, json.dumps(result.data)) == []


def approval_text(system, name, params):
    from boxmunge.api.plan_text import describe
    approved = approval(system, name, params)
    payload = system[1].ceremonies.pending(approved["approval_id"], "approve")["payload"]
    text = describe(payload["action"], payload["params"], payload["plan"])
    assert not any(s in text for s in SECRETS)
    assert not any(s in json.dumps(payload) for s in SECRETS)
    assert "hmac" not in text
    return text


def test_the_approval_text_shows_no_secret(ui, box):
    text = approval_text(ui, "settings.set_offsite", OFFSITE)
    assert "my-bucket" in text and "35d" in text and "not shown" in text
    assert "key ID ****0001" in text and "REPLACES" not in text


def test_the_approval_text_shows_s3_details(ui, box):
    s3 = {**OFFSITE, "backend": "s3", "region": "eu-central-1", "provider": "Wasabi",
          "endpoint": "s3.eu-central-1.wasabisys.com"}
    text = approval_text(ui, "settings.set_offsite", s3)
    assert ("region 'eu-central-1', provider 'Wasabi', endpoint "
            "'s3.eu-central-1.wasabisys.com'") in text


def test_the_approval_text_names_the_remote_it_replaces(ui, box):
    _configure(box)
    assert "REPLACES the current off-site remote, offsite:my-bucket/box1;" in approval_text(
        ui, "settings.set_offsite", OFFSITE)
    assert "(offsite:my-bucket/box1)" in approval_text(ui, "settings.clear_offsite", {})
    text = approval_text(ui, "settings.set_alerts", ALERTS)
    assert f"user key ****{USER_KEY[-4:]}" in text and "REPLACES the keys now set" in text
    box.config_file.write_text(YML.replace('backup_remote: ""',
                                           f'backup_remote: ":b2,account={KEY_ID},key={KEY}:b/p"'))
    text = approval_text(ui, "settings.set_offsite", OFFSITE)
    assert "REPLACES the current off-site remote, an inline rclone connection string" in text


def test_a_stale_approval_writes_nothing(ui, box, sent):
    approved = approval(ui, "settings.set_alerts", ALERTS)
    box.config_file.write_text(YML + "# edited at the terminal\n")
    before = config_files(box)
    with pytest.raises(ActionError) as stale:
        ui[0].invoke("settings.set_alerts", ALERTS, shared.PLUGIN, approval=approved)
    assert stale.value.code is ErrorCode.STALE_APPROVAL
    assert config_files(box) == before and sent == []


def test_other_params_than_approved_are_refused(ui, box, sent):
    approved = approval(ui, "settings.set_alerts", ALERTS)
    with pytest.raises(ActionError) as refused:
        ui[0].invoke("settings.set_alerts", {**ALERTS, "app_token": "b" * 30}, shared.PLUGIN,
                     approval=approved)
    assert refused.value.code is ErrorCode.APPROVAL_INVALID
    assert sent == []


def test_a_failed_probe_saves_nothing(ui, box, remote):
    remote.fail = {"rcat": "ERROR : 403 AccessDenied for " + KEY_ID}
    approved = approval(ui, "settings.set_offsite", OFFSITE)
    before = config_files(box)
    with pytest.raises(ActionError) as failed:
        ui[0].invoke("settings.set_offsite", OFFSITE, shared.PLUGIN, approval=approved)
    assert failed.value.code is ErrorCode.FAILED and "nothing was changed" in failed.value.message
    assert config_files(box) == before
    assert leaks(box, failed.value.message) == []


def test_a_failed_test_send_saves_nothing(ui, box, sent):
    sent.accept = False
    approved = approval(ui, "settings.set_alerts", ALERTS)
    before = config_files(box)
    with pytest.raises(ActionError) as failed:
        ui[0].invoke("settings.set_alerts", ALERTS, shared.PLUGIN, approval=approved)
    assert failed.value.code is ErrorCode.FAILED and len(sent) == 1
    assert config_files(box) == before


def test_bad_values_are_refused_before_the_passkey(ui, box):
    with pytest.raises((ActionError, VerificationError), match="bucket name"):
        approval(ui, "settings.set_offsite", {**OFFSITE, "bucket": "a/b"})
    with pytest.raises((ActionError, VerificationError), match="exactly one"):
        approval(ui, "settings.set_offsite", {**OFFSITE, "lifecycle_external": True})


def test_test_alerts_uses_the_saved_keys_and_the_session(ui, box, monkeypatch):
    from types import SimpleNamespace
    calls = []

    def deliver(_paths, targets, alert):
        calls.append(([c.name for c in targets], alert))
        return [SimpleNamespace(name=c.name, type=c.type, delivered=True, reason=None)
                for c in targets]
    monkeypatch.setattr("boxmunge.api.settings_view._deliver", deliver)
    monkeypatch.setattr("boxmunge.api.settings_view._test", lambda box: box)
    with pytest.raises(ActionError) as unset:
        ui[0].invoke("settings.test_alerts", {}, shared.PLUGIN, session_proof=proof(ui))
    assert unset.value.code is ErrorCode.INVALID_PARAMS and calls == []
    _configure(box)
    data = ui[0].invoke("settings.test_alerts", {}, shared.PLUGIN, session_proof=proof(ui)).data
    assert data == {"sent": True, "channels": [{"name": "pushover", "type": "pushover",
                                                "delivered": True, "reason": None}]}
    assert calls == [(["pushover"], "box1.example.com")]


def test_offsite_set_and_clear_through_the_api(ui, box, remote):
    approved = approval(ui, "settings.set_offsite", OFFSITE)
    data = ui[0].invoke("settings.set_offsite", OFFSITE, shared.PLUGIN, approval=approved).data
    assert data == {"remote": "offsite:my-bucket/box1.example.com", "replaced": False,
                    "left_behind": False}
    approved = approval(ui, "settings.clear_offsite", {})
    data = ui[0].invoke("settings.clear_offsite", {}, shared.PLUGIN, approval=approved).data
    assert data == {"section_removed": True}
    assert box.rclone_config.read_text() == OTHER
    assert leaks(box) == []
