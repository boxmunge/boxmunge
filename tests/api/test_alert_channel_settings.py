# SPDX-License-Identifier: Apache-2.0
"""Alert channels from the dashboard: setupd's closed op, the passkey-bound
API, the file edit and the redacted view. No secret escapes anywhere."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.alert_channels.status import Status
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.api.settings_view import CHANNEL
from boxmunge.offsite_config_edit import EditError, with_alert_channels
from boxmunge.setup_lane import server
from tests.api import test_plugin_authorization as shared
from tests.api import test_settings_api as settings_api
from tests.test_commands.test_backup_remote import YML
from tests.test_setup_lane import request

system = shared.system
box, ui = settings_api.box, settings_api.ui   # fixtures
approval, proof = settings_api.approval, settings_api.proof

TOPIC = "alerts-Kq7wPz3mTn9xRb"
NTFY_TOKEN = "tk_Zr8YqLm2Wd5vHs1NcXo4"
BOT_TOKEN = "123456789:AAHf9Kx2mQpL7wZr4TnVbY8cJd3sGe6uXo1"
DISCORD_PATH = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LzXcVbNm"
DISCORD_URL = f"https://discord.com/api/webhooks/123456789012345678/{DISCORD_PATH}"
HOOK_PATH = "in/Pq3Rs4Tu5Vw6Xy7Za8"
WEBHOOK_URL = f"https://hooks.example.com/{HOOK_PATH}"
HMAC = "5e" * 32
SECRETS = (TOPIC, NTFY_TOKEN, BOT_TOKEN, DISCORD_PATH, HOOK_PATH, HMAC)

NTFY = {"name": "phone", "type": "ntfy", "topic": TOPIC, "token": NTFY_TOKEN}
TELEGRAM = {"name": "tg", "type": "telegram", "bot_token": BOT_TOKEN, "chat_id": "-100123"}
DISCORD = {"name": "ops", "type": "discord", "webhook_url": DISCORD_URL}
WEBHOOK = {"name": "hook", "type": "webhook", "webhook_url": WEBHOOK_URL, "hmac_secret": HMAC}


@dataclass
class Outcome:
    name: str
    type: str
    delivered: bool
    reason: str | None


class Sender(list):
    """send_one: records (channel, alert, file text at send time)."""
    deliver = True

    def __init__(self, paths):
        super().__init__()
        self.paths = paths

    def __call__(self, channel, alert):
        self.append((channel, alert, self.paths.config_file.read_text()))
        return Outcome(channel.name, channel.type, self.deliver,
                       None if self.deliver else "HTTP 401 from discord.com")


@pytest.fixture
def sent(box, monkeypatch):
    sender = Sender(box)
    monkeypatch.setattr("boxmunge.alert_channels_settings._send_one", sender)
    monkeypatch.setattr("boxmunge.alert_channels_settings._test_alert",
                        lambda host: SimpleNamespace(box=host, title="alerts set up"))
    return sender


@pytest.fixture
def forgot(monkeypatch):
    """Every change to a channel's last-attempt record, as (call, name, ok)."""
    calls = []
    monkeypatch.setattr("boxmunge.alert_channels.status.forget",
                        lambda _paths, name: calls.append(("forget", name, None)))
    monkeypatch.setattr("boxmunge.alert_channels.status.record",
                        lambda _paths, name, **kw: calls.append(("record", name, kw["ok"])))
    return calls


def files(paths):
    return paths.config_file.read_bytes(), paths.rclone_config.read_bytes()


def leaks(paths, *texts):
    """Fixture secrets anywhere but boxmunge.yml (which must hold them), or in texts."""
    blob = "".join(texts) + "".join(
        p.read_bytes().decode("utf-8", "replace") for p in paths.root.rglob("*")
        if p.is_file() and p != paths.config_file)
    return [s for s in SECRETS if s in blob]


def listed(paths):
    return (yaml.safe_load(paths.config_file.read_text()).get("alerts") or {}).get("channels")


# ---------- setupd ----------

@pytest.mark.parametrize("operation, params, code", [
    ("alerts.channel.write", NTFY, "refused"),
    ("alerts.channel.set", {**NTFY, "extra": "x"}, "refused"),
    ("alerts.channel.set", {**TELEGRAM, "topic": TOPIC}, "refused"),
    ("alerts.channel.set", {**TELEGRAM, "bot_token": "not-a-token"}, "refused"),
    ("alerts.channel.set", {**WEBHOOK, "webhook_url": "http://hooks.example.com/x"}, "refused"),
    ("alerts.channel.set", {**NTFY, "name": "pushover"}, "refused"),
    ("alerts.channel.set", {**WEBHOOK, "hmac_secret": "xyz"}, "refused"),
    ("alerts.channel.set", {**NTFY, "type": "pushover"}, "refused"),
    ("alerts.channel.clear", {"name": "pushover"}, "refused"),
    ("alerts.channel.clear", {"name": "Bad Name"}, "refused"),
], ids=["unknown-op", "extra", "not-of-type", "pattern", "http", "pushover-name", "hmac",
        "pushover-type", "clear-pushover", "clear-pattern"])
def test_lane_refuses_without_writing_or_sending(box, sent, forgot, operation, params, code):
    before = files(box)
    reply = server.answer(box, request(box, operation, params))
    assert reply["ok"] is False and reply["code"] == code
    assert files(box) == before and sent == [] and forgot == []
    assert leaks(box, json.dumps(reply)) == []


def test_lane_set_sends_first_then_replaces_in_place_and_clears(box, sent, forgot):
    reply = server.answer(box, request(box, "alerts.channel.set", NTFY))
    assert reply == {"ok": True, "result": {"replaced": False}}
    channel, alert, text_at_send = sent[0]
    assert TOPIC not in text_at_send   # the test went out before anything was written
    assert (channel.name, channel.type, channel.fields["server"]) == ("phone", "ntfy",
                                                                      "https://ntfy.sh")
    assert alert.box == "box1.example.com"
    assert server.answer(box, request(box, "alerts.channel.set", DISCORD))["result"] == {
        "replaced": False}
    changed = {**NTFY, "token": "tk_other_token_9"}
    assert server.answer(box, request(box, "alerts.channel.set", changed))["result"] == {
        "replaced": True}
    assert listed(box) == [changed, DISCORD]
    text = box.config_file.read_text()
    assert "# boxmunge host configuration" in text and "# off-site" in text
    assert server.answer(box, request(box, "alerts.channel.clear", {"name": "phone"})) == {
        "ok": True, "result": {"type": "ntfy"}}
    assert listed(box) == [DISCORD]
    server.answer(box, request(box, "alerts.channel.clear", {"name": "ops"}))
    assert "alerts" not in yaml.safe_load(box.config_file.read_text())
    assert forgot == []   # the helper cannot write state/; the worker does (below)
    assert leaks(box) == []


def test_lane_failed_test_send_saves_nothing(box, sent, forgot):
    sent.deliver = False
    before = files(box)
    reply = server.answer(box, request(box, "alerts.channel.set", DISCORD))
    assert reply["code"] == "failed" and "Nothing was changed" in reply["message"]
    assert "HTTP 401 from discord.com" in reply["message"]
    assert len(sent) == 1 and files(box) == before and forgot == []
    assert leaks(box, json.dumps(reply)) == []


def test_lane_never_touches_the_last_attempt_records(box, sent, monkeypatch):
    def read_only(*_a, **_k):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr("boxmunge.alert_channels.status.forget", read_only)
    monkeypatch.setattr("boxmunge.alert_channels.status.record", read_only)
    assert server.answer(box, request(box, "alerts.channel.set", NTFY))["ok"] is True
    assert server.answer(box, request(box, "alerts.channel.clear", {"name": "phone"}))["ok"]


def test_lane_clear_of_an_unknown_name_is_refused(box, forgot):
    before = files(box)
    reply = server.answer(box, request(box, "alerts.channel.clear", {"name": "phone"}))
    assert reply["code"] == "failed" and "no alert channel is named phone" in reply["message"]
    assert files(box) == before and forgot == []


def test_lane_refuses_on_a_file_that_already_has_a_problem(box, sent):
    box.config_file.write_text(YML + "alerts:\n  channels:\n    - {type: carrier-pigeon}\n")
    before = files(box)
    reply = server.answer(box, request(box, "alerts.channel.set", NTFY))
    assert reply["code"] == "failed" and "already has a problem" in reply["message"]
    assert files(box) == before and sent == []


# ---------- the file edit ----------

def test_with_alert_channels_round_trips_and_keeps_comments():
    entries = [NTFY, {**WEBHOOK, "allow_private": True}, {**TELEGRAM, "chat_id": -100123}]
    text = with_alert_channels(YML, entries)
    assert yaml.safe_load(text)["alerts"] == {"channels": entries}
    assert text.startswith(YML) and "allow_private: true" in text
    assert "chat_id: -100123" in text and f'topic: "{TOPIC}"' in text
    again = with_alert_channels(text.replace("alerts:", "# mine\nalerts:"), [DISCORD])
    assert yaml.safe_load(again)["alerts"] == {"channels": [DISCORD]}
    assert again.startswith(YML + "# mine\nalerts:\n  channels:\n    - name: \"ops\"\n")
    assert with_alert_channels(again, None) == YML + "# mine\n"


@pytest.mark.parametrize("text, entries", [
    (YML + '"alerts":\n  channels: []\n', [NTFY]),
    (YML + "alerts:\n  channels:\n# a note\n    - {name: a, type: slack}\n", [NTFY]),
    (YML, [{**NTFY, "token": None}]),
    (YML, [{**NTFY, "bad key": "x"}]),
    (YML, ["not a mapping"]),
], ids=["quoted-key", "odd-layout", "null", "key", "not-mapping"])
def test_with_alert_channels_refuses_what_it_cannot_write_safely(text, entries):
    with pytest.raises(EditError) as refused:
        with_alert_channels(text, entries)
    assert TOPIC not in str(refused.value) and NTFY_TOKEN not in str(refused.value)


# ---------- the API ----------

def test_set_and_clear_end_to_end_single_use_and_no_secret_anywhere(ui, box, sent, forgot):
    approved = approval(ui, "settings.set_alert_channel", WEBHOOK)
    assert leaks(box) == []
    result = ui[0].invoke("settings.set_alert_channel", WEBHOOK, shared.PLUGIN,
                          approval=approved)
    assert result.data == {"replaced": False} and len(sent) == 1
    assert listed(box) == [WEBHOOK]
    with pytest.raises(ActionError):
        ui[0].invoke("settings.set_alert_channel", WEBHOOK, shared.PLUGIN, approval=approved)
    approved = approval(ui, "settings.clear_alert_channel", {"name": "hook"})
    result = ui[0].invoke("settings.clear_alert_channel", {"name": "hook"}, shared.PLUGIN,
                          approval=approved)
    assert result.data == {"type": "webhook"} and listed(box) is None
    assert forgot == [("record", "hook", True), ("forget", "hook", None)]
    audit = box.audit_log.read_text()
    assert "settings.set_alert_channel" in audit and "<redacted>" in audit
    assert leaks(box, json.dumps(result.data)) == []


def test_bad_channels_are_refused_before_the_passkey(ui, box):
    from boxmunge.api.webauthn import VerificationError
    for params, why in (({**NTFY, "name": "pushover"}, "pushover"),
                        ({**TELEGRAM, "topic": TOPIC}, "not a field"),
                        ({**WEBHOOK, "webhook_url": "https://127.0.0.1/x"}, "loopback")):
        with pytest.raises((ActionError, VerificationError), match=why) as refused:
            approval(ui, "settings.set_alert_channel", params)
        assert TOPIC not in str(refused.value)
    with pytest.raises((ActionError, VerificationError), match="clear_alerts"):
        approval(ui, "settings.clear_alert_channel", {"name": "pushover"})


def approval_text(system, paths, name, params):
    from boxmunge.api.plan_text import describe
    approved = approval(system, name, params)
    payload = system[1].ceremonies.pending(approved["approval_id"], "approve")["payload"]
    text = describe(payload["action"], payload["params"], payload["plan"])
    assert leaks(paths, text, json.dumps(payload)) == []
    assert "hmac" not in text.lower().replace("hmac secret", "")
    return text


def test_the_approval_text_names_target_and_replacement(ui, box, sent, forgot):
    def approval_text_of(name, params):
        return approval_text(ui, box, name, params)
    text = approval_text_of("settings.set_alert_channel", NTFY)
    assert ("a ntfy channel named 'phone': ntfy server https://ntfy.sh, topic "
            f"****{TOPIC[-4:]}, with an access token (not shown).") in text
    assert "A test alert goes first; nothing is saved if it is not delivered." in text
    assert "REPLACES" not in text and "settings change" in text
    text = approval_text_of("settings.set_alert_channel", TELEGRAM)
    assert f"Telegram chat -100123, with bot token ****{BOT_TOKEN[-4:]}" in text
    text = approval_text_of("settings.set_alert_channel", {**WEBHOOK, "allow_private": True})
    assert (f"webhook webhook https://hooks.example.com ****{WEBHOOK_URL[-4:]}, signed with a "
            f"new HMAC secret (not shown)") in text and "Private network" in text


def test_the_approval_text_names_what_it_replaces(ui, box, sent, forgot):
    def approval_text_of(name, params):
        return approval_text(ui, box, name, params)
    approved = approval(ui, "settings.set_alert_channel", DISCORD)
    ui[0].invoke("settings.set_alert_channel", DISCORD, shared.PLUGIN, approval=approved)
    text = approval_text_of("settings.set_alert_channel", {**DISCORD, "name": "ops"})
    assert "https://discord.com ****" in text
    assert "This REPLACES the discord channel 'ops' now set." in text
    assert "Remove the alert channel 'ops' (discord)" in approval_text_of(
        "settings.clear_alert_channel", {"name": "ops"})


def test_a_stale_approval_writes_nothing(ui, box, sent):
    approved = approval(ui, "settings.set_alert_channel", NTFY)
    box.config_file.write_text(YML + "# edited at the terminal\n")
    before = files(box)
    with pytest.raises(ActionError) as stale:
        ui[0].invoke("settings.set_alert_channel", NTFY, shared.PLUGIN, approval=approved)
    assert stale.value.code is ErrorCode.STALE_APPROVAL
    assert files(box) == before and sent == []


def test_other_params_than_approved_are_refused(ui, box, sent):
    approved = approval(ui, "settings.set_alert_channel", NTFY)
    with pytest.raises(ActionError) as refused:
        ui[0].invoke("settings.set_alert_channel", {**NTFY, "token": "tk_other_token_9"},
                     shared.PLUGIN, approval=approved)
    assert refused.value.code is ErrorCode.APPROVAL_INVALID
    assert sent == [] and listed(box) is None


def test_a_failed_test_send_through_the_api_saves_nothing(ui, box, sent):
    sent.deliver = False
    approved = approval(ui, "settings.set_alert_channel", DISCORD)
    before = files(box)
    with pytest.raises(ActionError) as failed:
        ui[0].invoke("settings.set_alert_channel", DISCORD, shared.PLUGIN, approval=approved)
    assert failed.value.code is ErrorCode.FAILED and files(box) == before
    assert leaks(box, failed.value.message) == []


# ---------- the view and the test sends ----------

ALL = YML.replace('user_key: ""', 'user_key: "uQiRzpo4DXghDmr9QzzfQu27cmVRsG"').replace(
    'app_token: ""', 'app_token: "azGDORePK8gMaC0QOYAMyEEuzJnyUi"')


def _configure(paths):
    paths.config_file.write_text(with_alert_channels(
        ALL, [NTFY, TELEGRAM, DISCORD, WEBHOOK, {"name": "bad", "type": "slack",
                                                 "webhook_url": "https://x.example/1"}]))


def test_get_lists_channels_masked_with_their_last_attempt(ui, box, monkeypatch):
    at = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr("boxmunge.alert_channels.status.read", lambda _p, name, _now=None: (
        Status(at, False, "HTTP 429 from discord.com", at) if name == "ops" else None))
    _configure(box)
    data = ui[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(ui)).data
    by = {c["name"]: c for c in data["channels"]}
    assert list(by) == ["pushover", "phone", "tg", "ops", "hook"]
    assert by["phone"]["target"] == "https://ntfy.sh"
    assert by["phone"]["secrets"]["topic"] == "****" + TOPIC[-4:]
    assert by["phone"]["secrets"]["token"] == "****" + NTFY_TOKEN[-4:]
    assert by["tg"]["target"] == "-100123"
    assert by["ops"]["secrets"]["webhook_url"] == "https://discord.com ****" + DISCORD_URL[-4:]
    assert by["ops"]["last"] == {"at": "2026-12-19T10:00:00Z", "ok": False,
                                 "reason": "HTTP 429 from discord.com",
                                 "retry_after": "2026-12-19T10:00:00Z"}
    assert by["hook"]["secrets"]["hmac_secret"] == "****" + HMAC[-4:]
    assert by["pushover"]["secrets"]["app_token"] == "****nyUi"
    assert by["pushover"]["target"] is None
    assert by["phone"]["last"] is None and by["phone"]["allow_private"] is False
    assert by["ops"]["last_problem"] is None
    assert (by["phone"]["server"], by["phone"]["chat_id"]) == ("https://ntfy.sh", None)
    assert (by["tg"]["chat_id"], by["tg"]["server"]) == ("-100123", None)
    assert by["ops"]["server"] is None and by["ops"]["chat_id"] is None
    assert [b["name"] for b in data["broken"]] == ["bad"]
    assert data["alerts"]["configured"] is True
    assert leaks(box, json.dumps(data)) == []


def test_get_gives_an_ntfy_server_whole_so_a_change_keeps_its_port_and_path(ui, box, monkeypatch):
    monkeypatch.setattr("boxmunge.alert_channels.status.read", lambda _p, _n, _now=None: None)
    server = "https://ntfy.example.com:8443/ntfy"
    box.config_file.write_text(with_alert_channels(ALL, [{**NTFY, "server": server}, TELEGRAM]))
    data = ui[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(ui)).data
    by = {c["name"]: c for c in data["channels"]}
    assert by["phone"]["server"] == server
    assert by["phone"]["target"] == "https://ntfy.example.com"   # the short form stays for the list
    assert by["tg"]["chat_id"] == "-100123"
    assert leaks(box, json.dumps(data)) == []


def test_an_unreadable_record_degrades_only_its_channel(ui, box, monkeypatch):
    from boxmunge.alert_channels.status import StatusError

    def read(_p, name, _now=None):
        if name == "tg":
            raise StatusError("/x/tg.json is unreadable (it is not a status record): remove "
                              "/x/tg.json; the next alert writes a new one")
        return None
    monkeypatch.setattr("boxmunge.alert_channels.status.read", read)
    _configure(box)
    data = ui[0].invoke("settings.get", {}, shared.PLUGIN, session_proof=proof(ui)).data
    by = {c["name"]: c for c in data["channels"]}
    assert by["tg"]["last"] is None
    assert by["tg"]["last_problem"].startswith("status unreadable: ")
    assert "remove /x/tg.json" in by["tg"]["last_problem"]
    assert all(by[n]["last_problem"] is None for n in by if n != "tg")


def test_the_test_send_before_save_runs_inside_the_lane_budget(box, monkeypatch):
    from boxmunge import alert_channels_settings
    from boxmunge.alert_channels import http
    from boxmunge.setup_lane import CALL_TIMEOUT, PROBE_BUDGET
    seen = []

    def send(channel, alert):
        seen.append(http._deadline.get())
        return Outcome(channel.name, channel.type, True, None)
    monkeypatch.setattr("boxmunge.alert_channels_settings._test_alert",
                        lambda host: SimpleNamespace(box=host, title="alerts set up"))
    alert_channels_settings.apply(box, NTFY, send=send)
    assert seen[0] is not None
    assert alert_channels_settings.TEST_SEND_BUDGET < PROBE_BUDGET < CALL_TIMEOUT


def test_the_channel_schema_admits_no_unmasked_secret():
    entry = {"name": "ops", "type": "discord", "target": "https://discord.com",
             "allow_private": False, "last": None, "last_problem": None,
             "server": None, "chat_id": None,
             "secrets": {k: None for k in CHANNEL["properties"]["secrets"]["properties"]}}
    assert validate(CHANNEL, entry) == []
    for name, value in (("webhook_url", DISCORD_URL), ("topic", TOPIC),
                        ("webhook_url", "https://discord.com " + DISCORD_PATH),
                        ("bot_token", BOT_TOKEN)):
        leaked = {**entry, "secrets": {**entry["secrets"], name: value}}
        assert validate(CHANNEL, leaked), name


@pytest.fixture
def delivered(monkeypatch):
    calls = []
    outcomes = {}

    def deliver(_paths, targets, alert):
        calls.append([c.name for c in targets])
        return [Outcome(c.name, c.type, *outcomes.get(c.name, (True, None))) for c in targets]
    monkeypatch.setattr("boxmunge.api.settings_view._deliver", deliver)
    monkeypatch.setattr("boxmunge.api.settings_view._test", lambda host: host)
    monkeypatch.setattr("boxmunge.alert_channels.status.read", lambda _p, _n, _now=None: None)
    return SimpleNamespace(calls=calls, outcomes=outcomes)


def test_test_alerts_sends_to_every_channel(ui, box, delivered):
    with pytest.raises(ActionError) as none:
        ui[0].invoke("settings.test_alerts", {}, shared.PLUGIN, session_proof=proof(ui))
    assert none.value.code is ErrorCode.INVALID_PARAMS
    _configure(box)
    delivered.outcomes["tg"] = (False, "HTTP 403 from api.telegram.org")
    data = ui[0].invoke("settings.test_alerts", {}, shared.PLUGIN, session_proof=proof(ui)).data
    assert data["sent"] is True and delivered.calls == [["pushover", "phone", "tg", "ops", "hook"]]
    assert data["channels"][2] == {"name": "tg", "type": "telegram", "delivered": False,
                                   "reason": "HTTP 403 from api.telegram.org"}
    for name in ("pushover", "phone", "ops", "hook"):
        delivered.outcomes[name] = (False, "timed out")
    with pytest.raises(ActionError) as failed:
        ui[0].invoke("settings.test_alerts", {}, shared.PLUGIN, session_proof=proof(ui))
    assert failed.value.code is ErrorCode.FAILED and "tg (telegram): HTTP 403" in str(
        failed.value.message)


def test_test_alert_channel_sends_to_one(ui, box, delivered):
    _configure(box)
    data = ui[0].invoke("settings.test_alert_channel", {"name": "ops"}, shared.PLUGIN,
                        session_proof=proof(ui)).data
    assert data == {"name": "ops", "type": "discord", "sent": True}
    assert delivered.calls == [["ops"]]
    delivered.outcomes["ops"] = (False, "HTTP 404 from discord.com")
    with pytest.raises(ActionError) as failed:
        ui[0].invoke("settings.test_alert_channel", {"name": "ops"}, shared.PLUGIN,
                     session_proof=proof(ui))
    assert failed.value.code is ErrorCode.FAILED and "HTTP 404" in failed.value.message
    for name, why in (("nope", "No alert channel"), ("bad", "cannot be used")):
        with pytest.raises(ActionError, match=why) as refused:
            ui[0].invoke("settings.test_alert_channel", {"name": name}, shared.PLUGIN,
                         session_proof=proof(ui))
        assert refused.value.code is ErrorCode.INVALID_PARAMS
    with pytest.raises(ActionError) as no_session:
        ui[0].invoke("settings.test_alert_channel", {"name": "ops"}, shared.PLUGIN)
    assert no_session.value.code is not ErrorCode.FAILED
