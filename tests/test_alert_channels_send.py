# SPDX-License-Identifier: Apache-2.0
"""Each alert channel's request, and deliver(): status records, 429 backoff, spacing."""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from unittest.mock import patch

import pytest

from boxmunge.alert_channels import Channel, send, status
from boxmunge.alert_channels.http import DeliveryError, Response
from boxmunge.alert_channels.send import Alert, deliver, send_one

T0 = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
HMAC = "0123456789abcdef" * 4
BOT = "123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQ"
DISCORD = "https://discord.com/api/webhooks/123456789/DiScOrDsEcReTtOkEn_abcdefgh"
SLACK = "https://hooks.slack.com/services/T000/B000/SlackSecretXYZ123"
HOOK = "https://hooks.example.com/in/WebhookPathSecret42"


def ch(name, kind, **fields) -> Channel:
    return Channel(name, kind, MappingProxyType(fields))


def alert(priority=0, title="disk full", message="sda1 at 99%") -> Alert:
    return Alert(box="box.example.com", title=title, message=message, priority=priority,
                 component="health", time=T0)


@pytest.fixture(autouse=True)
def _fresh_spacing():
    send._last_call.clear()
    send._channel_locks.clear()


class Posts:
    """http.post replaced: records (url, body, headers, allow_private)."""

    def __init__(self, status_=200, headers=None):
        self.calls: list[tuple[str, bytes, dict, bool]] = []
        self.status = status_
        self.headers = headers or {}

    def __call__(self, url, body, headers, *, allow_private, timeout=10):
        self.calls.append((url, body, dict(headers), allow_private))
        return Response(self.status, self.headers, b"{}")

    @property
    def doc(self):
        return json.loads(self.calls[-1][1])


@pytest.fixture
def posts():
    p = Posts()
    with patch("boxmunge.alert_channels.http.post", p):
        yield p


@pytest.mark.parametrize("priority,expected", [(-2, 1), (-1, 2), (0, 3), (1, 4), (2, 5)])
def test_ntfy(posts, priority, expected):
    c = ch("phone", "ntfy", topic="tOpIcSeCrEt_123", server="https://ntfy.sh",
           token="tk_ntfysecret999")
    assert send_one(c, alert(priority)).delivered
    url, _body, headers, allow_private = posts.calls[0]
    assert url == "https://ntfy.sh/" and allow_private is False
    assert headers["Authorization"] == "Bearer tk_ntfysecret999"
    assert posts.doc == {"topic": "tOpIcSeCrEt_123", "title": "[box.example.com] disk full",
                         "message": "sda1 at 99%", "priority": expected}


def test_ntfy_self_hosted_with_a_path_and_no_token(posts):
    c = ch("lan", "ntfy", topic="t", server="http://10.0.0.2:8080/ntfy/", allow_private=True)
    send_one(c, alert())
    url, _b, headers, allow_private = posts.calls[0]
    assert url == "http://10.0.0.2:8080/ntfy/" and allow_private is True
    assert "Authorization" not in headers


@pytest.mark.parametrize("priority", [-2, -1, 0, 1, 2])
def test_telegram(posts, priority):
    send_one(ch("tg", "telegram", bot_token=BOT, chat_id="-100123"), alert(priority))
    url = posts.calls[0][0]
    assert url == f"https://api.telegram.org/bot{BOT}/sendMessage"
    doc = posts.doc
    assert doc["chat_id"] == "-100123" and "parse_mode" not in doc
    assert doc.get("disable_notification", False) is (priority < 0)
    head = "[high] [box.example.com] disk full" if priority >= 1 else "[box.example.com] disk full"
    assert doc["text"] == f"{head}\n\nsda1 at 99%"


@pytest.mark.parametrize("priority", [-1, 0, 1])
def test_discord(posts, priority):
    send_one(ch("ops", "discord", webhook_url=DISCORD), alert(priority, message="@everyone x"))
    assert posts.calls[0][0] == DISCORD
    doc = posts.doc
    assert doc["allowed_mentions"] == {"parse": []}
    assert doc.get("flags") == (4096 if priority < 0 else None)
    assert doc["content"].startswith("[high] " if priority >= 1 else "[box.example.com]")


def test_discord_content_fits_2000(posts):
    send_one(ch("ops", "discord", webhook_url=DISCORD), alert(message="y" * 10000))
    assert len(posts.doc["content"]) <= 2000


def test_slack_escapes_and_marks_high(posts):
    send_one(ch("team", "slack", webhook_url=SLACK), alert(1, message="<!channel> & <a|b>"))
    assert posts.calls[0][0] == SLACK
    assert posts.doc["text"] == ("[high] [box.example.com] disk full\n\n"
                                 "&lt;!channel&gt; &amp; &lt;a|b&gt;")


def test_telegram_text_fits_4096_and_utf8_stays_small(posts):
    send_one(ch("tg", "telegram", bot_token=BOT, chat_id="1"), alert(message="\U0001F525" * 9000))
    assert len(posts.doc["text"]) <= 4096 and len(posts.calls[0][1]) <= 16 * 1024


def test_webhook_payload_and_hmac_verifies(posts):
    c = ch("hook", "webhook", webhook_url=HOOK, hmac_secret=HMAC)
    with patch("boxmunge.alert_channels.webhook.time.time", return_value=1_800_000_000):
        send_one(c, alert(2, message="line\x1b[31m red"))
    url, body, headers, allow_private = posts.calls[0]
    assert url == HOOK and allow_private is False
    assert json.loads(body) == {"box": "box.example.com", "title": "disk full",
                                "message": "line red", "priority": 2,
                                "component": "health", "time": "2026-12-19T10:00:00+00:00"}
    stamp = headers["Boxmunge-Webhook-Timestamp"]
    assert stamp == "1800000000"
    want = hmac.new(bytes.fromhex(HMAC), stamp.encode() + b"." + body, hashlib.sha256)
    assert headers["Boxmunge-Webhook-Signature"] == f"v1={want.hexdigest()}"


def test_webhook_unsigned_without_secret(posts):
    send_one(ch("hook", "webhook", webhook_url=HOOK), alert())
    assert "Boxmunge-Webhook-Signature" not in posts.calls[0][2]


def test_pushover_keeps_its_call_shape():
    c = ch("pushover", "pushover", user_key="uKey", app_token="aTok")
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=True) as s:
        assert send_one(c, alert(1)).delivered
    s.assert_called_once_with("uKey", "aTok", "[box.example.com] disk full", "sda1 at 99%",
                              priority=1)


def test_alert_rejects_out_of_range_priority():
    with pytest.raises(ValueError):
        alert(3)


# deliver: records, partial failure, backoff, spacing


def _ok(channel, a):
    return None


def _fail(channel, a):
    raise DeliveryError("https://x.example: HTTP 500")


def test_deliver_records_each_channel_and_reports_partial_failure(paths):
    good, bad = ch("good", "slack", webhook_url=SLACK), ch("bad", "discord", webhook_url=DISCORD)
    with patch.object(send, "_sender", lambda kind: _ok if kind == "slack" else _fail), \
            patch.object(send, "_now", return_value=T0):
        out = deliver(paths, [good, bad], alert())
    assert [(o.name, o.delivered) for o in out] == [("good", True), ("bad", False)]
    assert out[1].reason == "https://x.example: HTTP 500"
    assert status.read(paths, "good", T0) == status.Status(T0, True, None, None)
    assert status.read(paths, "bad", T0).reason == "https://x.example: HTTP 500"


def test_send_one_keeps_no_record(paths):
    with patch.object(send, "_sender", lambda kind: _fail):
        assert not send_one(ch("x", "slack", webhook_url=SLACK), alert()).delivered
    assert not paths.alert_channel_state.exists()


def test_429_backs_off_until_retry_after(paths):
    c = ch("tg", "telegram", bot_token=BOT, chat_id="1")
    limited = Posts(429, {"retry-after": "120"})
    with patch("boxmunge.alert_channels.http.post", limited), \
            patch.object(send, "_now", return_value=T0), patch.object(send.time, "sleep"):
        first = deliver(paths, [c], alert())
    assert first[0].reason == "https://api.telegram.org: HTTP 429; rate limited until 10:02 UTC"
    assert status.read(paths, "tg", T0).retry_after == T0 + timedelta(seconds=120)
    calls = Posts()
    with patch("boxmunge.alert_channels.http.post", calls), \
            patch.object(send, "_now", return_value=T0 + timedelta(seconds=60)):
        second = deliver(paths, [c], alert())
    assert calls.calls == []
    assert not second[0].delivered and second[0].reason == "rate limited until 10:02 UTC"
    with patch("boxmunge.alert_channels.http.post", calls), \
            patch.object(send, "_now", return_value=T0 + timedelta(seconds=121)), \
            patch.object(send.time, "sleep"):
        assert deliver(paths, [c], alert())[0].delivered
    assert len(calls.calls) == 1
    assert status.read(paths, "tg", T0 + timedelta(seconds=121)).retry_after is None


def test_spacing_between_calls_of_one_channel(paths):
    c = ch("ops", "discord", webhook_url=DISCORD)
    slept: list[float] = []
    with patch.object(send, "_sender", lambda kind: _ok), \
            patch.object(send.time, "sleep", slept.append):
        deliver(paths, [c], alert())
        deliver(paths, [c], alert())
    assert len(slept) == 1 and 1.5 < slept[0] <= 2.0


def test_no_spacing_for_webhook(paths):
    c = ch("hook", "webhook", webhook_url=HOOK)
    with patch.object(send, "_sender", lambda kind: _ok), \
            patch.object(send.time, "sleep") as sleep:
        deliver(paths, [c], alert())
        deliver(paths, [c], alert())
    sleep.assert_not_called()


def test_unwritable_status_is_logged_once_per_alert(paths):
    paths.state.mkdir(parents=True, exist_ok=True)
    paths.alert_channel_state.write_text("a file where the directory goes")
    chans = [ch("a", "slack", webhook_url=SLACK), ch("b", "webhook", webhook_url=HOOK)]
    with patch.object(send, "_sender", lambda kind: _ok), \
            patch("boxmunge.alert_channels.send.log_error") as err:
        out = deliver(paths, chans, alert())
    assert all(o.delivered for o in out)
    assert err.call_count == 1
    assert "record of a" in err.call_args.args[1] and "record of b" in err.call_args.args[1]


def test_corrupt_status_is_reported_and_replaced(paths):
    paths.alert_channel_state.mkdir(parents=True)
    (paths.alert_channel_state / "a.json").write_text("{nope")
    with patch.object(send, "_sender", lambda kind: _ok), \
            patch.object(send, "_now", return_value=T0), \
            patch("boxmunge.alert_channels.send.log_error") as err:
        assert deliver(paths, [ch("a", "slack", webhook_url=SLACK)], alert())[0].delivered
    assert "a.json is unreadable" in err.call_args.args[1]
    assert status.read(paths, "a", T0).ok


def test_a_linked_record_is_refused_not_followed(paths, tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text('{"at": "2026-12-19T10:00:00+00:00", "ok": true}')
    paths.alert_channel_state.mkdir(parents=True)
    (paths.alert_channel_state / "a.json").symlink_to(target)
    with pytest.raises(status.StatusError, match="a.json is unreadable"):
        status.read(paths, "a", T0)
    with patch.object(send, "_sender", lambda kind: _ok), \
            patch("boxmunge.alert_channels.send.log_error"):
        deliver(paths, [ch("a", "slack", webhook_url=SLACK)], alert())
    assert not (paths.alert_channel_state / "a.json").is_symlink()
    assert target.read_text().startswith('{"at": "2026-12-19T10:00:00')


def test_forget_removes_the_record(paths):
    status.record(paths, "a", at=T0, ok=True, reason=None)
    status.forget(paths, "a")
    status.forget(paths, "a")
    assert status.read(paths, "a", T0) is None


def _boom(channel, a):
    raise ValueError("https://hooks.example.com/in/WebhookPathSecret42 broke")


def test_an_unexpected_error_in_one_channel_costs_only_that_channel(paths):
    good, bad = ch("good", "slack", webhook_url=SLACK), ch("bad", "webhook", webhook_url=HOOK)
    with patch.object(send, "_sender", lambda kind: _ok if kind == "slack" else _boom), \
            patch.object(send, "_now", return_value=T0):
        out = deliver(paths, [good, bad], alert())
    assert [(o.name, o.delivered) for o in out] == [("good", True), ("bad", False)]
    assert "unexpected ValueError" in out[1].reason and "Secret" not in out[1].reason
    with patch.object(send, "_sender", lambda kind: _boom):
        one = send_one(bad, alert())
    assert not one.delivered and "unexpected ValueError" in one.reason


def test_a_record_root_did_not_write_is_not_trusted(paths, monkeypatch):
    status.record(paths, "a", at=T0, ok=True, reason=None)
    monkeypatch.setattr(status, "TRUSTED_UID", -1)
    with pytest.raises(status.StatusError, match="not trusted"):
        status.read(paths, "a", T0)


def test_another_writer_records_to_its_own_file_read_only_for_backoff(paths, monkeypatch):
    monkeypatch.setattr(status, "TRUSTED_UID", -1)   # this process is not root
    far = T0 + timedelta(days=365)
    status.record(paths, "a", at=T0, ok=True, reason=None, retry_after=far)
    assert status.deploy_path(paths, "a").exists() and not status.path(paths, "a").exists()
    assert status.read(paths, "a", T0) is None   # its `ok` is never shown
    until, problems = status.backoff_until(paths, "a", T0)
    assert until == T0 + status.BACKOFF_MAX and problems == []   # clamped to an hour


def test_a_future_dated_record_is_refused(paths):
    status.record(paths, "a", at=T0 + timedelta(hours=2), ok=True, reason=None)
    with pytest.raises(status.StatusError, match="in the future"):
        status.read(paths, "a", T0)


def test_a_far_future_backoff_is_clamped_on_read(paths):
    status.record(paths, "a", at=T0, ok=False, reason="x",
                  retry_after=T0 + timedelta(days=30))
    assert status.read(paths, "a", T0).retry_after == T0 + status.BACKOFF_MAX
