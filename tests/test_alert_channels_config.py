# SPDX-License-Identifier: Apache-2.0
"""Alert channels end to end: boxmunge.yml -> notify -> status -> health,
and no secret in any log line, record, health detail or outcome."""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import alert_channels
from boxmunge.alert_channels import send
from boxmunge.commands.health_cmd import _checks
from boxmunge.config import ConfigError, load_config
from boxmunge.health_checks.alerts import channel_checks, check_alerts
from boxmunge.notify import notify
from tests.alert_channels_net import Net, answer

BOT = "123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQ"
SECRETS = ["tOpIcSeCrEt_123", "tk_ntfysecret999", BOT, "AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQ",
           "DiScOrDsEcReTtOkEn_abcdefgh", "SlackSecretXYZ123", "WebhookPathSecret42",
           "0123456789abcdef" * 4, "uPushoverUserKey1", "aPushoverAppTok1"]
FULL = f"""hostname: box.example.com
pushover:
  user_key: uPushoverUserKey1
  app_token: aPushoverAppTok1
alerts:
  channels:
    - {{name: phone, type: ntfy, topic: tOpIcSeCrEt_123, token: tk_ntfysecret999}}
    - {{name: tg, type: telegram, bot_token: "{BOT}", chat_id: -100123}}
    - {{name: ops, type: discord,
        webhook_url: "https://discord.com/api/webhooks/123456789/DiScOrDsEcReTtOkEn_abcdefgh"}}
    - {{name: team, type: slack,
        webhook_url: "https://hooks.slack.com/services/T000/B000/SlackSecretXYZ123"}}
    - {{name: hook, type: webhook, webhook_url: "https://hooks.example.com/in/WebhookPathSecret42",
        hmac_secret: "{'0123456789abcdef' * 4}"}}
"""
HOSTS = ["ntfy.sh", "api.telegram.org", "discord.com", "hooks.slack.com", "hooks.example.com"]


@pytest.fixture(autouse=True)
def _fresh_spacing():
    send._last_call.clear()
    send._channel_locks.clear()
    with patch.object(send.time, "sleep"):
        yield


def _write(paths, text):
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(text)


def _log(paths) -> list[dict]:
    if not paths.log_file.exists():
        return []
    return [json.loads(x) for x in paths.log_file.read_text().splitlines() if x]


@pytest.fixture
def net(monkeypatch):
    return Net(dns={h: ["93.184.216.34"] for h in HOSTS}).install(monkeypatch)


def _everything_said(paths) -> str:
    said = [json.dumps(_log(paths))]
    if paths.alert_channel_state.exists():
        said += [p.read_text() for p in paths.alert_channel_state.iterdir()]
    said += [check_alerts(paths).detail]
    said += [check().detail for _name, check in channel_checks(paths)]
    return "\n".join(said)


def _no_secret(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text, secret


def test_full_config_loads_strictly(paths):
    _write(paths, FULL)
    load_config(paths, strict=True)


def test_every_channel_is_sent_and_a_partial_failure_is_still_delivered(paths, net):
    _write(paths, FULL)
    net.reply = answer(500, b"echo " + "|".join(SECRETS).encode())
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=True) as po:
        assert notify(paths, "t", "b", component="health") is True
    po.assert_called_once()
    assert len(net.connects) == 5
    errors = [e["msg"] for e in _log(paths) if e["level"] == "error"]
    assert len(errors) == 5
    assert any("Alert not sent (t) to tg (telegram): https://api.telegram.org: HTTP 500" in m
               for m in errors)
    _no_secret(_everything_said(paths))
    rows = {name: check() for name, check in channel_checks(paths)}
    assert rows["alert-channel-pushover"].status == "ok"
    assert rows["alert-channel-tg"].status == "warn" and "HTTP 500" in rows["alert-channel-tg"].detail
    assert check_alerts(paths).status == "ok"


def test_all_fail_is_false_and_no_secret_leaks_from_exception_text(paths, net):
    _write(paths, FULL)
    net.connect_error = OSError("refused: " + " ".join(SECRETS))
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=False):
        assert notify(paths, "t", "b", component="health") is False
    _no_secret(_everything_said(paths))
    summary = check_alerts(paths)
    assert summary.status == "warn" and "reached no channel" in summary.detail


def test_test_alert_reports_each_channel(paths, net, capsys, monkeypatch):
    from boxmunge.commands import test_alert
    _write(paths, FULL)
    monkeypatch.setattr(test_alert, "BoxPaths", lambda: paths)
    net.reply = answer(429)
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=True), \
            pytest.raises(SystemExit) as code:
        test_alert.cmd_test_alert([])
    assert code.value.code == 1
    out, err = capsys.readouterr()
    assert "pushover (pushover): delivered" in out
    assert "tg (telegram): https://api.telegram.org: HTTP 429; rate limited until" in out
    assert "5 of 6 channel(s)" in err
    _no_secret(out + err)


def test_test_alert_none_configured_exits_1(paths, capsys, monkeypatch):
    from boxmunge.commands import test_alert
    _write(paths, "hostname: box.example.com\n")
    monkeypatch.setattr(test_alert, "BoxPaths", lambda: paths)
    with pytest.raises(SystemExit) as code:
        test_alert.cmd_test_alert([])
    assert code.value.code == 1 and "no alert channel" in capsys.readouterr().err


def test_broken_entry_is_a_config_problem_and_skipped_by_notify(paths, net):
    _write(paths, FULL + "    - {name: bad, type: ntfy, topic: 'has space', extra: 1}\n")
    with pytest.raises(ConfigError) as e:
        load_config(paths, strict=True)
    assert "'alerts.channels[5].topic'" in str(e.value)
    assert "'alerts.channels[5].extra'" in str(e.value)
    assert "has space" not in str(e.value)
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=True):
        assert notify(paths, "t", "b", component="health") is True
    assert any(e["level"] == "error" and "Alert channel bad" in e["msg"] for e in _log(paths))
    rows = {name: check() for name, check in channel_checks(paths)}
    assert rows["alert-channel-bad"].status == "warn"
    assert check_alerts(paths).status == "warn"


def test_duplicate_name_is_one_warning_row(paths):
    _write(paths, "hostname: h\nalerts:\n  channels:\n"
                  "    - {name: x, type: ntfy, topic: a}\n    - {name: x, type: ntfy, topic: b}\n")
    rows = [(name, check()) for name, check in channel_checks(paths)]
    assert [name for name, _ in rows] == ["alert-channel-x"]
    assert rows[0][1].status == "warn" and "earlier entry" in rows[0][1].detail


def test_channel_rows_join_health_and_never_error(paths):
    _write(paths, FULL)
    names = [name for name, _ in _checks(paths)]
    assert names.index("alerts") + 1 == names.index("alert-channel-pushover")
    assert "alert-channel-hook" in names
    assert all(check().status in ("ok", "warn") for _n, check in channel_checks(paths))
    assert {check().detail for _n, check in channel_checks(paths)} == {
        f"{kind}: no alert sent yet (`test-alert` confirms delivery)"
        for kind in ("pushover", "ntfy", "telegram", "discord", "slack", "webhook")}


def test_unreadable_config_costs_only_the_channel_rows(paths):
    names = [name for name, _ in _checks(paths)]
    assert "alerts" in names and not [n for n in names if n.startswith("alert-channel-")]


def test_pushover_only_config_behaves_as_before(paths):
    _write(paths, "hostname: box.example.com\npushover:\n  user_key: u\n  app_token: a\n")
    with patch("boxmunge.alert_channels.pushover.send_notification", return_value=True) as s:
        assert notify(paths, "hello", "body", component="x", priority=1) is True
    s.assert_called_once_with("u", "a", "[box.example.com] hello", "body", priority=1)
    assert check_alerts(paths).detail == ("1 alert channel configured (pushover; "
                                          "`test-alert` confirms delivery)")


def test_every_channel_secret_is_a_scrubbed_value(paths):
    from boxmunge.root_health_scrub import scrub, secret_values
    _write(paths, FULL)
    found = secret_values(paths)
    for secret in ("tOpIcSeCrEt_123", "tk_ntfysecret999", BOT, "0123456789abcdef" * 4):
        assert secret in found
    assert "tOpIcSeCrEt_123" not in scrub("topic: tOpIcSeCrEt_123", frozenset())


def _age_config(paths, days):
    import os
    import time
    old = time.time() - days * 86400
    os.utime(paths.config_file, (old, old))


@pytest.mark.parametrize("damage", ["removed", "untrusted", "future"])
def test_a_missing_or_doubtful_record_warns_never_ok(paths, monkeypatch, damage):
    """Deleting (or forging) a channel's record must not make a failing
    channel look fine: health warns and settings.get says why."""
    from datetime import datetime, timedelta, timezone

    from boxmunge.alert_channels import status
    from boxmunge.api.settings_view import channel_view
    _write(paths, FULL)
    _age_config(paths, 2)
    now = datetime.now(timezone.utc)
    status.record(paths, "tg", at=now, ok=False, reason="HTTP 403")
    if damage == "removed":
        status.path(paths, "tg").unlink()
    elif damage == "untrusted":
        monkeypatch.setattr(status, "TRUSTED_UID", -1)
    else:
        status.record(paths, "tg", at=now + timedelta(hours=3), ok=True, reason=None)
    rows = {name: check() for name, check in channel_checks(paths)}
    row = rows["alert-channel-tg"]
    assert row.status == "warn", row
    assert ("is missing" if damage == "removed" else "status unreadable") in row.detail
    tg = next(c for c in alert_channels.channels(load_config(paths))[0] if c.name == "tg")
    view = channel_view(paths, tg)
    assert view["last"] is None and view["last_problem"]


def test_a_new_channel_without_a_record_is_ok_for_a_day(paths):
    _write(paths, FULL)
    rows = {name: check() for name, check in channel_checks(paths)}
    assert rows["alert-channel-tg"].status == "ok"
    _age_config(paths, 2)
    rows = {name: check() for name, check in channel_checks(paths)}
    assert rows["alert-channel-tg"].status == "warn"


SHIM_HEALTH = Path(__file__).parent.parent / "scripts" / "boxmunge-upgrade.d" / "health.sh"


def test_every_health_row_name_passes_the_upgrade_shim_validator(paths):
    """The shim rolls back an upgrade whose health report has a row name its
    validator rejects (old shims too), so the pattern is read from the script."""
    found = re.findall(r're\.fullmatch\(r"([^"]+)", c\["name"\]\)', SHIM_HEALTH.read_text())
    assert len(found) == 1
    valid = re.compile(found[0])
    _write(paths, FULL + "    - {name: bad, type: ntfy, topic: 'has space'}\n"
                         "    - {name: Up-Per, type: ntfy, topic: t}\n"
                         "    - {type: ntfy}\n    - 7\n")
    names = [name for name, _ in _checks(paths)]
    assert "alert-channel-phone" in names and "alert-channel-bad" in names
    assert "alert-channels-6" in names and "alert-channels-8" in names
    assert not [n for n in names if not valid.fullmatch(n)]
