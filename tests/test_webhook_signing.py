# SPDX-License-Identifier: Apache-2.0
import hashlib
import hmac
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from boxmunge import webhooks
from boxmunge.config_values import hook_problems

SECRET = "a1" * 32
STAMP = 1800000000


def configured(secret=SECRET):
    return {"hostname": "box.example.com", "webhooks": [{"url": "https://hooks.example.com/notify",
            "events": ["deploy"], "secret": secret}]}


def test_signs_exact_transmitted_bytes_and_timestamp(monkeypatch):
    monkeypatch.setattr(webhooks.time, "time", lambda: STAMP)
    opened = MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    assert webhooks.fire_webhook("deploy", "myapp", configured(), {"message": "café"}) == []
    request = opened.call_args.args[0]
    headers = {name.lower(): value for name, value in request.header_items()}
    assert headers["boxmunge-webhook-timestamp"] == str(STAMP)
    expected = hmac.new(bytes.fromhex(SECRET), str(STAMP).encode() + b"." + request.data,
                        hashlib.sha256).hexdigest()
    assert headers["boxmunge-webhook-signature"] == f"v1={expected}"
    assert json.loads(request.data)["details"] == {"message": "café"}
    assert SECRET.encode() not in request.data
    assert all(SECRET not in value for value in headers.values())


def test_each_webhook_uses_its_own_secret(monkeypatch):
    config = configured()
    config["webhooks"].append({"url": "https://other.example.com/notify", "events": "deploy", "secret": "b2" * 32})
    monkeypatch.setattr(webhooks.time, "time", lambda: STAMP)
    opened = MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    webhooks.fire_webhook("deploy", "myapp", config)
    first, second = [call.args[0] for call in opened.call_args_list]
    assert first.data == second.data
    assert first.get_header("Boxmunge-webhook-signature") != second.get_header("Boxmunge-webhook-signature")


@pytest.mark.parametrize("secret", [None, "", "short", "A" * 64, "g" * 64, 3, False, [], {}])
def test_bad_explicit_secret_never_becomes_unsigned(secret, monkeypatch):
    opened = MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    config = configured(secret)
    problems = hook_problems(config["webhooks"])
    assert problems and problems[0][0] == "webhooks[0].secret"
    assert "openssl rand -hex 32" in problems[0][1]
    webhooks.fire_webhook("deploy", "myapp", config)
    opened.assert_not_called()


def test_bad_hook_does_not_stop_other_signed_hooks(monkeypatch):
    config = configured("invalid")
    config["webhooks"].append({**configured()["webhooks"][0], "url": "https://other.example.com/hook"})
    opened = MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    webhooks.fire_webhook("deploy", "myapp", config)
    assert opened.call_count == 1
    assert opened.call_args.args[0].get_header("Boxmunge-webhook-signature").startswith("v1=")


def test_legacy_unsigned_delivery_is_preserved_without_repeated_warnings(paths, monkeypatch):
    config = configured()
    del config["webhooks"][0]["secret"]
    opened, warned = MagicMock(), MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    monkeypatch.setattr(webhooks, "log_warning", warned)
    for _ in range(2):
        webhooks._deliver("deploy", "myapp", config, None, paths)
    assert opened.call_count == 2
    assert opened.call_args.args[0].get_header("Boxmunge-webhook-signature") is None
    warned.assert_not_called()


@pytest.mark.usefixtures("docker_down")
@pytest.mark.parametrize("surface", ["doctor", "health"])
def test_config_checks_warn_once_per_unsigned_hook(paths, capsys, surface):
    from boxmunge.commands.doctor import run_doctor
    from boxmunge.config import load_config
    from boxmunge.health_checks.host_config import check_host_config
    signed = configured()["webhooks"][0]
    config = {"hostname": "box.example.com", "admin_email": "ops@example.com", "webhooks": [
        {"url": "https://hooks.example.com/private-token", "events": ["deploy", "stage"]},
        signed,
        {"url": "https://other.example.com/private-token", "events": "rollback"}]}
    paths.config_file.write_text(yaml.safe_dump(config))
    # Signing advice must not turn legacy configuration into a load error.
    assert load_config(paths, strict=True)["webhooks"] == config["webhooks"]
    if surface == "doctor":
        run_doctor(paths, as_json=True)
        warnings = [r for r in json.loads(capsys.readouterr().out) if r["name"] == "Webhook signing"]
        assert len(warnings) == 2 and all(r["status"] == "WARN" for r in warnings)
        text = " ".join(r["detail"] for r in warnings)
    else:
        result = check_host_config(paths)
        assert result.status == "warn"
        text = result.detail
    assert text.count("legacy unsigned webhook") == 2
    for index in (0, 2):
        assert text.count(f"webhooks[{index}] in ") == 1
        assert f"webhooks[{index}].secret" in text
    assert "webhooks[1]" not in text
    assert "openssl rand -hex 32" in text
    assert "private-token" not in text and SECRET not in text


def test_signed_hooks_need_no_signing_warning(paths):
    from boxmunge.health_checks.host_config import check_host_config
    paths.config_file.write_text(yaml.safe_dump({**configured(), "admin_email": "ops@example.com"}))
    assert check_host_config(paths).status == "ok"


def test_invalid_secret_logs_setting_and_never_its_value(paths, monkeypatch):
    invalid = "private-secret-do-not-log"
    opened = MagicMock()
    monkeypatch.setattr(webhooks._OPENER, "open", opened)
    monkeypatch.setattr(webhooks, "load_config", lambda paths: configured(invalid))
    assert webhooks.webhook_safe("deploy", "myapp", paths) is None
    text = paths.log_file.read_text()
    assert "webhooks[0].secret" in text and invalid not in text
    opened.assert_not_called()


def receiver():
    document = (Path(__file__).resolve().parents[1] / "docs/on-server/WEBHOOKS.md").read_text()
    code = document.split("```python\n", 1)[1].split("```", 1)[0]
    namespace = {}
    exec(compile(code, "WEBHOOKS.md", "exec"), namespace)
    return namespace["verified_webhook"]


def test_documented_receiver_accepts_vector_and_refuses_tamper_age_replay(monkeypatch):
    monkeypatch.setattr(webhooks.time, "time", lambda: STAMP)
    body = b'{"event":"deploy","project":"myapp"}'
    headers = webhooks.signed_headers(body, SECRET, STAMP)
    signature = headers["Boxmunge-Webhook-Signature"]
    # Fixed independent vector: raw key bytes, literal timestamp/body bytes.
    expected = hmac.new(bytes.fromhex(SECRET), b"1800000000." + body, hashlib.sha256).hexdigest()
    assert signature == "v1=" + expected
    verify = receiver()
    claimed = set()
    def once(key, expires):
        assert expires == STAMP + 301
        if key in claimed:
            return False
        claimed.add(key)
        return True
    assert verify(body, str(STAMP), signature, SECRET, once)["project"] == "myapp"
    with pytest.raises(ValueError, match="replay"):
        verify(body, str(STAMP), signature, SECRET, once)
    for altered_body, timestamp, secret in ((body + b" ", str(STAMP), SECRET),
        (body, str(STAMP + 1), SECRET), (body, str(STAMP), "b2" * 32),
        (body, str(STAMP - 301), SECRET), (body, str(STAMP + 301), SECRET)):
        with pytest.raises(ValueError):
            verify(altered_body, timestamp, signature, secret, once)
