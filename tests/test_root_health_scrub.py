# SPDX-License-Identifier: Apache-2.0
"""root_health_scrub: no secret shape or known secret value reaches root's health record."""
from __future__ import annotations

import shlex
from urllib.parse import quote

import pytest

from boxmunge.root_health_scrub import REDACTED, ScrubSourceError, scrub, secret_values

# Fixture secrets: none is real.
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.c2lnbmF0dXJlLWZpeHR1cmU"
PGP = ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGZmaXh0dXJlLXBncA\n"
       "-----END PGP PRIVATE KEY BLOCK-----")


@pytest.mark.parametrize(("text", "secret"), [
    ("api_token=tok_fixture_123456", "tok_fixture_123456"),
    ("client_secret: cs-fixture-98765", "cs-fixture-98765"),
    ("aws_secret_access_key = AKfixtureSECRET0001", "AKfixtureSECRET0001"),
    ("B2_APPLICATION_KEY=K00fixturekeyvalue", "K00fixturekeyvalue"),
    ("access_key_id='AKIAFIXTURE00001'", "AKIAFIXTURE00001"),
    ('{"password" : "hunter2fixture"}', "hunter2fixture"),
    ("key => fixturevalue42", "fixturevalue42"),
    ("Authorization: Bearer abcdef123456fixture", "abcdef123456fixture"),
    ("remote https://user:p4ssfixture@backup.example.com/x", "p4ssfixture"),
    (f"session {JWT} expired", JWT),
    (f"found {PGP} in the dump", "lQOYBGZmaXh0dXJlLXBncA"),
    ("AGE-SECRET-KEY-1FIXTURE0000000000000000000000000000000000000000000000000000",
     "AGE-SECRET-KEY-1FIXTURE"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1maXh0dXJl\n"
     "-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1maXh0dXJl"),
])
def test_secret_shapes_are_redacted(text, secret):
    out = scrub(text, frozenset())
    assert secret not in out and REDACTED in out


def test_the_name_before_a_redacted_value_stays_readable():
    assert scrub("api_token=tok_fixture_123456", frozenset()) == f"api_token={REDACTED}"


def test_plain_prose_is_left_alone():
    text = "the secret values stay put; key rotation is due; token expires within 3 days"
    assert scrub(text, frozenset()) == text


def test_control_and_ansi_sequences_are_removed():
    assert scrub("\x1b[31mred\x1b[0m\x07 done\r\nnext", frozenset()) == "red done next"


def test_known_values_in_every_encoding_are_redacted(paths):
    value = "fixture pass/word&1"
    paths.host_secrets.write_text("SMTP_PASSWORD='fixture pass/word&1'\n")
    secrets = secret_values(paths)
    for form in (value, quote(value, safe=""), shlex.quote(value)):
        assert form not in scrub(f"saw {form} here", secrets)


def test_secrets_env_legacy_and_commented_values_count(paths):
    paths.host_secrets.write_text('A="dq-fixture-value"\nB=plain-fixture-value # note\n')
    secrets = secret_values(paths)
    assert {"dq-fixture-value", "plain-fixture-value"} <= secrets


def test_rclone_values_are_secrets(paths):
    paths.rclone_config.parent.mkdir(parents=True)
    paths.rclone_config.write_text("[b2]\ntype = b2\naccount = acct-fixture-01\n"
                                   "key = K00fixturerclonekey\n")
    secrets = secret_values(paths)
    assert {"acct-fixture-01", "K00fixturerclonekey"} <= secrets
    assert "b2" not in secrets   # shorter than MIN_VALUE


def test_only_rclone_credential_fields_are_secrets(paths):
    paths.rclone_config.parent.mkdir(parents=True)
    paths.rclone_config.write_text(
        "[s3]\ntype = s3\nprovider = Other\nuser = deploy\n"
        "endpoint = s3.fixture-region.example.com\nregion = fixture-region-1\n"
        "access_key_id = AKIAFIXTUREID0001\nsecret_access_key = fixtureSecretAccess0001\n"
        "[sftp]\ntype = sftp\npass = fixture-obscured-pass\n")
    secrets = secret_values(paths)
    detail = ("deploy pushed to s3.fixture-region.example.com (fixture-region-1) with "
              "AKIAFIXTUREID0001/fixtureSecretAccess0001 via fixture-obscured-pass")
    out = scrub(detail, secrets)
    assert out.startswith("deploy pushed to s3.fixture-region.example.com (fixture-region-1)")
    for secret in ("AKIAFIXTUREID0001", "fixtureSecretAccess0001", "fixture-obscured-pass"):
        assert secret not in out


def test_an_unparseable_rclone_conf_raises_without_its_text(paths):
    paths.rclone_config.parent.mkdir(parents=True)
    paths.rclone_config.write_text("[b2]\nkey = K00secretfixture\n[b2]\nkey = again\n")
    with pytest.raises(ScrubSourceError) as e:
        secret_values(paths)
    assert "K00secretfixture" not in str(e.value) and "line" in str(e.value)
    assert e.value.__suppress_context__


@pytest.mark.parametrize("key", ["apiKey", "user_key", "access_key_id", "keyId", "client_secret",
                                 "Token", "webhook_url"])
def test_credential_named_config_keys_count(paths, key):
    paths.config_file.write_text(f"svc:\n  {key}: cfg-fixture-secret\n  region: us-east-fixture\n")
    secrets = secret_values(paths)
    assert "cfg-fixture-secret" in secrets and "us-east-fixture" not in secrets


def test_an_unparseable_config_raises_with_type_and_line_only(paths):
    paths.config_file.write_text("hostname: box\npushover: [app_token: s3cretfixture\n")
    with pytest.raises(ScrubSourceError) as e:
        secret_values(paths)
    message = str(e.value)
    assert "s3cretfixture" not in message and "pushover" not in message
    assert "line" in message and "Error" in message


def test_a_linked_source_raises(paths, tmp_path):
    target = tmp_path / "elsewhere.env"
    target.write_text("X=fixture-linked-secret\n")
    paths.host_secrets.symlink_to(target)
    with pytest.raises(ScrubSourceError):
        secret_values(paths)
