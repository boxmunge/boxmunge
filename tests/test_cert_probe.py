# SPDX-License-Identifier: Apache-2.0
"""cert_probe: a handshake's outcome names what a client sees: a valid
certificate (issuer, expiry), none yet, one that fails verification, or
nothing to talk to."""
from __future__ import annotations

import ssl

import pytest

from boxmunge.cert_probe import INVALID, MISSING, UNREACHABLE, VALID, _valid, classify


def _verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] {message}")
    error.verify_code, error.verify_message = code, message
    return error


@pytest.mark.parametrize("error, state, text", [
    (ssl.SSLError(1, "[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error"),
     MISSING, "no certificate"),
    (_verify_error(10, "certificate has expired"), INVALID, "expired"),
    (_verify_error(62, "Hostname mismatch"), INVALID, "for another name"),
    (_verify_error(20, "unable to get local issuer certificate"), INVALID, "not trusted"),
    (ConnectionRefusedError(61, "refused"), UNREACHABLE, "is Caddy running"),
    (TimeoutError(), UNREACHABLE, "no handshake within"),
    (ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version"), UNREACHABLE, "failed"),
], ids=["no-cert", "expired", "mismatch", "untrusted", "refused", "timeout", "other-tls"])
def test_failed_handshakes_are_classified(error, state, text) -> None:
    probe = classify("example.com", error)
    assert probe.state == state and text in probe.detail and not probe.valid


def test_a_valid_certificate_reports_issuer_and_expiry() -> None:
    cert = {"issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),),
                       (("commonName", "R11"),)),
            "notAfter": "Mar  1 12:00:00 2027 GMT"}
    probe = _valid("example.com", cert, now=ssl.cert_time_to_seconds(
        "Feb  1 12:00:00 2027 GMT"))
    assert (probe.state, probe.issuer, probe.not_after, probe.days_left) == (
        VALID, "R11 (Let's Encrypt)", "2027-03-01T12:00:00Z", 28)
