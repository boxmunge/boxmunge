# SPDX-License-Identifier: Apache-2.0
"""What certificate Caddy serves for a host, seen from outside its container.

A TLS handshake to 127.0.0.1:443 with SNI set to the host, verified as a
browser would (the host's trust store, the name, the dates). It reads
nothing from Caddy's storage and no key: only what any client sees. A
smoke test runs inside the project's container and never touches TLS, so
this is what tells "the app is up" from "the site works".

Outcomes (STATES):
- valid: a trusted certificate for the name, with its issuer and expiry;
- missing: Caddy has no certificate for the name (it ends the handshake
  with an internal_error alert, as while issuance has not succeeded);
- invalid: a certificate that fails verification: expired, for another
  name, or from an untrusted CA (a staging CA, self-signed);
- unreachable: nothing completes a handshake on 127.0.0.1:443 (Caddy down,
  or the connection timed out).
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

VALID, MISSING, INVALID, UNREACHABLE = "valid", "missing", "invalid", "unreachable"
STATES = (VALID, MISSING, INVALID, UNREACHABLE)
ADDRESS = "127.0.0.1"
PORT = 443
TIMEOUT = 10.0
_EXPIRED, _HOSTNAME_MISMATCH = 10, 62   # OpenSSL X509_V_ERR_* codes


@dataclass(frozen=True)
class CertProbe:
    host: str
    state: str                 # one of STATES
    detail: str
    issuer: str | None = None
    not_after: str | None = None   # ISO 8601, UTC
    days_left: int | None = None

    @property
    def valid(self) -> bool:
        return self.state == VALID

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "state": self.state, "detail": self.detail,
                "issuer": self.issuer, "not_after": self.not_after,
                "days_left": self.days_left}


def _issuer(cert: dict[str, Any]) -> str | None:
    fields = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    name, org = fields.get("commonName"), fields.get("organizationName")
    if name and org:
        return f"{name} ({org})"
    return name or org


def _valid(host: str, cert: dict[str, Any], now: float) -> CertProbe:
    not_after = cert.get("notAfter")
    if not isinstance(not_after, str):
        return CertProbe(host, VALID, "trusted certificate (no expiry given)", _issuer(cert))
    expires = ssl.cert_time_to_seconds(not_after)
    iso = datetime.fromtimestamp(expires, timezone.utc).isoformat().replace("+00:00", "Z")
    days = int((expires - now) // 86400)
    return CertProbe(host, VALID, f"trusted certificate, expires {iso} ({days} days)",
                     _issuer(cert), iso, days)


def classify(host: str, error: Exception) -> CertProbe:
    """The outcome a failed handshake means."""
    if isinstance(error, ssl.SSLCertVerificationError):
        code = error.verify_code
        what = ("expired" if code == _EXPIRED else
                "for another name" if code == _HOSTNAME_MISMATCH else "not trusted")
        return CertProbe(host, INVALID, f"Caddy serves a certificate that is {what}: "
                                        f"{error.verify_message}")
    if isinstance(error, ssl.SSLError):
        if "INTERNAL_ERROR" in str(error).upper():
            return CertProbe(host, MISSING, "Caddy has no certificate for this name yet "
                                            "(handshake ended with internal_error)")
        return CertProbe(host, UNREACHABLE, f"TLS handshake failed: {error}")
    if isinstance(error, ConnectionRefusedError):
        return CertProbe(host, UNREACHABLE, f"nothing listens on {ADDRESS}:{PORT} "
                                            f"(is Caddy running?)")
    if isinstance(error, (TimeoutError, socket.timeout)):
        return CertProbe(host, UNREACHABLE, f"no handshake within {TIMEOUT:g}s")
    return CertProbe(host, UNREACHABLE, f"cannot connect to {ADDRESS}:{PORT}: {error}")


def probe_host(host: str) -> CertProbe:
    """The certificate Caddy serves *host*, from a handshake on 127.0.0.1:443."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ADDRESS, PORT), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except (OSError, ssl.SSLError) as e:   # SSLError is an OSError; named for the reader
        return classify(host, e)
    return _valid(host, cert or {}, time.time())
