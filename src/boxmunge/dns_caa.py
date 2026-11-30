# SPDX-License-Identifier: Apache-2.0
"""Does a host's CAA (RFC 8659) let Let's Encrypt issue for it, the way
boxmunge's Caddy validates?

The relevant set is the nearest name's CAA records (dns_view.caa). Let's
Encrypt may issue when the set has no `issue` property, or an `issue`
naming letsencrypt.org whose parameters allow it: `validationmethods`
(RFC 8657) must include http-01 or tls-alpn-01, the only challenges Caddy
uses here. An `accounturi` binds issuance to one ACME account, which may
not be Caddy's: that is a warning, not a refusal. A critical tag no CA
knows stops every CA.
"""
from __future__ import annotations

from boxmunge.dns_view import Caa

LE_CAA_DOMAIN = "letsencrypt.org"
KNOWN_CAA_TAGS = frozenset({"issue", "issuewild", "iodef", "issuemail", "issuevmc",
                            "contactemail", "contactphone"})
CADDY_METHODS = frozenset({"http-01", "tls-alpn-01"})


def _issue(value: str) -> tuple[str, dict[str, str]]:
    """(the issuer domain, its parameters) of an `issue` value."""
    domain, _, rest = value.partition(";")
    params = {}
    for part in rest.split(";"):
        key, sep, val = part.strip().partition("=")
        if sep:
            params[key.strip().lower()] = val.strip()
    return domain.strip().lower(), params


def _le_records(caa: Caa) -> list[dict[str, str]]:
    return [params for _, tag, value in caa.records if tag == "issue"
            for domain, params in [_issue(value)] if domain == LE_CAA_DOMAIN]


def caa_problem(host: str, caa: Caa) -> str | None:
    """Why CAA stops Let's Encrypt issuing for *host* through Caddy, or None."""
    if caa.error is not None:
        return f"{host}: its CAA records cannot be read ({caa.error})"
    if caa.owner is None:
        return None
    critical = sorted({t for f, t, _ in caa.records if f & 0x80 and t not in KNOWN_CAA_TAGS})
    if critical:
        return (f"{host}: CAA at {caa.owner} has a critical tag no CA may ignore "
                f"({', '.join(critical)}), so Let's Encrypt will not issue")
    issuers = [_issue(v)[0] for _, t, v in caa.records if t == "issue"]
    if not issuers:
        return None
    if LE_CAA_DOMAIN not in issuers:
        return (f"{host}: CAA at {caa.owner} allows only "
                f"{', '.join(i or '(no CA)' for i in issuers)}; add "
                f'{caa.owner}. CAA 0 issue "{LE_CAA_DOMAIN}"')
    usable = [p for p in _le_records(caa) if "validationmethods" not in p
              or CADDY_METHODS & {m.strip().lower() for m in p["validationmethods"].split(",")}]
    if not usable:
        return (f"{host}: CAA at {caa.owner} lets Let's Encrypt validate only by "
                f"{', '.join(sorted({p['validationmethods'] for p in _le_records(caa)}))}, "
                f"and Caddy here uses http-01 and tls-alpn-01; add http-01 to its "
                f"validationmethods")
    return None


def caa_warning(host: str, caa: Caa) -> str | None:
    """A CAA setting that may stop issuance without being sure to: an
    `accounturi` on every Let's Encrypt record."""
    records = _le_records(caa) if caa.error is None else []
    if records and all("accounturi" in p for p in records):
        return (f"{host}: CAA at {caa.owner} lets Let's Encrypt issue only to the ACME "
                f"account {records[0]['accounturi']}; if that is not Caddy's account on "
                f"this box, issuance is refused")
    return None
