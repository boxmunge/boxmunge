# SPDX-License-Identifier: Apache-2.0
"""One project's certificate entries from Caddy's runtime log, and nothing else.

Caddy (2.11, certmagic 0.25, acmez 3.1) writes its runtime log as JSON lines
on the container's stderr. Certificate work logs under `tls.*`:
tls.obtain, tls.renew, tls.handshake, tls.on_demand, tls.cache.maintenance,
tls.issuance.acme and the ACME client tls.issuance.acme.acme_client; some
handshake entries log as plain `tls`. Only those loggers are read.

The box serves many projects, so an entry is shown to a project only when
it names at least one domain and every domain it names is the project's:
an exact manifest host after normalisation (domain_index.normalise), or a
wildcard host's literal name (`*.example.com`, the certificate's name). A
client hello's server name is the one exception: it goes to whoever
serves it (domain_index.lookup, where an exact host beats a wildcard). No
substring match anywhere.

What is shown is an allowlist of fields. Free text (msg, error, the ACME
problem) has URLs and email addresses redacted, and is withheld whole if
it still names a host the project does not own.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from boxmunge.domain_index import ProjectDomains, lookup, normalise

# Fields that carry certificate names (certmagic, acmez, caddytls).
DOMAIN_FIELDS = ("identifier", "identifiers", "domain", "domains", "names", "subjects",
                 "subject", "sans", "dns_name", "server_name", "sni")
# A client hello's name: owned by whoever serves it, wildcards included.
HELLO_FIELDS = frozenset({"server_name", "sni"})
WITHHELD = "(withheld: names a domain outside this project)"
URL_WITHHELD = "(url withheld)"
EMAIL_WITHHELD = "(email withheld)"
ENTRIES_MAX = 500
_TS_MAX = 1e11   # seconds since the epoch: a ts past this is not Caddy's

_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s()\[\]{}<>\"',;]+", re.IGNORECASE)
_EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
# A hostname-looking token, matched whole: labels joined by dots, ending in
# a label that starts with a letter. Never a piece of a longer token.
_HOST = re.compile(
    r"(?<![a-z0-9_.*-])(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+"
    r"[a-z](?:[a-z0-9-]*[a-z0-9])?(?![a-z0-9_-]|\.[a-z0-9_])")


@dataclass(frozen=True)
class TlsLog:
    entries: list[dict[str, Any]]   # oldest first, at most ENTRIES_MAX
    omitted: int                     # older matching entries beyond ENTRIES_MAX
    filtered: int                    # lines read that are not this project's entries


@dataclass(frozen=True)
class _Owner:
    project: str
    names: frozenset[str]       # the project's own domains, normalised
    domain: str | None          # the one domain asked for, normalised
    index: list[ProjectDomains]

    def owns(self, field: str, value: str) -> bool:
        name = normalise(value)
        if self.domain is not None:
            return name == self.domain
        if field in HELLO_FIELDS:
            return any(m.domain.project == self.project for m in lookup(self.index, name))
        return name in self.names

    def text(self, value: Any) -> str | None:
        """Free text with URLs and emails redacted; WITHHELD if it still
        names a host that is not the project's."""
        if not isinstance(value, str):
            return None
        redacted = _EMAIL.sub(EMAIL_WITHHELD, _URL.sub(URL_WITHHELD, value))
        allowed = self.names | ({self.domain} if self.domain else set())
        if any(normalise(t) not in allowed for t in _HOST.findall(redacted.lower())):
            return WITHHELD
        return redacted


def _is_tls_logger(logger: Any) -> bool:
    return isinstance(logger, str) and (logger == "tls" or logger.startswith("tls."))


def _domain_values(entry: dict[str, Any]) -> list[tuple[str, str]] | None:
    """(field, name) for every domain the entry names; None when a domain
    field holds something other than a name or a list of names."""
    found = []
    for field in DOMAIN_FIELDS:
        value = entry.get(field)
        values = value if isinstance(value, list) else [value] if value is not None else []
        if not all(isinstance(v, str) for v in values):
            return None
        found += [(field, v) for v in values]
    return found


def _number(value: Any) -> float | None:
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
    return value if is_number else None


def _problem(value: Any) -> str | None:
    """An ACME problem's type and detail (acmez logs the whole object)."""
    if not isinstance(value, dict):
        return None
    parts = [value.get(k) for k in ("type", "detail") if isinstance(value.get(k), str)]
    return ": ".join(parts) or None


def _view(entry: dict[str, Any], names: list[str], owner: _Owner) -> dict[str, Any]:
    attempt = entry.get("attempt")
    challenge = entry.get("challenge_type")
    return {
        "ts": datetime.fromtimestamp(entry["ts"], timezone.utc).isoformat().replace(
            "+00:00", "Z"),
        "level": entry["level"],
        "logger": entry["logger"],
        "msg": owner.text(entry["msg"]),
        "domains": names,
        "error": owner.text(entry.get("error")),
        "problem": owner.text(_problem(entry.get("problem"))),
        "attempt": attempt if type(attempt) is int else None,
        "retrying_in": _number(entry.get("retrying_in")),
        "remaining": _number(entry.get("remaining")),
        "challenge_type": owner.text(challenge) if isinstance(challenge, str) else None,
    }


def _entry(line: str) -> dict[str, Any] | None:
    """The line as a Caddy runtime log entry, or None if it is not one."""
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    if not (isinstance(entry, dict) and _is_tls_logger(entry.get("logger"))
            and 0 <= (_number(entry.get("ts")) or -1) < _TS_MAX
            and isinstance(entry.get("level"), str) and isinstance(entry.get("msg"), str)):
        return None
    return entry


def project_tls_log(text: str, project: ProjectDomains, index: list[ProjectDomains],
                    domain: str | None = None) -> TlsLog:
    """*project*'s TLS entries in Caddy runtime log *text* (domain: only
    those naming that one domain). The caller has checked that *domain*,
    if given, is the project's."""
    owner = _Owner(project.project, frozenset(normalise(d.name) for d in project.domains),
                   None if domain is None else normalise(domain), index)
    shown: list[dict[str, Any]] = []
    lines = [line for line in text.splitlines() if line.strip()]
    for line in lines:
        entry = _entry(line)
        values = None if entry is None else _domain_values(entry)
        if not values or not all(owner.owns(field, value) for field, value in values):
            continue
        shown.append(_view(entry, sorted({normalise(v) for _, v in values}), owner))
    kept = shown[-ENTRIES_MAX:]
    return TlsLog(entries=kept, omitted=len(shown) - len(kept), filtered=len(lines) - len(shown))
