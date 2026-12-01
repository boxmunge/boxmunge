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
serves it (domain_index.serves: an exact host beats a wildcard, and a
wildcard counts only while every other project's domains are known). No
substring match anywhere.

What is shown is an allowlist of fields. Free text (msg, error, the ACME
problem) has URLs and email addresses redacted, and is withheld whole if
it still names a host the project does not serve. A host is any maximal run
of host characters with a dot and a label starting with a letter, punctuation
stripped from its ends. The CA hosts Caddy uses are allowed, and so is
`_acme-challenge.<n>` for a name n the project serves or the base of one of
its wildcard hosts. Each text is cut at TEXT_MAX.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from boxmunge.domain_index import ProjectDomains, normalise, serves
from boxmunge.safe_text import clean, line

# Fields that carry certificate names (certmagic, acmez, caddytls).
DOMAIN_FIELDS = ("identifier", "identifiers", "domain", "domains", "names", "subjects",
                 "subject", "sans", "dns_name", "server_name", "sni")
# A client hello's name: owned by whoever serves it, wildcards included.
HELLO_FIELDS = frozenset({"server_name", "sni"})
WITHHELD = "(withheld: names a domain outside this project)"
URL_WITHHELD = "(url withheld)"
EMAIL_WITHHELD = "(email withheld)"
ENTRIES_MAX = 500
TEXT_MAX = 2000
LABEL_MAX = 80   # a level or a logger name
CUT = " (cut)"
# Caddy's default ACME CAs (Let's Encrypt, its staging CA, ZeroSSL) and
# their certmagic issuer keys, which errors name outside URLs.
CA_HOSTS = frozenset({
    "acme-v02.api.letsencrypt.org", "acme-staging-v02.api.letsencrypt.org",
    "acme.zerossl.com", "acme-v02.api.letsencrypt.org-directory",
    "acme-staging-v02.api.letsencrypt.org-directory", "acme.zerossl.com-v2-dv90",
})
ACME_CHALLENGE = "_acme-challenge."
_TS_MAX = 1e11   # seconds since the epoch: a ts past this is not Caddy's

_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s()\[\]{}<>\"',;]+", re.IGNORECASE)
_EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_RUN = re.compile(r"[a-z0-9_.*-]+")


def host_tokens(text: str) -> list[str]:
    """Every hostname-looking token in *text* (lowercased): each maximal run
    of host characters, its ends stripped of punctuation (a leading `*.`
    kept), that has a dot and a label after the first starting with a
    letter. `a..b.com`, `b.com.1` and `*b.com` all count."""
    tokens = []
    for run in _RUN.findall(text.lower()):
        token = run.rstrip(".-*_")
        if not token.startswith("*."):
            token = token.lstrip(".-*")
        labels = token.split(".")
        if len(labels) > 1 and any(label[:1].isalpha() for label in labels[1:]):
            tokens.append(token)
    return tokens


def _cut(text: str) -> str:
    """*text* without control characters, cut at TEXT_MAX."""
    text = clean(text, None)
    return text if len(text) <= TEXT_MAX else text[:TEXT_MAX] + CUT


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
            return serves(self.index, self.project, name)
        return name in self.names

    def _allowed(self, token: str) -> bool:
        if token.startswith(ACME_CHALLENGE):
            token = token[len(ACME_CHALLENGE):]
            if "*." + token in self.names:   # a wildcard certificate's DNS-01 record
                return True
        return (token in self.names or token == self.domain or token in CA_HOSTS
                or serves(self.index, self.project, token))

    def text(self, value: Any) -> str | None:
        """Free text with URLs and emails redacted, cut at TEXT_MAX;
        WITHHELD if it still names a host the project does not serve."""
        if not isinstance(value, str):
            return None
        redacted = _EMAIL.sub(EMAIL_WITHHELD, _URL.sub(URL_WITHHELD, value))
        if not all(self._allowed(t) for t in host_tokens(redacted)):
            return WITHHELD
        return _cut(redacted)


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
        "level": line(entry["level"], LABEL_MAX),
        "logger": line(entry["logger"], LABEL_MAX),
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
