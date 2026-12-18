# SPDX-License-Identifier: Apache-2.0
"""CrowdSec's bans and alerts, through cscli, bounded.

`cscli decisions list -o json` lists the active local bans (CrowdSec's own
and cscli's; the community blocklist is left out, as cscli does by default),
`cscli alerts list --since 24h -l 0 -o json` the last day's alerts. Both
print alerts, each with its decisions, or `null` for none. The aggregates
(counts and scenarios in plain words) are observe-level; the detail
(addresses, countries, networks) is only for the security view.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import Counter
from typing import Any

from boxmunge.traffic_shield import NO_CROWDSEC, TOO_LARGE, UNEXPECTED, UNREADABLE, Missing

MAX_BYTES = 16 << 20
TIMEOUT = 20
TOP_SCENARIOS = 8
MAX_DETAIL = 500
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DECISIONS = ("decisions", "list", "-o", "json")
ALERTS = ("alerts", "list", "--since", "24h", "-l", "0", "-o", "json")

# Scenario (without its author) -> what it means, for an owner who is not on duty.
LABELS = {
    "ssh-bf": "SSH password guessing",
    "ssh-slow-bf": "SSH password guessing (slow)",
    "ssh-time-based-bf": "SSH password guessing (slow)",
    "ssh-refused-conn": "SSH port scanning",
    "ssh-cve-2024-6387": "SSH exploit attempt",
    "http-probing": "Probing for pages that don't exist",
    "http-sensitive-files": "Probing for secret files",
    "http-path-traversal-probing": "Path traversal attempts",
    "http-admin-interface-probing": "Probing for admin pages",
    "http-backdoors-attempts": "Looking for backdoors",
    "http-bad-user-agent": "Known attack tools",
    "http-crawl-non_statics": "Aggressive crawling",
    "http-generic-bf": "Login guessing",
    "http-sqli-probing": "SQL injection attempts",
    "http-xss-probing": "Cross-site scripting attempts",
    "http-open-proxy": "Open proxy probing",
    "http-wordpress_wpconfig": "WordPress scanning",
    "http-wordpress-scan": "WordPress scanning",
    "http-bf-wordpress_bf": "WordPress login guessing",
    "http-dos-switching-ua": "Flooding",
    "netgear_rce": "Exploit attempt (known flaw)",
}


_FRACTION = re.compile(r"(\.\d{6})\d+")


def timestamp(value: Any) -> str | None:
    """A cscli time (RFC 3339, Go may print nanoseconds) in the API's format
    (UTC, trailing Z); None for anything else."""
    from datetime import datetime, timezone
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(_FRACTION.sub(r"\1", value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def label(scenario: str) -> str:
    """Plain words for a scenario name; an unknown one reads as its own name."""
    name = scenario.rsplit("/", 1)[-1]
    if name in LABELS:
        return LABELS[name]
    lowered = name.lower()
    if "cve" in lowered or lowered.startswith("vpatch-") or "-rce" in lowered:
        return "Exploit attempt (known flaw)"
    return name.replace("_", " ").replace("-", " ")


def cscli(args: tuple[str, ...]) -> str | Missing:
    """cscli's stdout, or a Missing saying why not."""
    from boxmunge.bounded_run import OutputBudgetExceeded, OutputError, run_bounded
    binary = shutil.which("cscli", path=PATH)
    if binary is None:
        return Missing(NO_CROWDSEC, "cscli is not on PATH")
    cmd = [binary, *args]
    try:
        result = run_bounded(cmd, timeout=TIMEOUT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, keep=MAX_BYTES, budget=MAX_BYTES)
    except OutputBudgetExceeded:
        return Missing(TOO_LARGE, f"cscli {' '.join(args)} printed more than {MAX_BYTES} bytes")
    except (OutputError, subprocess.TimeoutExpired, OSError) as e:
        return Missing(UNREADABLE, f"cscli {' '.join(args)}: {e}")
    if result.returncode != 0:
        return Missing(UNREADABLE, f"cscli {' '.join(args)} exited {result.returncode}: "
                                   f"{(result.stderr or '').strip()[-300:]}")
    return result.stdout


def parse_alerts(text: str) -> list[dict[str, Any]]:
    """cscli's alerts (each with its decisions); ValueError on another shape."""
    doc = json.loads(text)
    if doc is None:
        return []
    if not isinstance(doc, list) or not all(isinstance(a, dict) for a in doc):
        raise ValueError("expected a JSON list of alerts or null")
    for alert in doc:
        if not isinstance(alert.get("scenario"), str):
            raise ValueError("an alert without a scenario")
        if not isinstance(alert.get("decisions"), (list, type(None))):
            raise ValueError("an alert whose decisions are not a list")
    return doc


def _bans(alert: dict[str, Any]) -> list[dict[str, Any]]:
    return [d for d in alert.get("decisions") or [] if isinstance(d, dict) and d.get("type") == "ban"]


def read(args: tuple[str, ...]) -> list[dict[str, Any]] | Missing:
    text = cscli(args)
    if isinstance(text, Missing):
        return text
    try:
        return parse_alerts(text)
    except ValueError as e:
        return Missing(UNEXPECTED, f"cscli {' '.join(args)}: {e}")


def aggregates(active: list[dict[str, Any]] | Missing,
               day: list[dict[str, Any]] | Missing) -> dict[str, Any]:
    """Counts only: no address, country or network."""
    scenarios: list[dict[str, Any]] = []
    if not isinstance(day, Missing):
        counts = Counter(alert["scenario"] for alert in day)
        scenarios = [{"scenario": name, "label": label(name), "alerts": n}
                     for name, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_SCENARIOS]]
    return {
        "active": None if isinstance(active, Missing) else sum(len(_bans(a)) for a in active),
        "new_24h": None if isinstance(day, Missing) else sum(len(_bans(a)) for a in day),
        "alerts_24h": None if isinstance(day, Missing) else len(day),
        "scenarios_24h": scenarios,
    }


def _source(alert: dict[str, Any]) -> dict[str, Any]:
    source = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    text = lambda key: source.get(key) if isinstance(source.get(key), str) and source.get(key) else None  # noqa: E731
    return {"country": text("cn"), "network": text("as_name")}


def detail(active: list[dict[str, Any]] | Missing, day: list[dict[str, Any]] | Missing) -> dict[str, Any]:
    """The sensitive view: who is banned and who set off what, newest first."""
    bans = None
    if not isinstance(active, Missing):
        bans = [{"value": str(d.get("value", "")), "scope": str(d.get("scope", "")),
                 "scenario": a["scenario"], "label": label(a["scenario"]),
                 "until": timestamp(d.get("until")),
                 "origin": str(d.get("origin", "")), **_source(a)}
                for a in active for d in _bans(a)][:MAX_DETAIL]
    alerts = None
    if not isinstance(day, Missing):
        newest = sorted(day, key=lambda a: str(a.get("created_at") or ""), reverse=True)
        alerts = [{"at": timestamp(a.get("created_at")),
                   "value": str((a.get("source") or {}).get("value", "")) if isinstance(a.get("source"), dict) else "",
                   "scenario": a["scenario"], "label": label(a["scenario"]), **_source(a)}
                  for a in newest[:MAX_DETAIL]]
    return {"bans": bans, "alerts_24h": alerts}
