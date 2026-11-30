# SPDX-License-Identifier: Apache-2.0
"""Text for the supply-chain views (supply_chain.views), at 80 columns.

Each service is two or more lines: its name, tier and approved digest
(the first 19 characters), then, indented, what the next change waits for
and why the service has its tier.
"""
from __future__ import annotations

import textwrap
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from boxmunge.supply_chain.cooldown import MOVED_ON_REMEDY

WIDTH = 80
_INDENT = "    "


def short_digest(digest: str | None) -> str:
    return digest[:19] if digest else "-"


def _when(stamp: str) -> str:
    moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def soak_text(service: dict[str, Any]) -> str | None:
    soak = service["soak"]
    if soak == "pending":
        return "a newer digest is pending approval"
    if soak == "soaking":
        return f"a newer digest is soaking until {_when(service['clears_at'])}"
    if soak == "moved_on":
        return (f"the tag moved on before a newer digest finished its cooldown; nothing "
                f"applied ({MOVED_ON_REMEDY})")
    if soak == "soaked":
        return (f"a newer digest soaked {_when(service['clears_at'])}; the next "
                f"container-update applies it")
    return None


def detail_text(service: dict[str, Any]) -> str:
    """Everything after the first line, as one sentence list."""
    parts = []
    if not service["declared"]:
        parts.append("no longer declared (not counted)")
    parts.append(service["why"])
    if service["base_tiers"]:
        parts.append("bases: " + ", ".join(
            f"{b['ref']} {b['tier']}" + (f" ({b['why']})" if b["why"] else "")
            for b in service["base_tiers"]))
    if service["floating_tag"]:
        parts.append("floating tag")
    soak = soak_text(service)
    if soak:
        parts.append(soak)
    if service["last_failed"]:
        parts.append(f"{short_digest(service['last_failed'])} failed to apply; see "
                     f"container-update")
    return "; ".join(parts)


def service_lines(label: str, service: dict[str, Any], indent: str = "") -> list[str]:
    head = (f"{indent}{label:<{27 - len(indent)}} {service['tier']:<10} "
            f"{short_digest(service['approved_digest'])}")
    body = textwrap.wrap(detail_text(service), WIDTH, initial_indent=indent + _INDENT,
                         subsequent_indent=indent + _INDENT, break_on_hyphens=False)
    return [head, *body]


def format_text(targets: Iterable[dict[str, Any]]) -> str:
    """Every service of every target, `<target>/<service>`."""
    lines = [f"{'TARGET/SERVICE':<27} {'TIER':<10} APPROVED"]
    for target in targets:
        for service in target["services"]:
            lines += service_lines(f"{target['target']}/{service['service']}", service)
    return "\n".join(lines)


def target_lines(target: dict[str, Any]) -> list[str]:
    """A target's services as an indented block (`security <project>`)."""
    lines: list[str] = []
    for service in target["services"]:
        lines += service_lines(service["service"] + ":", service, indent="  ")
    return lines


def tier_line(counts: dict[str, Any]) -> str:
    """`2 cooldown, 1 built (1 untrusted base)`: the tiers present, in the
    stable order, with a built service's bases by tier."""
    bases = ", ".join(f"{n} {tier} base{'s' if n > 1 else ''}"
                      for tier, n in counts["bases"].items() if n)
    parts = []
    for tier, n in counts.items():
        if tier == "bases" or not n:
            continue
        parts.append(f"{n} {tier}" + (f" ({bases})" if tier == "built" and bases else ""))
    return ", ".join(parts) or "no services"


def status_cell(counts: dict[str, Any]) -> str:
    """The compact form for the status table: what is untrusted, else how
    many services are protected."""
    total = sum(n for tier, n in counts.items() if tier != "bases")
    untrusted, bases = counts["untrusted"], counts["bases"]["untrusted"]
    parts = []
    if untrusted:
        parts.append(f"{untrusted}/{total} untrusted")
    if bases:
        parts.append(f"{bases} untrusted base{'s' if bases > 1 else ''}")
    if parts:
        return ", ".join(parts)
    return f"{total} protected" if total else "no services"
