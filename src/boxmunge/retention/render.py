# SPDX-License-Identifier: Apache-2.0
"""Text and JSON output for a retention Report. Formatting only."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from boxmunge.retention.rows import Report, Row, describe_age


def _days(delta: timedelta) -> str:
    return f"{delta.days} d" if delta.days else "less than a day"


def _when(at: datetime | None, now: datetime) -> str:
    return f"{at:%Y-%m-%d} ({_days(now - at)})" if at else "-"


def _status(row: Row, now: datetime) -> str:
    over = row.exceeds_by(now)
    return f"EXCEEDS max_age by {_days(over)}" if over else ""


def render_text(report: Report) -> str:
    now = report.now
    head = (f"Log retention: logging.max_age {describe_age(report.log_max_age)}"
            if report.log_max_age else "Log retention: logging.max_age unset (no age limit)")
    lines = [head, ""]
    for row in report.rows:
        lines.append(row.source)
        lines.append(f"  owner:   {row.owner}")
        lines.append(f"  bound:   {row.bound}")
        lines.append(f"  target:  {row.target}")
        if row.oldest:
            oldest = f"oldest:  {_when(row.oldest, now)}"
            if row.newest:
                oldest += f"; newest {_when(row.newest, now)}"
            if row.partial:
                oldest += f" [{row.partial}]"
            lines.append(f"  {oldest}")
        else:
            lines.append(f"  oldest:  not measured: {row.oldest_note}")
        status = _status(row, now)
        if status:
            lines.append(f"  status:  {status}")
        lines.extend(f"  note:    {n}" for n in row.notes)
        lines.append("")
    lines.append(report.holds)
    lines.extend(f"not measured: {n}" for n in report.not_measured)
    return "\n".join(lines)


def to_json_doc(report: Report) -> dict[str, Any]:
    now = report.now
    return {
        "generated_at": now.isoformat(),
        "logging_max_age_days": report.log_max_age.days if report.log_max_age else None,
        "rows": [{
            "source": r.source, "owner": r.owner, "bound": r.bound,
            "target": r.target,
            "max_age_days": r.max_age.days if r.max_age else None,
            "oldest": r.oldest.isoformat() if r.oldest else None,
            "oldest_age_days": (now - r.oldest).days if r.oldest else None,
            "newest": r.newest.isoformat() if r.newest else None,
            "oldest_note": r.oldest_note,
            "exceeds_by_days": round(over / timedelta(days=1), 2) if (over := r.exceeds_by(now)) else None,
            "partial": r.partial,
            "judged": r.judged.isoformat() if r.judged else None,
            "kept_rule": r.kept,
            "notes": list(r.notes),
        } for r in report.rows],
        "holds": report.holds,
        "not_measured": list(report.not_measured),
    }
