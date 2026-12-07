# SPDX-License-Identifier: Apache-2.0
"""CrowdSec's alert database: configured flush bound and the oldest alert.

The database is opened read-only (mode=ro), never written; the bound comes
from config.yaml with config.yaml.local laid over it, as CrowdSec merges them.
"""
from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from boxmunge.retention.rows import OWNER_DEBIAN, Row, parse_time

CONFIG = Path("/etc/crowdsec/config.yaml")
DB = Path("/var/lib/crowdsec/data/crowdsec.db")
DEFAULT_BOUND = "CrowdSec default (flush not set): no age limit"


def _flush(path: Path, required: bool) -> dict[str, Any] | None:
    """db_config.flush of one file, or None if the file is absent and not required."""
    try:
        doc = yaml.safe_load(path.read_text())
    except FileNotFoundError:
        if required:
            raise
        return None
    flush = ((doc or {}).get("db_config") or {}).get("flush")
    return flush if flush is not None else {}


def crowdsec_bound(config: Path = CONFIG) -> str:
    try:
        flush: dict[str, Any] = {}
        for path, required in ((config, True), (config.with_name(config.name + ".local"), False)):
            flush.update(_flush(path, required) or {})
    except FileNotFoundError:
        return f"unreadable: {config} does not exist (CrowdSec not installed?)"
    except (OSError, yaml.YAMLError, AttributeError) as e:
        return f"unreadable: {config} ({type(e).__name__})"
    if not flush:
        return DEFAULT_BOUND
    return "flush: " + ", ".join(f"{k}={v}" for k, v in sorted(flush.items()))


def oldest_alert(db: Path = DB):
    """(time, "") of the oldest alert, or (None, why not)."""
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute("SELECT created_at FROM alerts ORDER BY created_at ASC LIMIT 1"
                               ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        return None, f"cannot read {db} read-only: {e}"
    if row is None:
        return None, "no alerts"
    try:
        return parse_time(str(row[0])), ""
    except ValueError as e:
        return None, f"alert time not understood: {e}"


def collect(max_age: timedelta | None, config: Path = CONFIG, db: Path = DB) -> Row:
    at, note = oldest_alert(db)
    return Row("crowdsec alerts (alerts, decisions, events)", OWNER_DEBIAN,
               crowdsec_bound(config), max_age, at, note)
