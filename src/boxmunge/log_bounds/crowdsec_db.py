# SPDX-License-Identifier: Apache-2.0
"""CrowdSec's database: db_config.flush.max_age in /etc/crowdsec/config.yaml.local.

CrowdSec 1.4.6 (Debian 13) deep-merges config.yaml.local into config.yaml
(pkg/yamlpatch: mappings merge, later wins) and starts its flush scheduler
only when db_config.flush is present (pkg/apiserver/apiserver.go). Every
minute that deletes alerts created more than max_age ago, and with them, by
the schema's cascade, their decisions, events and metas. A scheduler that
runs every minute meets the ceiling at max_age itself. The age is written in
hours, which every Go duration parser reads. max_items is not set.

The packaged config.yaml already sets flush (max_items 5000, max_age 7d), as
may an operator. boxmunge never lengthens it: when config.yaml's own max_age
is as strict as logging.max_age or stricter, nothing is written (a block of
boxmunge's from a longer-lived setting is removed) and that is noted. Only a
stricter logging.max_age is written, and the merge keeps max_items.

boxmunge owns one block of the file, between marker lines, and nothing else
in it: an operator's own keys stay as written. The block is appended, so an
operator's top-level db_config would collide with it (a YAML key given
twice): that is refused, naming what to do, as is a file that is not YAML.
Unset, the block is removed, and so is a file left with nothing else.
CrowdSec is restarted only when the file changes (a reload is not relied on
to restart the scheduler).
"""
from __future__ import annotations

import re

import yaml

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_bounds.plan import Config, SourcePlan
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "crowdsec database"
UNIT = "crowdsec"
BEGIN = "# >>> boxmunge retention (logging.max_age; managed by retention-apply, do not edit)"
END = "# <<< boxmunge retention"


def block(horizon: Horizon) -> str:
    return (f"{BEGIN}\n"
            f"db_config:\n"
            f"  flush:\n"
            f"    max_age: {horizon.days * 24}h\n"
            f"{END}\n")


def split(text: str, path) -> str:
    """The file without boxmunge's block. Raises BoundsError for markers
    that are not one BEGIN line followed by one END line."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if line.rstrip("\n") == BEGIN]
    ends = [i for i, line in enumerate(lines) if line.rstrip("\n") == END]
    if not begins and not ends:
        return text
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise BoundsError(f"{path} has boxmunge's retention markers out of order or "
                          f"repeated; remove the lines from '{BEGIN}' to '{END}' and run "
                          f"`sudo boxmunge-server retention-apply`")
    return "".join(lines[:begins[0]] + lines[ends[0] + 1:])


def _operators_keys(rest: str, path) -> None:
    try:
        doc = yaml.safe_load(rest) if rest.strip() else None
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML ({e}); boxmunge will not edit it") from e
    if doc is None:
        return
    if not isinstance(doc, dict):
        raise BoundsError(f"{path} is not a YAML mapping; boxmunge will not edit it")
    db = doc.get("db_config")
    if isinstance(db, dict) and "flush" in db:
        raise BoundsError(f"{path} sets its own db_config.flush, which boxmunge did not write, "
                          f"without a max_age as strict as logging.max_age; it is left as it "
                          f"is and logging.max_age does not bound CrowdSec's database. Set its "
                          f"max_age yourself, or remove that flush setting to let boxmunge "
                          f"manage it")
    if db is not None:
        raise BoundsError(f"{path} has its own db_config block, which boxmunge's would repeat; "
                          f"move those settings into config.yaml, then run "
                          f"`sudo boxmunge-server retention-apply`")


def _operators_flush_age(rest: str, path) -> str | None:
    """The operator's own db_config.flush.max_age in config.yaml.local, if any
    (a broken file is _operators_keys' to report)."""
    try:
        doc = yaml.safe_load(rest) if rest.strip() else None
    except yaml.YAMLError:
        return None
    db = doc.get("db_config") if isinstance(doc, dict) else None
    flush = db.get("flush") if isinstance(db, dict) else None
    age = flush.get("max_age") if isinstance(flush, dict) else None
    return None if age is None else str(age)


def desired(current: str | None, horizon: Horizon | None, path) -> str | None:
    rest = split(current or "", path)
    if horizon is None:
        if current is None or rest == current:
            return current       # nothing of boxmunge's in it
        return rest if rest.strip() else None
    _operators_keys(rest, path)
    if rest and not rest.endswith("\n"):
        rest += "\n"
    return rest + block(horizon)


_DAYS = re.compile(r"(\d+)d")
_GO = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)")
_UNIT = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600}


def duration_seconds(text: str) -> float:
    """A CrowdSec duration (types.ParseDuration: Go's, or whole days "7d").
    Raises BoundsError for anything else."""
    days = _DAYS.fullmatch(text)
    if days:
        return int(days[1]) * 86400.0
    parts = _GO.findall(text)
    if not parts or "".join(n + u for n, u in parts) != text:
        raise BoundsError(f"CrowdSec's db_config.flush.max_age {text!r} is not a duration "
                          f"boxmunge can read; left as it is")
    return sum(float(n) * _UNIT[u] for n, u in parts)


def base_max_age(text: str, path) -> str | None:
    """config.yaml's own db_config.flush.max_age (Debian ships 7d), if any."""
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML ({e}); CrowdSec's database is not "
                          f"bounded") from e
    flush = (doc.get("db_config") or {}).get("flush") if isinstance(doc, dict) else None
    if flush is not None and not isinstance(flush, dict):
        raise BoundsError(f"{path}: db_config.flush is not a mapping; left as it is")
    value = (flush or {}).get("max_age")
    return None if value is None else str(value)


def plan(layout: Layout, host, horizon: Horizon | None) -> SourcePlan:
    out = SourcePlan(SOURCE)
    path = layout.crowdsec_local
    current = files.read_config(path)
    base = files.read_config(layout.crowdsec_config)
    if base is None and horizon is not None:
        out.notes.append(f"CrowdSec is not installed ({layout.crowdsec_config} is missing): "
                         f"nothing to bound")
        return out
    wanted_horizon = horizon
    if horizon is not None:
        packaged = base_max_age(base, layout.crowdsec_config)
        if packaged is not None and duration_seconds(packaged) <= horizon.days * 86400:
            out.notes.append(f"CrowdSec already deletes alerts after {packaged} "
                             f"({layout.crowdsec_config}), as strict as {horizon.label()} or "
                             f"stricter: left as it is")
            wanted_horizon = None
    if wanted_horizon is not None:
        own = _operators_flush_age(split(current or "", path), path)
        if own is not None and duration_seconds(own) <= horizon.days * 86400:
            out.notes.append(f"{path} sets its own flush max_age {own}, as strict as "
                             f"{horizon.label()} or stricter: left as it is")
            wanted_horizon = None
    wanted = desired(current, wanted_horizon, path)
    if wanted is not None and current is None and not path.parent.is_dir():
        raise BoundsError(f"{path.parent} does not exist")
    if wanted != current:
        out.actions.append(Config(path, wanted, f"restart {UNIT}", lambda: host.restart(UNIT)))
    return out
