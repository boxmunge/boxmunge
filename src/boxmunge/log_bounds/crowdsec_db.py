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

In config.yaml.local, which Debian's package writes itself (`db_config:` /
`use_wal: true`), boxmunge owns one marked block and nothing else
(crowdsec_local: inserted under an existing db_config, or appended). Unset,
the block is removed, and so is a file left with nothing else.
CrowdSec is restarted only when the file changes (a reload is not relied on
to restart the scheduler).
"""
from __future__ import annotations

import re

import yaml

from boxmunge.log_bounds import crowdsec_local, files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_bounds.plan import Config, SourcePlan
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "crowdsec database"
UNIT = "crowdsec"
HOLD_HOURS = 3650 * 24        # retention_config.MAX_DAYS: the longest age boxmunge sets


def desired(current: str | None, hours: int | None, path) -> str | None:
    """The file with boxmunge's flush at `hours` (None: without it)."""
    parts = crowdsec_local.split(current or "", path)
    if hours is None:
        if current is None or not parts.ours:
            return current       # nothing of boxmunge's in it
        if parts.created and not parts.rest.strip():
            return None          # boxmunge made it: it goes
        return parts.rest
    return crowdsec_local.with_flush(parts.rest, hours, path,
                                     created=current is None or parts.created)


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


def plan(layout: Layout, host, horizon: Horizon | None, held: bool = False) -> SourcePlan:
    out = SourcePlan(SOURCE)
    path = layout.crowdsec_local
    current = files.read_config(path)
    base = files.read_config(layout.crowdsec_config)
    if held:
        if base is None:
            out.notes.append(f"CrowdSec is not installed ({layout.crowdsec_config} is "
                             f"missing): nothing to hold")
            return out
        return _sync(out, layout, host, current, _held(out, layout, current, base))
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
        own = crowdsec_local.operators_flush_age(
            crowdsec_local.load(crowdsec_local.split(current or "", path).rest, path))
        if own is not None and duration_seconds(own) <= horizon.days * 86400:
            out.notes.append(f"{path} sets its own flush max_age {own}, as strict as "
                             f"{horizon.label()} or stricter: left as it is")
            wanted_horizon = None
    wanted = desired(current, None if wanted_horizon is None else wanted_horizon.days * 24,
                     path)
    return _sync(out, layout, host, current, wanted)


def _held(out: SourcePlan, layout: Layout, current: str | None, base: str) -> str | None:
    """config.yaml.local while a preservation hold keeps CrowdSec's database.
    CrowdSec cannot pause its flush without losing the setting, and config.yaml
    (the package's 7d, or the operator's) flushes on its own, so boxmunge's
    block overrides that age with HOLD_HOURS, its longest; ending the hold puts
    the setting's own block back at the next run. With no flush age anywhere,
    boxmunge's block is simply left out. max_items, a count cap, still applies."""
    path = layout.crowdsec_local
    doc = crowdsec_local.load(crowdsec_local.split(current or "", path).rest, path)
    own = crowdsec_local.operators_flush_age(doc)
    if own is not None:
        out.problems.append(f"{path} sets its own db_config.flush max_age {own}, which "
                            f"boxmunge does not edit: CrowdSec still deletes alerts older "
                            f"than that while its database is held. Remove that setting to "
                            f"let the hold keep them")
        return desired(current, None, path)
    packaged = base_max_age(base, layout.crowdsec_config)
    db = doc.get("db_config")
    if packaged is not None and isinstance(db, dict) and "flush" in db:
        out.problems.append(f"{path} sets its own db_config.flush, which boxmunge does not "
                            f"edit, so the hold cannot override {layout.crowdsec_config}'s "
                            f"flush max_age {packaged}: CrowdSec still deletes alerts older "
                            f"than that while its database is held. Remove that flush "
                            f"setting, or give it a max_age yourself")
        return desired(current, None, path)
    if packaged is None:
        out.notes.append("held: no flush max_age is set, so CrowdSec deletes no alert by age")
        return desired(current, None, path)
    out.notes.append(f"held: flush max_age set to {HOLD_HOURS}h (3650 days) over "
                     f"{layout.crowdsec_config}'s {packaged}; its max_items count cap, if "
                     f"any, still applies")
    return desired(current, HOLD_HOURS, path)


def _sync(out: SourcePlan, layout: Layout, host, current: str | None,
          wanted: str | None) -> SourcePlan:
    path = layout.crowdsec_local
    if wanted is not None and current is None and not path.parent.is_dir():
        raise BoundsError(f"{path.parent} does not exist")
    if wanted != current or str(path) in layout.unconfirmed:
        # Checked as it stands first: invalid for a reason not boxmunge's, it is
        # left alone (a restart on it would crash CrowdSec).
        host.crowdsec_check(layout.crowdsec_config)

        def restart() -> None:      # on boxmunge's change: checked again first
            host.crowdsec_check(layout.crowdsec_config)
            host.restart_checked(UNIT)
        out.actions.append(Config(path, wanted, f"restart {UNIT}", restart,
                                  restart_only=wanted == current))
    return out
