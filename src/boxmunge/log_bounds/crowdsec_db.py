# SPDX-License-Identifier: Apache-2.0
"""CrowdSec's database: db_config.flush.max_age in /etc/crowdsec/config.yaml.local.

CrowdSec 1.4.6 (Debian 13) deep-merges config.yaml.local into config.yaml
(pkg/yamlpatch: mappings merge, later wins) and starts its flush scheduler
only when db_config.flush is present (pkg/apiserver/apiserver.go). Every
minute that deletes alerts created more than max_age ago, and with them, by
the schema's cascade, their decisions, events and metas. A scheduler that
runs every minute meets the ceiling at max_age itself. The age is written in
hours, which every Go duration parser reads. max_items is not set.

boxmunge owns one block of the file, between marker lines, and nothing else
in it: an operator's own keys stay as written. The block is appended, so an
operator's top-level db_config would collide with it (a YAML key given
twice): that is refused, naming what to do, as is a file that is not YAML.
Unset, the block is removed, and so is a file left with nothing else.
CrowdSec is restarted only when the file changes (a reload is not relied on
to restart the scheduler).
"""
from __future__ import annotations

import yaml

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout, Report
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "crowdsec database"
UNIT = "crowdsec"
BEGIN = "# >>> boxmunge retention (logging.max_age; managed by _retention-apply, do not edit)"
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
                          f"`sudo boxmunge-server _retention-apply`")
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
        raise BoundsError(f"{path} sets its own db_config.flush, which boxmunge did not write; "
                          f"it is left as it is and logging.max_age does not bound CrowdSec's "
                          f"database. Remove that flush setting to let boxmunge manage it")
    if db is not None:
        raise BoundsError(f"{path} has its own db_config block, which boxmunge's would repeat; "
                          f"move those settings into config.yaml, then run "
                          f"`sudo boxmunge-server _retention-apply`")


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


def apply(layout: Layout, host, horizon: Horizon | None, report: Report) -> None:
    path = layout.crowdsec_local
    current = files.read_config(path)
    if horizon is not None and files.read_config(layout.crowdsec_config) is None:
        raise BoundsError(f"{layout.crowdsec_config} is missing: CrowdSec is not installed "
                          f"as boxmunge expects; its database is not bounded")
    if current is None and horizon is None:
        return
    wanted = desired(current, horizon, path)
    if wanted is not None and current is None and not path.parent.is_dir():
        raise BoundsError(f"{path.parent} does not exist")
    if files.sync_then(path, wanted, layout, lambda: host.restart(UNIT)):
        what = (f"flush max_age {horizon.days * 24}h in {path}" if horizon
                else f"removed boxmunge's flush setting from {path}")
        report.did(SOURCE, f"{what}; restarted {UNIT}")
