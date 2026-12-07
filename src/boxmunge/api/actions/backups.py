# SPDX-License-Identifier: Apache-2.0
"""Observe action over backups: backups.list."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.api.actions._common import PROJECT_PARAM, existing_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP
from boxmunge.api.schema import INTEGER, STRING, arr, enum, nullable, obj
from boxmunge.backup import BackupKind, parse_snapshot
from boxmunge.commands.backup_cmd import list_snapshots
from boxmunge.snapshot_trust import SnapshotRefused, list_statuses

SNAPSHOT = obj({
    "name": STRING,
    "kind": nullable(enum(*(kind.value for kind in BackupKind))),
    "taken_at": NULLABLE_TIMESTAMP,
    "size": INTEGER,
    # Its signature file, checked as restore checks it but for the contents
    # (a restore hashes those): signed, adopted (signed at the upgrade that
    # introduced signing), unsigned, untrusted (a key this box does not
    # trust) or invalid (broken, or not about this file).
    "status": enum("signed", "adopted", "unsigned", "untrusted", "invalid"),
})


def _backups_list(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    existing_project(ctx.paths, name)
    snapshots = []
    found = list_snapshots(ctx.paths, name)
    try:
        statuses = list_statuses(ctx.paths, name, [path.name for path in found])
    except SnapshotRefused as e:
        raise ActionError(ErrorCode.FAILED, f"{e.cause}. {e.fix}.") from None
    for path in found:
        parsed = parse_snapshot(path, name)
        snapshots.append({
            "name": path.name,
            "kind": parsed[1].value if parsed else None,
            "taken_at": _iso(parsed[0]) if parsed else None,
            "size": path.stat().st_size,
            "status": statuses[path.name],
        })
    return {"project": name, "snapshots": snapshots}


def _iso(timestamp: str) -> str:
    """'2026-10-14T020000' (a snapshot name's timestamp, UTC) to ISO 8601."""
    moment = datetime.strptime(timestamp, "%Y-%m-%dT%H%M%S").replace(tzinfo=timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")


ACTIONS = (
    Action(
        name="backups.list", tier=Tier.OBSERVE,
        summary="A project's encrypted backup snapshots, newest first, with kind, time "
                "and signature status.",
        params=obj({"project": PROJECT_PARAM}),
        result=obj({"project": STRING, "snapshots": arr(SNAPSHOT)}),
        handler=_backups_list, mcp=True,
    ),
)
