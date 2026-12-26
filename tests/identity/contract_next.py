# SPDX-License-Identifier: Apache-2.0
"""The names contract 2.8 adds to the vendored 2.5 schemas, for tests of the code that handles them.

The pinned image and its schemas change later in this release. Until then, a test that needs
one of the new names uses the `contract_28` fixture, which adds exactly them. When the new
schemas are vendored, `test_the_vendored_schemas_lack_what_this_adds` fails: delete this
module and the fixture then, and the tests run against the real schemas.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from boxmunge.identity import contract_schema as cs

BASE = "https://niobiumm.example/contract/v2/"
CODES = ("snapshot_changed", "store_settling", "store_too_large", "export_too_slow")
REALM_WARNINGS = ("store_not_read_in_time", "realm_start_up_failed", "store_unreadable",
                  "store_near_export_limit", "store_export_slow")
INSTANCE_WARNINGS = ("realm_start_up_failed", "admin_run_dir_refused")
STARTING_REASON = {"enum": ["admin_starting", "store_unsettled", "store_not_read_in_time", None]}
RETRY = "realm.retry_start_up"


def _edit(folder: Path, name: str, change) -> None:
    data = json.loads((folder / name).read_text())
    change(data)
    (folder / name).write_text(json.dumps(data))


def _common(data: dict) -> None:
    data["$defs"]["realm_state"]["enum"].append("start_up_failed")
    data["$defs"]["error"]["properties"]["code"]["enum"].extend(CODES)


def _health(data: dict) -> None:
    instance = data["properties"]["warnings"]["items"]["properties"]
    instance["code"]["enum"].extend(INSTANCE_WARNINGS)
    instance["realm_id"] = {"$ref": f"{BASE}common.json#/$defs/realm_id"}
    realm = data["properties"]["realms"]["items"]["properties"]["warnings"]["items"]["properties"]
    realm["code"]["enum"].extend(REALM_WARNINGS)


def _request(data: dict) -> None:
    data["properties"]["op"]["enum"].append(RETRY)


def install(monkeypatch, tmp_path: Path) -> None:
    folder = tmp_path / "contract-28"
    shutil.copytree(cs.SCHEMA_DIR, folder)
    _edit(folder, "common.json", _common)
    _edit(folder, "health.result.json", _health)
    _edit(folder, "envelope.request.json", _request)
    _edit(folder, "realm.status.result.json",
          lambda d: d["properties"].update(starting_reason=STARTING_REASON))
    _edit(folder, "realm.list.result.json",
          lambda d: d["properties"]["realms"]["items"]["properties"].update(starting_reason=STARTING_REASON))
    _edit(folder, "index.json", lambda d: d["ops"].update(
        {RETRY: {"args": f"{RETRY}.args.json", "result": f"{RETRY}.result.json"}}))
    ids = {"type": "array", "items": {"$ref": f"{BASE}common.json#/$defs/realm_id"}}
    for part, properties in (("args", {}), ("result", {"retried": ids})):
        (folder / f"{RETRY}.{part}.json").write_text(json.dumps(
            {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}))
    monkeypatch.setattr(cs, "SCHEMA_DIR", folder)
    clear()


def clear() -> None:
    cs.load.cache_clear()
    cs.index.cache_clear()
