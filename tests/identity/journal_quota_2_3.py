# SPDX-License-Identifier: Apache-2.0
"""Contract 2.3's journal quota and its new health warnings, on the vendored 2.2 schemas.

Delete this file once contract 2.3 is vendored: its schemas have these members."""
from __future__ import annotations

import copy

from boxmunge.identity import contract_schema


def allow(monkeypatch) -> None:
    real = contract_schema.load
    common, health = copy.deepcopy(real("common.json")), copy.deepcopy(real("health.result.json"))
    common["$defs"]["limits"]["properties"]["journal_quota_mib"] = {
        "type": "integer", "minimum": 64, "maximum": 65536}
    codes = [p["warnings"]["items"]["properties"]["code"]["enum"]
             for p in (health["properties"], health["properties"]["realms"]["items"]["properties"])]
    codes[0] += ["journal_space_low", "signer_audit_counts_only"]
    codes[1] += ["journal_near_quota", "journal_over_quota"]
    widened = {"common.json": common, "health.result.json": health}
    monkeypatch.setattr(contract_schema, "load", lambda name: widened.get(name) or real(name))
