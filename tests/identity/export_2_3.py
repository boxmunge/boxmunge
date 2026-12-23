# SPDX-License-Identifier: Apache-2.0
"""journal.export answers with contract 2.3's per-realm members, on the vendored 2.2 schema.

Delete `_allow` once contract 2.3 is vendored: its schema has these members."""
from __future__ import annotations

import copy

from boxmunge.identity import contract_schema

SCHEMA = "journal.export.result.json"
WHY = "the store is locked."


def _allow(monkeypatch) -> None:
    schema, text = copy.deepcopy(contract_schema.load(SCHEMA)), {"type": "string"}
    flush = {"flush": {"type": "string", "enum": ["done", "not_ready", "failed"]}, "flush_message": text}
    schema["properties"]["files"]["items"]["properties"].update(flush)
    schema["properties"]["not_copied"] = {"type": "array", "items": {
        "type": "object", "properties": {"journal": text, "message": text, "fix": text, **flush},
        "required": ["journal", "message", "fix"], "additionalProperties": False}}
    real = contract_schema.load
    monkeypatch.setattr(contract_schema, "load", lambda name: schema if name == SCHEMA else real(name))


def report(monkeypatch, fake, realm: str, *, copied: bool, flush: str = "failed") -> None:
    """From now on the export reports `realm`: `flush` on its file, or its journal not copied."""
    _allow(monkeypatch)
    real = fake.op_journal_export

    def op_journal_export(args):
        result, realm_id = real(args), fake.realms[realm].realm_id
        for f in list(result["files"]):
            if f["journal"] == "instance":
                continue
            f["flush"] = "done"
            if f["journal"] == realm_id and copied:
                f.update(flush=flush, flush_message=WHY)
            elif f["journal"] == realm_id:
                result["files"].remove(f)
                (fake.export_dir / f["file"]).unlink()
                result["not_copied"] = [{"journal": realm_id, "message": WHY, "fix": "Restore the journal.",
                                         "flush": flush, "flush_message": WHY}]
        return result
    monkeypatch.setattr(fake, "op_journal_export", op_journal_export)
