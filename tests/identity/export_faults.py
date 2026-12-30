# SPDX-License-Identifier: Apache-2.0
"""journal.export answers that report a realm as not flushed or not copied."""
from __future__ import annotations

WHY = "the store is locked."


def report(monkeypatch, fake, realm: str, *, copied: bool, flush: str = "failed") -> None:
    """From now on the export reports `realm`: `flush` on its file, or its journal not copied."""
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
