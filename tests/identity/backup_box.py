# SPDX-License-Identifier: Apache-2.0
"""A box with identity in use, its backup store and the backup fakes."""
from __future__ import annotations

from datetime import timedelta

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup import Backups
from boxmunge.identity.backup_store import Store
from boxmunge.identity.offbox_seal import Sealer
from tests.identity.backup_fakes import ExportingIdp, FakeCipher, FakeOffbox
from tests.identity.idp_fixtures import COLORS, PNG
from tests.identity.test_reconcile import Box, manifest
from tests.snapshot_signing_helpers import signing_box


class IdentityBox(Box):
    def __init__(self, tmp_path, monkeypatch):
        super().__init__(tmp_path, monkeypatch)
        for d in (host_paths.export_dir(self.paths), host_paths.realm_stores_dir(self.paths),
                  host_paths.journal_dir(self.paths)):
            d.mkdir(parents=True)
        self.fake = ExportingIdp(host_paths.export_dir(self.paths))
        self.store = Store(self.paths, FakeCipher())
        self.offbox = FakeOffbox()
        signing_box(self.paths)                 # the box's backup signing key signs the off-box records
        self.sealer = Sealer(self.paths)

    def backups(self, offbox=None) -> Backups:
        return Backups(self.paths, AdminClient(self.fake), self.store, offbox or self.offbox, Sealer(self.paths),
                       now=lambda: self.fake.clock)

    def later(self, **delta) -> None:
        self.fake.clock += timedelta(**delta)

    def branded(self, project: str, **kw) -> dict:
        m = manifest(project, **kw)
        m["identity"]["brand"] = {"colors": dict(COLORS), "text": {"en": {"tab_title": "Shop"}},
                                  "logo": {"path": "identity/logo.png", "alt": "Shop"}}
        (self.paths.project_dir(project) / "identity").mkdir(exist_ok=True)
        (self.paths.project_dir(project) / "identity" / "logo.png").write_bytes(PNG)
        return m

    def export_names(self) -> list[str]:
        return sorted(p.name for p in host_paths.export_dir(self.paths).iterdir())
