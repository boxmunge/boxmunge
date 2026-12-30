# SPDX-License-Identifier: Apache-2.0
"""A realm paused by an unfinished restore keeps the identity service on its previous image,
which may speak contract 2.3. The restore can still be finished there, and the switch then
goes ahead."""
from __future__ import annotations

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_ship import tick
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _finalise_args
from tests.identity.test_reconcile import manifest
from tests.identity.test_switch_back import A, B, _apply, box  # noqa: F401  (box is a fixture)


def test_a_restore_on_a_2_3_image_finishes_and_the_switch_then_goes_ahead(box, monkeypatch, capsys):  # noqa: F811
    box.deploy("blog", manifest("blog", realm="blog"))
    box.fake.contract_23 = True
    tick(box.backups())
    snap = box.snapshots()[-1]["file"]
    AdminClient(box.fake).call("realm.tombstone", {"realm": "blog", "confirm": "blog"})
    tick(box.backups())
    assert box.store.head(INSTANCE)["seq"] == 1          # from the export: 2.3 has no head in its answers
    box.fake.set_state("shop", "awaiting_finalise")

    with monkeypatch.context() as m:
        _apply(box, m, B)
    assert box.runs == A
    err = capsys.readouterr().err
    assert "WARNING: The identity service was not moved to this release's image: Realm shop is paused" in err
    assert f"sudo boxmunge-server identity restore shop {snap}" in err
    assert "The platform itself is on this release already; until then identity keeps running its previous" in err
    assert err.index("identity restore shop") < err.index(f"sudo systemctl restart {host_paths.UNIT}")

    run = Run(box, runtime=FakeRuntime(box.fake))
    assert run("shop", snap, "--yes") == 0
    [args] = _finalise_args(box)                         # the fake refuses the field before it counts the call
    assert "expected_instance_head" not in args and "expected_journal_head" in args
    assert "This identity image can't check the instance journal head" in run.text()
    assert box.fake.realms["shop"].state == "ready"

    box.fake.contract_23 = False
    with monkeypatch.context() as m:
        _apply(box, m, B)
    assert box.runs == B and "not moved" not in capsys.readouterr().err
