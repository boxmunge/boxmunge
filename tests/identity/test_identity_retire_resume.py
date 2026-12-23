# SPDX-License-Identifier: Apache-2.0
"""A retire that stops part-way is finished by running retire (or reconcile) again
(0.14.0-rc.1 rehearsal check 11).

The rehearsal: realm.tombstone wrote the tombstone, then failed on the signer call
(exit 69). Retrying retire, and reconcile, were then refused because the realm "was
retired", and health looped on a reconcile fix that couldn't work.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.commands import identity_admin_cmd
from boxmunge.health_checks import identity as check
from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient
from tests.identity.health_fakes import install
from tests.identity.test_reconcile import Box, manifest

SIGNER_BROKE = ("internal", None, "The realm was tombstoned, but the signer could not drop its keys: signer "
                "socket I/O failed: Broken pipe (os error 32) (reference f82e7e4f19a3)",
                "Restart admin: start-up recovery repeats the clean-up.")


@pytest.fixture
def box(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    return box


def _main(box, *argv, typed="shop"):
    from boxmunge.commands import identity_ensure as helper
    return helper.main(list(argv), paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                       ask=lambda prompt: typed)


def _break_after_the_tombstone(box):
    """realm.tombstone lands, then the identity service answers `internal` (the rehearsal)."""
    box.fake.before["realm.tombstone"] = lambda fake, args: fake.op_realm_tombstone(args)
    box.fake.refuse_next["realm.tombstone"] = SIGNER_BROKE


def _health(box, monkeypatch):
    install(monkeypatch, check, "2026-12-20T09:58:00Z")
    return check.check_identity(box.paths, client=AdminClient(box.fake),
                                now=datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc))


def test_the_rehearsal_sequence_ends_retired_with_a_working_fix_at_each_step(box, monkeypatch, capsys):
    stops = []
    monkeypatch.setattr(identity_admin_cmd, "stop_service", lambda paths: stops.append(paths) or ["stopped"])
    _break_after_the_tombstone(box)
    assert _main(box, "retire", "shop") == 69
    err = capsys.readouterr().err
    assert "retired the realm but did not finish its own clean-up" in err
    assert "Nothing on this box was changed yet." in err
    assert "sudo systemctl restart boxmunge-idp.service" in err and "identity retire shop" in err
    assert err.index("repeats its clean-up by itself") < err.index("identity retire shop") < err.index("systemctl restart")
    assert "shop" in box.fake.tombstones and realms.load(box.paths)["realms"]["shop"]["state"] == "ready"
    assert stops == []

    got = _health(box, monkeypatch)
    assert got.status == "error"
    assert "shop (auth.example.com): blog, shop, no data, retired in the identity service" in got.detail
    assert ("Realm shop was retired in the identity service, but the retire did not finish on this box"
            in got.detail)
    assert "Fix: run sudo boxmunge-server identity retire shop (needs root)" in got.detail
    assert "identity reconcile shop" not in got.detail

    asked = []
    from boxmunge.commands import identity_ensure as helper
    rc = helper.main(["retire", "shop"], paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                     ask=lambda prompt: asked.append(prompt) or "shop")
    out = capsys.readouterr().out
    assert rc == 0 and asked == []                       # nothing irreversible is left to confirm
    assert "the retire is now finished on this box" in out
    assert "Removed identity.env for shop." in out and "Removed identity.env for blog." in out
    assert "  blog: remove identity: from its manifest and deploy" in out
    entry = realms.load(box.paths)["realms"]["shop"]
    assert (entry["state"], entry["members"], entry["intent"]) == ("retired", {}, None)
    assert env_files.read(box.paths, "blog", False) is None and env_files.read(box.paths, "shop", False) is None
    assert stops == [box.paths]
    assert any("retire of realm shop was finished" in body for body in box.sent)

    got = _health(box, monkeypatch)
    assert "retire did not finish" not in got.detail and "identity reconcile shop" not in got.detail


def test_reconcile_also_finishes_it_and_running_either_again_changes_nothing(box, capsys):
    _break_after_the_tombstone(box)
    assert _main(box, "retire", "shop") == 69
    capsys.readouterr()
    assert _main(box, "reconcile", "shop") == 0
    assert "the retire is now finished on this box" in capsys.readouterr().out
    assert realms.load(box.paths)["realms"]["shop"]["state"] == "retired"
    sent = len(box.sent)
    for verb in ("reconcile", "retire"):
        assert _main(box, verb, "shop") == 0
        assert "Realm shop is retired, here and in the identity service." in capsys.readouterr().out
    assert len(box.sent) == sent                         # no notice for a retire already finished


def test_a_crash_after_the_files_went_still_lists_the_members_to_finish(box, monkeypatch, capsys):
    """The members are cleared only after their identity.env files are gone."""
    from boxmunge.identity import retire
    real = realms.save_realm
    monkeypatch.setattr(realms, "save_realm", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    assert _main(box, "retire", "shop") != 0
    assert set(realms.load(box.paths)["realms"]["shop"]["members"]) == {"shop", "blog"}
    monkeypatch.setattr(realms, "save_realm", real)
    capsys.readouterr()
    assert _main(box, "retire", "shop") == 0
    out = capsys.readouterr().out
    assert "the retire is now finished on this box" in out and "  blog: remove identity:" in out
    assert realms.load(box.paths)["realms"]["shop"]["members"] == {}
    assert retire.live_status(AdminClient(box.fake), "shop") is None


def test_a_refused_tombstone_that_did_not_land_stands_as_it_is(box, capsys):
    box.fake.refuse_next["realm.tombstone"] = ("conflict", None, "Busy.", "Retry.")
    assert _main(box, "retire", "shop") == 65
    err = capsys.readouterr().err
    assert "Busy." in err and "did not finish" not in err
    assert "shop" not in box.fake.tombstones and realms.load(box.paths)["realms"]["shop"]["state"] == "ready"


def test_reconcile_of_a_live_realm_recorded_retired_says_so(box, capsys):
    data = realms.load(box.paths)
    data["realms"]["shop"]["state"] = "retired"
    realms.save(box.paths, data)
    assert _main(box, "reconcile", "shop") == 0
    out = capsys.readouterr().out
    assert "recorded realm shop as retired, but the identity service still has it" in out
    assert "sudo boxmunge-server identity retire shop" in out
    assert realms.load(box.paths)["realms"]["shop"]["state"] == "ready"
