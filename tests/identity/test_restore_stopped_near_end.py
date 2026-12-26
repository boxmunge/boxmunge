# SPDX-License-Identifier: Apache-2.0
"""A restore that stopped once its realm serves again: what health and IDENTITY.md tell the owner
to do makes the realm whole without restoring it again: reconcile, whatever the apps do; then, for
each project whose app doesn't sign in, rotate-secret and a redeploy, or a deploy alone where
rotate-secret finds no client."""
from __future__ import annotations

import pytest

from boxmunge.identity import env_files, host_paths, realms
from boxmunge.identity.restore_apply import AfterFinalise
from tests.identity.backup_box import IdentityBox
from tests.identity.test_finalise_record import Cut
from tests.identity.test_identity_restore import Run, _rebuilt, _secret, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def two(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.manifests = {"shop": box.branded("shop"), "blog": manifest("blog", realm="shop")}
    for project in ("shop", "blog"):
        box.deploy(project, box.manifests[project])
    return box


def _stop(box, monkeypatch, where, *, configuration):
    """The restore stops: before the first new secret ("secrets"), with one made that the app's file
    lacks ("file"), once every app has its own ("reapplied"), or as it rebuilds the record ("record")."""
    snap, args = _snapshot(box), {}
    if configuration == "requires_apply":      # a new identity service and no journal copy: it has no configuration
        args = {"answers": ["shop", "shop"], "runtime": _rebuilt(box, keep_journals=False)}

    def stops(*_a, **_k):
        raise Cut("The box stops.")
    reapply = AfterFinalise.reapply

    def then_stops(*a):
        reapply(*a)
        stops()
    at = {"secrets": (AfterFinalise, "reapply", stops), "file": (env_files, "write", stops),
          "reapplied": (AfterFinalise, "reapply", then_stops), "record": (realms, "save_realm", stops)}
    with monkeypatch.context() as mp:
        mp.setattr(*at[where])
        with pytest.raises(Cut):
            Run(box, **args)("shop", snap, *([] if args else ["--yes"]))
    assert box.fake.realms["shop"].state == "ready"


def _signs_in(box, project) -> bool:
    client = box.fake.realms["shop"].clients.get(project)
    return client is not None and client.secret == _secret(box, project)


@pytest.mark.parametrize("configuration", ["journal", "requires_apply"])
@pytest.mark.parametrize("where", ["secrets", "file", "reapplied", "record"])
def test_the_realm_is_whole_without_restoring_it_again(two, monkeypatch, capsys, configuration, where):
    _stop(two, monkeypatch, where, configuration=configuration)
    late = where in ("reapplied", "record")                        # every app has its new secret
    kept = {"secrets": set(), "file": {"blog"}}.get(where) if configuration == "requires_apply" else None
    kept = {"shop", "blog"} if kept is None else kept
    assert set(two.fake.realms["shop"].clients) == kept
    assert [_signs_in(two, p) for p in ("shop", "blog")] == [late, late]
    assert two.run("ensure", "shop") != 0                          # a deploy alone is refused
    assert "reconcile shop" in capsys.readouterr().err
    assert two.run("reconcile", "shop") == 0
    for project in ("shop", "blog"):
        if _signs_in(two, project):
            continue
        assert (two.run("rotate", project) == 0) is (project in kept)
        if project == "shop" and kept == {"blog"}:                 # it joined the realm without naming it
            two.write("shop", two.manifests["shop"])
            capsys.readouterr()
            assert two.run("ensure", "shop") != 0 and "write identity.realm: shop" in capsys.readouterr().err
            two.manifests["shop"]["identity"]["realm"] = "shop"
        two.deploy(project, two.manifests[project], ref="r2")
    assert all(_signs_in(two, p) for p in ("shop", "blog"))
    (host_paths.identity_root(two.paths) / "backups" / "finalise-shop.json").unlink()      # the file health names
    for project in ("shop", "blog"):                               # and deploys go on as before
        two.deploy(project, two.manifests[project], ref="r3")
    realm = two.fake.realms["shop"]
    assert realm.brand["logo"]["sha256"] in realm.assets
    assert {n for n, r in realm.roles.items() if r["state"] == "active"} >= {"admin", "member"}
    assert set(realms.load(two.paths)["realms"]["shop"]["members"]) == {"shop", "blog"}
