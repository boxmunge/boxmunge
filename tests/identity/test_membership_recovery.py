# SPDX-License-Identifier: Apache-2.0
"""Membership changes that fail part-way: the commit gate, revert with the identity
service down, adopted members, a lost apply answer, a failed update, staging
roles at commit, and two realms saving realms.json at once (review of P4)."""
from __future__ import annotations

import socket

import pytest

from boxmunge.identity import realms
from boxmunge.identity.provision import agreement_problem
from tests.identity.test_reconcile import Box, manifest

DOWN_EXIT = 69


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def _down(box, monkeypatch):
    def unreachable(line, timeout):
        raise socket.timeout("no answer")
    monkeypatch.setattr(box.fake, "exchange", unreachable)


def _agrees(box, realm="shop"):
    from boxmunge.identity.admin_client import AdminClient
    status = AdminClient(box.fake).call("realm.status", {"realm": realm})
    return agreement_problem(realms.load(box.paths)["realms"][realm], status) is None


def _attempt(box, project, m, ref):
    """A deploy of `ref` that gets as far as ensure."""
    box.write(project, m)
    box.install(project, ref)
    return box.run("ensure", project)


# ---- H2: a failed join, its failed revert, then a rollback ------------------------

def test_rollback_after_a_failed_join_and_failed_revert_never_commits_the_join(box, monkeypatch):
    box.deploy("shop", manifest("shop"))
    assert _attempt(box, "blog", manifest("blog", realm="shop"), "r2") == 0   # 1. join staged
    box.set_ref("blog", "r2", outcome="failed")                              # 2. deploy failed
    with monkeypatch.context() as m:
        _down(box, m)
        assert box.run("revert", "blog") == DOWN_EXIT                        # 3. revert can't reach it
    assert realms.load(box.paths)["realms"]["shop"]["intent"]["project"] == "blog"
    box.set_ref("blog", "r1")                                                # 4. rollback recorded live
    assert box.run("commit", "blog") == 65                                   #    its settle: refused
    entry = realms.load(box.paths)["realms"]["shop"]
    assert entry["members"]["blog"]["deployed"] is None                     # the join is not committed
    # The rollback's own ensure (identity service back) finishes the failed join as a revert.
    assert _attempt(box, "blog", manifest("blog", identity=False), "r1") == 0
    entry = realms.load(box.paths)["realms"]["shop"]
    assert "blog" not in entry["members"] and entry["intent"] is None
    assert "blog" not in box.fake.realms["shop"].clients
    assert _agrees(box)


def test_a_failed_redeploy_is_not_active_and_healthy(box):
    from boxmunge.identity.release_source import active_and_healthy
    box.set_ref("shop", "r2", outcome="failed")
    assert not active_and_healthy(box.paths, "shop", "r2")
    box.set_ref("shop", "r2")
    assert active_and_healthy(box.paths, "shop", "r2")


def test_revert_with_the_service_down_drops_an_update_that_created_nothing(box, monkeypatch, capsys):
    box.deploy("shop", manifest("shop"))
    assert _attempt(box, "shop", manifest("shop", roles=("admin", "member", "editor")), "r2") == 0
    capsys.readouterr()
    _down(box, monkeypatch)
    assert box.run("revert", "shop") == 0
    assert "dropped from realms.json only" in capsys.readouterr().out
    entry = realms.load(box.paths)["realms"]["shop"]
    assert entry["intent"] is None and entry["members"]["shop"]["pending"] is None
    assert entry["members"]["shop"]["deployed"]["roles"] == ["admin", "member"]


# ---- M4, M5, M6 -----------------------------------------------------------------------

def test_failed_rejoin_of_an_adopted_member_keeps_it_and_its_client(box):
    from boxmunge.identity.admin_client import AdminClient
    from boxmunge.identity.reconcile import reconcile
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    box.write("blog", manifest("blog", identity=False))
    reconcile(box.paths, AdminClient(box.fake), "shop")               # blog adopted
    cid = box.fake.realms["shop"].clients["blog"].client_id
    assert _attempt(box, "blog", manifest("blog", realm="shop"), "r3") == 0
    box.set_ref("blog", "r3", outcome="failed")
    assert box.run("revert", "blog") == 0
    member = realms.load(box.paths)["realms"]["shop"]["members"]["blog"]
    assert member["state"] == "adopted" and member["client_id"] == cid
    assert box.fake.realms["shop"].clients["blog"].client_id == cid and _agrees(box)
    box.deploy("blog", manifest("blog", realm="shop"), ref="r4")
    assert realms.load(box.paths)["realms"]["shop"]["members"]["blog"]["state"] == "active"


def test_a_join_whose_apply_answer_was_lost_is_reverted_in_full(box, monkeypatch):
    box.deploy("shop", manifest("shop"))
    real = box.fake.exchange

    def lose_apply(line, timeout):
        answer = real(line, timeout)
        if b'"realm.apply"' in line:
            raise socket.timeout("answer lost")
        return answer
    monkeypatch.setattr(box.fake, "exchange", lose_apply)
    assert _attempt(box, "blog", manifest("blog", realm="shop"), "r2") == DOWN_EXIT
    monkeypatch.setattr(box.fake, "exchange", real)
    assert "blog" in box.fake.realms["shop"].clients                    # made, never recorded
    assert box.run("revert", "blog") == 0
    assert "blog" not in box.fake.realms["shop"].clients
    assert "blog" not in realms.load(box.paths)["realms"]["shop"]["members"] and _agrees(box)


def test_revert_of_a_failed_update_puts_the_deployed_client_back(box):
    box.deploy("shop", manifest("shop"))
    before = box.fake.realms["shop"].clients["shop"]
    redirects, roles = list(before.redirect_uris), list(before.allowed_roles)
    changed = manifest("shop", roles=("admin", "member", "editor"))
    changed["identity"]["oidc"]["callback_paths"] = ["/new/callback"]
    assert _attempt(box, "shop", changed, "r2") == 0
    assert box.fake.realms["shop"].clients["shop"].redirect_uris != redirects
    box.set_ref("shop", "r2", outcome="failed")
    assert box.run("revert", "shop") == 0
    after = box.fake.realms["shop"].clients["shop"]
    assert after.redirect_uris == redirects and after.allowed_roles == roles and _agrees(box)


# ---- M2: a staging client's roles are kept at commit ----------------------------------

def test_commit_keeps_roles_a_staging_client_still_allows(box):
    box.deploy("shop", manifest("shop"))
    box.stage("shop", manifest("shop", roles=("admin", "member", "editor")))
    assert box.run("ensure", "shop", "--staging") == 0
    box.deploy("shop", manifest("shop"), ref="r2")                     # commit retires what it may
    roles = box.fake.realms["shop"].roles
    assert roles["editor"]["state"] == "active"                       # shop-staging still allows it
    assert realms.load(box.paths)["realms"]["shop"]["intent"] is None
