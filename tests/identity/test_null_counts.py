# SPDX-License-Identifier: Apache-2.0
"""Counts may be null only on a realm awaiting finalise or not ready. The schemas
(and the identity action schemas) can't say that per state, so the admin client
and the deploy-side identity client enforce it, naming the realm and the field."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge import identity_client
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, result_problem
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp
from tests.identity.idp_fixtures import apply_args


class Tampering:
    """The fake IdP, with `tamper(result)` applied to every successful result."""

    def __init__(self, fake: FakeIdp, tamper):
        self.fake, self.tamper = fake, tamper

    def exchange(self, line: bytes, timeout: float) -> bytes:
        response = json.loads(self.fake.exchange(line, timeout))
        if response.get("ok"):
            self.tamper(response["result"])
        return json.dumps(response).encode() + b"\n"


@pytest.fixture
def fake():
    fake = FakeIdp()
    AdminClient(fake).call("realm.apply", apply_args(expected=0, with_brand=False))
    return fake


@pytest.mark.parametrize("key", ["revision", "clients", "users_active"])
def test_realm_list_null_count_on_a_ready_realm_fails(fake, key):
    def null(result):
        for row in result["realms"]:
            row[key] = None
    with pytest.raises(IdentityRefusal) as caught:
        AdminClient(Tampering(fake, null)).call("realm.list", {})
    assert caught.value.code == "internal"
    assert f"/result/realms/0/{key}" in str(caught.value)


def test_realm_status_null_revision_on_a_ready_realm_fails(fake):
    with pytest.raises(IdentityRefusal) as caught:
        AdminClient(Tampering(fake, lambda r: r.update(revision=None))).call("realm.status", {"realm": "shop"})
    assert caught.value.code == "internal" and "revision" in str(caught.value)


@pytest.mark.parametrize("state, refused", [("ready", True), ("awaiting_finalise", False),
                                            ("store_too_new", False), ("store_not_migrated", False),
                                            ("journal_too_new", False),
                                            ("some_future_state", True)])
def test_rule_names_the_realm_and_allows_only_awaiting_or_not_ready(state, refused):
    row = {"realm": "shop", "state": state, "display_name": "Shop", "revision": 3, "clients": None,
           "users_active": 1}
    problem = result_problem("realm.list", {"realms": [row]})
    if refused:
        assert problem == ("/result/realms/0/clients", f"is null on realm shop, which is {state}")
    else:
        assert problem is None


# ---- the deploy-side identity client ---------------------------------------------------

@pytest.fixture
def helper_says(tmp_path, monkeypatch):
    def say(answer: dict):
        monkeypatch.setattr(identity_client.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, (json.dumps(answer) + "\n").encode(), b""))
        return BoxPaths(tmp_path)
    return say


def _row(**kw):
    return {"realm": "shop", "auth_host": "auth.example.com", "state": "ready", "revision": 2, "clients": 1,
            "users_active": 0, "members": ["shop"], **kw}


@pytest.mark.parametrize("key", ["revision", "clients", "users_active"])
def test_realms_answer_with_a_null_count_on_a_ready_realm_fails(helper_says, key):
    paths = helper_says({"realms": [_row(**{key: None})]})
    with pytest.raises(identity_client.IdentityHelperError) as caught:
        identity_client.call(paths, "realms", {})
    assert caught.value.kind == "transport"
    assert f"realm 'shop', which is 'ready', no {key}" in caught.value.message


def test_realms_answer_allows_nulls_while_awaiting_finalise(helper_says):
    row = _row(state="awaiting_finalise", revision=None, clients=None, users_active=None)
    paths = helper_says({"realms": [row]})
    assert identity_client.call(paths, "realms", {}) == {"realms": [row]}


def test_status_answer_with_a_null_revision_on_a_ready_realm_fails(helper_says):
    paths = helper_says({"project": "shop", "realm": "shop", "state": "ready", "revision": None})
    with pytest.raises(identity_client.IdentityHelperError, match="no revision"):
        identity_client.call(paths, "status", {"project": "shop"})
