# SPDX-License-Identifier: Apache-2.0
"""Provisioning's ordering and cross-checks: two realms saving realms.json at once,
staging never sending a brand, realms.json before the env file, the apply
answer's issuer and client id, and a malformed env file minted again."""
from __future__ import annotations

import pytest

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.provision import ProvisionRefused, Provisioner, agreement_problem
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp
from tests.identity.idp_fixtures import PNG
from tests.identity.test_ensure import block, deploy


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    for p in ("shop", "blog"):
        paths.project_dir(p).mkdir(parents=True)
    fake = FakeIdp()
    return paths, fake, Provisioner(paths, AdminClient(fake), now=fake.now, read_image=lambda project, rel: PNG)


def _agrees(paths, fake, realm):
    status = AdminClient(fake).call("realm.status", {"realm": realm})
    return agreement_problem(realms.load(paths)["realms"][realm], status) is None


# ---- H1 --------------------------------------------------------------------------

def test_two_realms_committing_at_once_keep_both_entries(box):
    """blog's change (realm blog) runs while shop's (realm shop) is between its load
    and its save: each save merges only its own realm into the file as it is then."""
    paths, fake, prov = box
    other = Provisioner(paths, AdminClient(fake), now=fake.now, read_image=lambda project, rel: PNG)
    deploy(prov, "shop", block("shop"))
    deploy(other, "blog", block("blog"))
    shop_roles = block("shop", roles=("admin", "member", "editor"))
    blog_roles = block("blog", roles=("admin", "member", "writer"))
    # shop's ensure has loaded realms.json; blog's whole deploy lands before shop's save.
    fake.before["realm.apply"] = lambda f, args: deploy(other, "blog", blog_roles)
    prov.ensure("shop", shop_roles, staging=False, release="r2")
    # shop's commit has loaded the file; blog commits another change first.
    other.ensure("blog", block("blog"), staging=False, release="r3")
    fake.before["realm.status"] = lambda f, args: other.commit("blog")
    prov.commit("shop")
    data = realms.load(paths)["realms"]
    assert data["shop"]["members"]["shop"]["deployed"]["roles"] == ["admin", "editor", "member"]
    assert data["blog"]["members"]["blog"]["deployed"]["roles"] == ["admin", "member"]
    assert data["shop"]["intent"] is None and data["blog"]["intent"] is None
    assert _agrees(paths, fake, "shop") and _agrees(paths, fake, "blog")


def test_save_realm_drops_only_its_own_realm(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    deploy(prov, "blog", block("blog"))
    realms.save_realm(paths, "blog", None)
    assert set(realms.load(paths)["realms"]) == {"shop"}


# ---- M3 --------------------------------------------------------------------------

def test_staging_never_sends_a_brand(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    before = realms.load(paths)["realms"]["shop"]["brand_digest"]
    start = len(fake.calls)
    deploy(prov, "shop", block("shop", brand=True), staging=True)
    ops = fake.calls[start:]
    assert not any(op == "asset.put" for op, _ in ops)
    applies = [a for op, a in ops if op == "realm.apply"]
    assert applies and all("brand" not in a["spec"] for a in applies)
    assert all(a["spec"]["display_name"] == "shop" for a in applies)
    assert realms.load(paths)["realms"]["shop"]["brand_digest"] == before


# ---- LOWs: order and cross-checks ------------------------------------------------------

def test_realms_json_records_the_client_before_the_env_file_names_it(box, monkeypatch):
    paths, fake, prov = box
    order = []
    real_save, real_write = realms.save_realm, env_files.write
    monkeypatch.setattr(realms, "save_realm", lambda *a: order.append("realms") or real_save(*a))
    monkeypatch.setattr(env_files, "write", lambda *a: order.append("env") or real_write(*a))
    prov.ensure("shop", block("shop"), staging=False, release="r1")
    assert "env" in order and order.index("realms", 1) < order.index("env")


class Tamper:
    def __init__(self, fake, change):
        self.fake, self.change = fake, change

    def exchange(self, line, timeout):
        import json
        response = json.loads(self.fake.exchange(line, timeout))
        if response.get("ok") and b'"realm.apply"' in line:
            self.change(response["result"])
        return json.dumps(response).encode() + b"\n"


@pytest.mark.parametrize("change, words", [
    (lambda r: r.update(issuer="https://auth.example.com/r/other"), "not https://auth.example.com/r/shop"),
    (lambda r: r["secret"].update(client_id="cl_0" + "1" * 25), "minted a secret for client id"),
])
def test_an_apply_answer_for_another_issuer_or_client_delivers_nothing(box, change, words):
    paths, fake, _ = box
    prov = Provisioner(paths, AdminClient(Tamper(fake, change)), now=fake.now)
    with pytest.raises(ProvisionRefused, match=words):
        prov.ensure("shop", block("shop"), staging=False, release="r1")
    assert env_files.read(paths, "shop", False) is None


def test_a_malformed_env_file_is_minted_again_not_a_dead_end(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    env_files.env_path(paths, "shop", False).write_text("garbage\n")
    out = prov.ensure("shop", block("shop"), staging=False, release="r2")
    assert any("minted and the file written again" in line for line in out.lines)
    assert any("previous secret of shop stays valid for one hour" in line for line in out.lines)
    assert env_files.read(paths, "shop", False)["OIDC_CLIENT_SECRET"].startswith("nbmcs_")
