# SPDX-License-Identifier: Apache-2.0
"""Provisioning against the fake identity service: stage, apply, commit, revert."""
import pytest

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.membership import block_digest, gate_route_id
from boxmunge.identity.provision import ProvisionRefused, Provisioner
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp
from tests.identity.idp_fixtures import COLORS, PNG

PNG_SHA = __import__("hashlib").sha256(PNG).hexdigest()


def block(project, realm=None, roles=("admin", "member"), auth="auth.example.com", brand=False, oidc=True,
          gated=(("web", "/admin*", ("admin",)),)):
    b = {"auth_host": auth, "realm": realm or project, "realm_explicit": realm is not None,
         "roles": sorted(roles), "hosts": [f"{project}.example.com"], "brand": None, "brand_digest": None,
         "brand_images": {},
         "oidc": {"service": "web", "callback_paths": ["/auth/callback"], "post_logout_paths": ["/"]}
         if oidc else None,
         "gated": [{"service": s, "path": p, "route_id": gate_route_id(s, p), "roles": list(r)}
                   for s, p, r in gated]}
    if brand:
        b["brand"] = {"colors": dict(COLORS), "logo": {"sha256": PNG_SHA, "alt": "Shop"},
                      "text": {"en": {"tab_title": "Shop"}}}
        b["brand_digest"], b["brand_images"] = "d" * 64, {PNG_SHA: "identity/logo.png"}
    return b


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    for p in ("shop", "blog", "forum"):
        paths.project_dir(p).mkdir(parents=True)
    fake = FakeIdp()
    prov = Provisioner(paths, AdminClient(fake), now=fake.now, read_image=lambda project, rel: PNG)
    return paths, fake, prov


def deploy(prov, project, b, staging=False):
    out = prov.ensure(project, b, staging=staging, release="r1")
    if not staging:
        prov.commit(project)
    return out


def test_first_deploy_creates_realm_and_delivers_secret(box):
    paths, fake, prov = box
    out = deploy(prov, "shop", block("shop"))
    env = env_files.read(paths, "shop", False)
    assert env["OIDC_ISSUER"] == "https://auth.example.com/r/shop"
    assert env["OIDC_CLIENT_SECRET"].startswith("nbmcs_")
    assert env["OIDC_APP_ORIGIN"] == "https://shop.example.com"
    assert any("boxmunge identity invite shop --realm-admin" in line for line in out.lines)
    assert not any(env["OIDC_CLIENT_SECRET"] in line for line in out.lines + out.notices)
    data = realms.load(paths)
    assert data["realms"]["shop"]["members"]["shop"]["deployed"]["realm"] == "shop"
    assert data["realms"]["shop"]["intent"] is None


def test_redeploy_is_idempotent(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    before = (env_files.read(paths, "shop", False), fake.realms["shop"].revision)
    deploy(prov, "shop", block("shop"))
    assert (env_files.read(paths, "shop", False), fake.realms["shop"].revision) == before
    applies = [a for op, a in fake.calls if op == "realm.apply"]
    assert "mint_for" not in applies[-1]


def test_staging_client_is_separate(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    deploy(prov, "shop", block("shop"), staging=True)
    prod, stage = env_files.read(paths, "shop", False), env_files.read(paths, "shop", True)
    assert prod["OIDC_CLIENT_SECRET"] != stage["OIDC_CLIENT_SECRET"]
    assert prod["OIDC_CLIENT_ID"] != stage["OIDC_CLIENT_ID"]
    assert stage["OIDC_APP_ORIGIN"] == "https://staging.shop.example.com"
    client = fake.realms["shop"].clients["shop-staging"]
    assert all(u.startswith("https://staging.") for u in client.redirect_uris)
    assert all(r["host"].startswith("staging.") for r in client.gate_routes)


def test_default_name_cannot_join(box):
    _, _, prov = box
    deploy(prov, "shop", block("shop"))
    with pytest.raises(ProvisionRefused, match="already has member projects shop. To join it, write identity.realm"):
        prov.ensure("blog", block("blog", realm=None) | {"realm": "shop"}, staging=False, release="r1")


def test_explicit_join_sends_collision_notice(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    fake.add_user("shop", roles=["admin"], realm_admin=True)
    out = deploy(prov, "blog", block("blog", realm="shop"))
    assert "blog joined realm shop." in out.notices
    assert any("Role admin already exists in realm shop and is assigned to 1 users; blog will see them as admin"
               in n for n in out.notices)
    assert env_files.read(paths, "blog", False)["OIDC_CLIENT_ID"] != env_files.read(paths, "shop", False)["OIDC_CLIENT_ID"]


def test_auth_host_mismatch_refused(box):
    _, _, prov = box
    deploy(prov, "shop", block("shop"))
    with pytest.raises(ProvisionRefused, match="uses auth.example.com"):
        prov.ensure("blog", block("blog", realm="shop", auth="login.example.com"), staging=False, release="r1")


def test_move_between_realms_refused(box):
    _, _, prov = box
    deploy(prov, "shop", block("shop"))
    deploy(prov, "blog", block("blog", realm="shop"))
    with pytest.raises(ProvisionRefused, match="identity migration"):
        prov.ensure("blog", block("blog", realm="other"), staging=False, release="r2")


def test_new_realm_with_brand_is_created_brandless_first(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))
    ops = [(op, "brand" in a.get("spec", {})) for op, a in fake.calls if op in ("realm.apply", "asset.put")]
    assert ops[:3] == [("realm.apply", False), ("asset.put", False), ("realm.apply", True)]
    assert fake.realms["shop"].brand["logo"]["sha256"] == PNG_SHA
    assert fake.realms["shop"].display_name == "Shop"


def test_asset_conflict_is_retried(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))

    def drop_assets(fake, args):
        fake.realms["shop"].assets.clear()
    fake.before["realm.apply"] = drop_assets
    deploy(prov, "shop", block("shop", brand=True) | {"roles": ["admin", "member", "x"]})
    assert [op for op, _ in fake.calls].count("asset.put") >= 3


def test_low_contrast_is_advice_only(box):
    _, fake, prov = box
    b = block("shop", brand=True)
    b["brand"]["colors"]["muted_text"] = "#eeeeee"
    out = deploy(prov, "shop", b)
    assert any("Brand advice" in line for line in out.lines)


def test_commit_soft_retires_undeclared_roles_only(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", roles=("admin", "member", "editor")))
    prov.ensure("shop", block("shop", roles=("admin", "member")), staging=False, release="r2")
    assert fake.realms["shop"].roles["editor"]["state"] == "active"     # never at ensure
    prov.commit("shop")
    assert fake.realms["shop"].roles["editor"]["state"] == "disabled"


def test_role_used_by_other_member_is_kept(box):
    _, fake, prov = box
    deploy(prov, "shop", block("shop", roles=("admin", "member", "editor")))
    deploy(prov, "blog", block("blog", realm="shop", roles=("admin", "editor")))
    deploy(prov, "shop", block("shop", roles=("admin", "member")))
    assert fake.realms["shop"].roles["editor"]["state"] == "active"


def test_last_member_cannot_leave(box):
    _, _, prov = box
    deploy(prov, "shop", block("shop"))
    with pytest.raises(ProvisionRefused, match="identity retire shop"):
        prov.ensure("shop", None, staging=False, release="r2")


def test_non_last_member_leaves_at_commit(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    deploy(prov, "blog", block("blog", realm="shop", roles=("admin", "writer")))
    prov.ensure("blog", None, staging=False, release="r2")
    assert "blog" in fake.realms["shop"].clients
    out = prov.commit("blog")
    assert "blog" not in fake.realms["shop"].clients and "shop" in fake.realms["shop"].clients
    assert fake.realms["shop"].roles["writer"]["state"] == "disabled"
    assert fake.realms["shop"].roles["admin"]["state"] == "active"
    assert env_files.read(paths, "blog", False) is None
    assert "blog left realm shop." in out.notices


def test_revert_removes_only_the_client_it_created(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    prov.ensure("blog", block("blog", realm="shop"), staging=False, release="r1")
    prov.revert("blog")
    assert set(fake.realms["shop"].clients) == {"shop"}
    assert "blog" not in realms.load(paths)["realms"]["shop"]["members"]


def test_missing_realms_json_refuses_naming_reconcile(box):
    paths, _, prov = box
    deploy(prov, "shop", block("shop"))
    realms.realms_path(paths).unlink()
    with pytest.raises(ProvisionRefused, match="identity reconcile shop"):
        prov.ensure("shop", block("shop"), staging=False, release="r2")


def test_unknown_client_in_idp_refuses_naming_reconcile(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    data = realms.load(paths)
    data["realms"]["shop"]["members"]["shop"]["client_id"] = None
    realms.save(paths, data)
    with pytest.raises(ProvisionRefused, match="client shop is in the identity service but not in realms.json"):
        prov.ensure("shop", block("shop"), staging=False, release="r2")


def test_another_clients_secret_fails_and_writes_nothing(box):
    paths, fake, prov = box
    fake.corrupt["realm.apply"] = lambda r: {**r, "secret": {**r["secret"], "label": "blog"}}
    with pytest.raises(ProvisionRefused, match="another client's"):
        prov.ensure("shop", block("shop"), staging=False, release="r1")
    assert env_files.read(paths, "shop", False) is None


def test_revision_conflict_retries_at_most_three_times(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    data = realms.load(paths)
    for _ in range(3):
        fake.refuse_next.clear()
    calls = []

    def conflict(fake, args):
        calls.append(1)
        fake.refuse_next["realm.apply"] = ("revision_conflict", "/args/expected_revision", "Stale.", "Re-read.")
        if len(calls) < 3:
            fake.before["realm.apply"] = conflict
    fake.before["realm.apply"] = conflict
    with pytest.raises(ProvisionRefused, match="being changed by another deploy"):
        prov.ensure("shop", block("shop", roles=("admin", "member", "x")), staging=False, release="r2")
    assert len(calls) == 3
    assert data["realms"]["shop"]["revision"] == fake.realms["shop"].revision


def test_lost_response_mints_again(box):
    paths, fake, prov = box
    fake.lose_response.add("realm.apply")
    with pytest.raises(Exception):
        prov.ensure("shop", block("shop"), staging=False, release="r1")
    assert env_files.read(paths, "shop", False) is None


def test_stage_records_intent_with_block_digest(box):
    paths, _, prov = box
    b = block("shop")
    prov.ensure("shop", b, staging=False, release="r1")
    intent = realms.load(paths)["realms"]["shop"]["intent"]
    assert intent["op"] == "join" and intent["block_digest"] == block_digest(b) and intent["release"] == "r1"


def test_retired_realm_refused(box):
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    fake.tombstones["blog"] = "rlm_x"
    with pytest.raises(ProvisionRefused, match="Realm blog was retired"):
        prov.ensure("blog", block("blog"), staging=False, release="r1")


def test_client_host_served_by_another_project_is_refused():
    """Root's host check reads every other project's hosts (domain_index), not
    only the project's own manifest."""
    from boxmunge.domain_index import DEPLOYED, PRODUCTION, Domain, ProjectDomains
    from boxmunge.identity.release_source import ReleaseRefused, check_client_hosts
    b = block("shop")
    b["hosts"] = ["shop.example.com", "blog.example.com"]
    index = [ProjectDomains("blog", DEPLOYED, None, (Domain("blog.example.com", "blog", PRODUCTION),)),
             ProjectDomains("shop", DEPLOYED, None, (Domain("shop.example.com", "shop", PRODUCTION),))]
    with pytest.raises(ReleaseRefused, match="project blog serves"):
        check_client_hosts("shop", b, index, staging=False)
    check_client_hosts("shop", {**b, "hosts": ["shop.example.com"]}, index, staging=False)
    staged = [ProjectDomains("blog", DEPLOYED, None, (Domain("staging.shop.example.com", "blog", "staging"),))]
    with pytest.raises(ReleaseRefused, match="project blog serves"):
        check_client_hosts("shop", {**b, "hosts": ["shop.example.com"]}, staged, staging=True)
