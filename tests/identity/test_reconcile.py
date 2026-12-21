# SPDX-License-Identifier: Apache-2.0
"""identity reconcile: rebuild a realm's realms.json entry; adopted members are kept.

Also holds the box builder the root-helper tests share: registered projects
with schema-5 manifests on disk, driven through the helper's main() against
the fake identity service.
"""
import json

import pytest
import yaml

from boxmunge.commands import identity_ensure as helper
from boxmunge.identity import realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.reconcile import ReconcileRefused, reconcile
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp

PROJECTS = ("shop", "blog", "forum")


def manifest(project, realm=None, auth="auth.example.com", roles=("admin", "member"), identity=True):
    routes = [{"path": "/"}] + ([{"path": "/admin*", "gate": {"roles": ["admin"]}}] if identity else [])
    m = {"schema_version": 5 if identity else 3, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
         "project": project, "hosts": [f"{project}.example.com"],
         "services": {"web": {"port": 3000, "smoke": "x.sh", "limits": {"memory": "1g"}, "routes": routes}}}
    if identity:
        m["identity"] = {"auth_host": auth, "roles": list(roles),
                         "oidc": {"service": "web", "callback_paths": ["/auth/callback"],
                                  "post_logout_paths": ["/"]}}
        if realm:
            m["identity"]["realm"] = realm
    return m


class Box:
    def __init__(self, tmp_path, monkeypatch):
        self.paths = BoxPaths(tmp_path)
        self.paths.config.mkdir(parents=True)
        self.paths.state.mkdir(parents=True, exist_ok=True)
        (self.paths.state / "projects.txt").write_text("".join(f"{p}\n" for p in PROJECTS))
        self.paths.logs.mkdir(parents=True, exist_ok=True)
        self.paths.audit_log.write_text("")
        self.fake = FakeIdp()
        self.sent: list[str] = []
        monkeypatch.setattr(helper, "_euid", lambda: 0)
        monkeypatch.setattr("boxmunge.identity.notices.notify",
                            lambda paths, title, body, **kw: self.sent.append(body) or True)
        for p in PROJECTS:
            self.paths.project_dir(p).mkdir(parents=True)
            self.write(p, manifest(p, identity=False))
            self.set_ref(p, "r1")

    def write(self, project, m):
        self.paths.project_manifest(project).write_text(yaml.safe_dump(m))

    def stage(self, project, m):
        from boxmunge.staged_release import new_meta, release_dir, slot_dir, write_meta
        slot = slot_dir(self.paths, project)
        release_dir(slot).mkdir(parents=True)
        (release_dir(slot) / "manifest.yml").write_text(yaml.safe_dump(m))
        write_meta(slot, new_meta("bundle", "s1", None))

    def set_ref(self, project, ref, outcome="deployed"):
        path = self.paths.project_deploy_state(project)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"current_ref": ref, "meta": {"outcome": outcome}}))

    def install(self, project, ref):
        """The release being deployed is `ref` (what release_id reads)."""
        self.paths.project_releases(project).mkdir(parents=True, exist_ok=True)
        (self.paths.project_releases(project) / "live.json").write_text(json.dumps({"ref": ref}))

    def run(self, *argv, capsys=None):
        rc = helper.main(list(argv), paths=self.paths, idp_factory=lambda: AdminClient(self.fake))
        return rc

    def deploy(self, project, m, ref="r1"):
        """ensure then commit, as a deploy would: the release `ref` is installed, then
        recorded deployed once live."""
        self.write(project, m)
        self.install(project, ref)
        assert self.run("ensure", project) == 0
        self.set_ref(project, ref)
        assert self.run("commit", project) == 0


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def test_reconcile_rebuilds_lost_realms_json(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    before = realms.load(box.paths)
    realms.realms_path(box.paths).unlink()
    lines = reconcile(box.paths, AdminClient(box.fake), "shop")
    after = realms.load(box.paths)
    assert after["realms"]["shop"]["members"] == before["realms"]["shop"]["members"]
    assert after["realms"]["shop"]["revision"] == box.fake.realms["shop"].revision
    assert after["realms"]["shop"]["intent"] is None
    assert any("shop: active" in line for line in lines)


def test_undeployed_client_is_kept_as_adopted(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop", roles=("admin", "writer")))
    box.write("blog", manifest("blog", identity=False))   # its manifest no longer names the realm
    calls = len(box.fake.calls)
    lines = reconcile(box.paths, AdminClient(box.fake), "shop")
    member = realms.load(box.paths)["realms"]["shop"]["members"]["blog"]
    assert member["state"] == "adopted" and member["deployed"] is None and member["pending"] is None
    assert member["client_id"] == box.fake.realms["shop"].clients["blog"].client_id
    assert any("blog: adopted" in line for line in lines)
    assert [op for op, _ in box.fake.calls[calls:]] == ["realm.status"]   # nothing changed in the IdP


def test_adopted_member_roles_survive_the_next_commit(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop", roles=("admin", "writer")))
    box.write("blog", manifest("blog", identity=False))
    reconcile(box.paths, AdminClient(box.fake), "shop")
    box.deploy("shop", manifest("shop", roles=("admin", "member", "extra")), ref="r2")
    assert box.fake.realms["shop"].roles["writer"]["state"] == "active"


def test_unregistered_project_with_a_client_is_adopted(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="shop"))
    (box.paths.state / "projects.txt").write_text("shop\nforum\n")
    reconcile(box.paths, AdminClient(box.fake), "shop")
    assert realms.load(box.paths)["realms"]["shop"]["members"]["blog"]["state"] == "adopted"


def test_staging_client_is_recorded_on_its_project(box):
    box.deploy("shop", manifest("shop"))
    box.stage("shop", manifest("shop"))
    assert box.run("ensure", "shop", "--staging") == 0
    before = realms.load(box.paths)["realms"]["shop"]["members"]["shop"]
    realms.realms_path(box.paths).unlink()
    reconcile(box.paths, AdminClient(box.fake), "shop")
    entry = realms.load(box.paths)["realms"]["shop"]
    assert entry["members"]["shop"]["staging_client_id"] == before["staging_client_id"] is not None
    assert "shop-staging" not in entry["members"]


def test_other_realms_entries_are_left_alone(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    forum = realms.load(box.paths)["realms"]["forum"]
    reconcile(box.paths, AdminClient(box.fake), "shop")
    assert realms.load(box.paths)["realms"]["forum"] == forum


def test_project_recorded_in_another_realm_is_refused(box):
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    data = realms.load(box.paths)
    data["realms"]["forum"]["members"]["shop"] = realms.new_member("cl_Y", None)
    realms.save(box.paths, data)
    with pytest.raises(ReconcileRefused, match="Reconcile realm forum first"):
        reconcile(box.paths, AdminClient(box.fake), "shop")


def test_reconcile_through_the_helper_and_unknown_realm_is_missing(box, capsys):
    box.deploy("shop", manifest("shop"))
    realms.realms_path(box.paths).unlink()
    capsys.readouterr()
    assert box.run("reconcile", "shop") == 0
    assert "Rebuilt realm shop" in capsys.readouterr().out
    assert box.run("reconcile", "nosuch") == 66


def test_ensure_after_reconcile_agrees(box):
    box.deploy("shop", manifest("shop"))
    realms.realms_path(box.paths).unlink()
    assert box.run("ensure", "shop") == 65         # refused, naming reconcile
    reconcile(box.paths, AdminClient(box.fake), "shop")
    assert box.run("ensure", "shop") == 0
