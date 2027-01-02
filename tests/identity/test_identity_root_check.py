# SPDX-License-Identifier: Apache-2.0
"""The identity health check: root's tick runs it, and every non-ok row names its fix."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import root_health
from boxmunge.health_checks import identity as check
from boxmunge.identity import gate_probe, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.gate_probe_checks import Problem
from boxmunge.identity.provision import Provisioner
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp
from tests.identity.health_fakes import install
from tests.identity.idp_fixtures import PNG
from tests.identity.test_ensure import block

IMAGE = "caddy@sha256:" + "a" * 64
NOW = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def box_probes(monkeypatch):
    install(monkeypatch, check, "2026-12-20T09:58:00Z")


@pytest.fixture
def box(tmp_path):
    return make_box(tmp_path)


def make_box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    paths.caddy.mkdir(parents=True)
    (paths.caddy / "compose.override.yml").write_text(f"services:\n  caddy:\n    image: {IMAGE}\n")
    fake = FakeIdp(clock=NOW)
    prov = Provisioner(paths, AdminClient(fake), now=fake.now, read_image=lambda project, rel: PNG)
    for project in ("shop", "forum"):
        paths.project_dir(project).mkdir(parents=True)
        prov.ensure(project, block(project, realm="community"), staging=False, release="r1")
        prov.commit(project)
    fake.add_user("community", roles=["admin"], realm_admin=True)
    gate_probe.record(paths, IMAGE, [], now=NOW - timedelta(hours=2))
    return paths, fake


def run(paths, fake, **kw):
    return check.check_identity(paths, client=AdminClient(fake), now=NOW, **kw)


def test_membership_in_root_checks_is_explicit():
    assert check.NAME == "identity" and "identity" in root_health.ROOT_CHECKS


def test_no_identity_is_skip_without_noise(tmp_path):
    paths = BoxPaths(tmp_path)
    got = check.check_identity(paths, client=None, now=NOW)
    assert (got.status, got.detail) == ("skip", "no identity in use")


def test_a_closed_config_dir_skips_for_deploy(box, monkeypatch):
    paths, fake = box
    monkeypatch.setattr(realms, "load", lambda p: (_ for _ in ()).throw(PermissionError()))
    assert run(paths, fake).status == "skip"


def test_healthy_realm_is_one_ok_line(box):
    got = run(*box)
    assert got.status == "ok", got.detail
    assert got.detail.startswith("community (auth.example.com): forum, shop, 1 users, ok")
    assert "Fix:" not in got.detail


def test_secrets_and_user_names_never_appear(box):
    paths, fake = box
    assert "Sam" not in run(paths, fake).detail
    assert "nbmsec" not in run(paths, fake).detail


def corrupt_health(fake, **row):
    def fn(result):
        result = dict(result)
        result["realms"] = [dict(r, **row) for r in result["realms"]]
        return result
    fake.corrupt["health"] = fn


def top(fake, **fields):
    fake.corrupt["health"] = lambda r: dict(r, **fields)


@pytest.mark.parametrize("fault, status, words", [
    (lambda f: top(f, signer="unreachable"), "error", "signer is unreachable"),
    (lambda f: top(f, signer="throttled"), "warn", "signer is throttled"),
    (lambda f: top(f, journal_writable=False), "error", "cannot write its journal"),
    (lambda f: top(f, contract=1), "error", "breaks contract v2"),
    (lambda f: corrupt_health(f, journal_head_ok=False), "error", "truncated or changed"),
    (lambda f: corrupt_health(f, keys_consistent=False), "error", "signing keys disagree"),
    (lambda f: corrupt_health(f, key_rotation_due_at="2026-12-01T00:00:00Z"), "warn", "identity keys-rotate community"),
    (lambda f: corrupt_health(f, warnings=[{"code": "store_schema_tampered", "message": "x"}]), "error", "altered"),
    (lambda f: corrupt_health(f, warnings=[{"code": "journal_refused", "message": "x"}]), "error", "security signal"),
    (lambda f: corrupt_health(f, warnings=[{"code": "no_signable_admin", "message": "x"}]), "warn",
     "invite community --realm-admin"),
    (lambda f: corrupt_health(f, warnings=[{"code": "brand_asset_missing", "message": "x"}]), "warn",
     "declares the brand"),
    (lambda f: f.set_state("community", "store_too_new"), "error", "restore community --pre-upgrade"),
    (lambda f: f.set_state("community", "store_not_migrated"), "error", "data upgrade failed at start-up"),
    (lambda f: f.set_state("community", "store_not_migrated"), "error", "with `upgrade --target <previous version>` (if that is refused"),
    (lambda f: f.set_state("community", "awaiting_finalise"), "error", "identity restore community"),
])
def test_service_faults_map_with_a_fix(box, fault, status, words):
    paths, fake = box
    fault(fake)
    got = run(paths, fake)
    assert got.status == status and words in got.detail, got.detail
    assert "Fix:" in got.detail


def test_migration_failed_names_the_realm_and_target_once(box):
    paths, fake = box
    fake.set_state("community", "store_not_migrated")
    corrupt_health(fake, warnings=[{"code": "migration_failed",
                                    "message": "Realm community did not migrate to schema 3."}])
    got = run(paths, fake)
    assert got.status == "error"
    assert got.detail.count("data upgrade failed") == 1
    assert "Realm community did not migrate to schema 3." in got.detail
    assert "roll the box back" in got.detail and "boxmunge-upgrade force-target" in got.detail
    assert "restore" not in got.detail


def test_migration_failed_on_a_ready_realm_is_not_swallowed(box):
    paths, fake = box
    corrupt_health(fake, warnings=[{"code": "migration_failed", "message": "Realm community did not migrate."}])
    got = run(paths, fake)
    assert got.status == "warn" and "failed data upgrade" in got.detail and "Fix:" in got.detail


def test_unreachable_service_is_an_error_with_its_fix(box):
    paths, _ = box

    class Down:
        def exchange(self, line, timeout):
            raise IdentityRefusal("connect", "internal", None, "Can't reach the identity service.", "Start it.")
    got = check.check_identity(paths, client=AdminClient(Down()), now=NOW)
    assert got.status == "error" and "Can't reach" in got.detail and "Fix: Start it." in got.detail


def test_realm_list_disagreeing_with_realms_json_names_reconcile(box):
    paths, fake = box
    del fake.realms["community"]
    got = run(paths, fake)
    assert got.status == "error" and "identity reconcile community" in got.detail


def test_a_damaged_realms_file_is_an_error_naming_reconcile(box):
    paths, fake = box
    realms.realms_path(paths).write_text("{")
    got = run(paths, fake)
    assert got.status == "error" and "reconcile" in got.detail


def test_old_open_intent_and_undeployed_members_warn(box):
    paths, fake = box
    data = realms.load(paths)
    entry = data["realms"]["community"]
    entry["intent"] = {"op": "join", "project": "shop", "block_digest": "d" * 64,
                       "started": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                       "release": "r1", "created_clients": []}
    entry["members"]["forum"]["deployed"] = None
    entry["members"]["forum"]["state"] = "adopted"
    entry["members"]["shop"]["pending"] = {"different": True}
    realms.realms_path(paths).write_text(__import__("json").dumps(data))
    got = run(paths, fake)
    assert got.status == "warn"
    assert "unfinished join for shop" in got.detail
    assert "forum is in realm community but has not been deployed" in got.detail
    assert "shop's identity settings are not what is live" in got.detail


def test_a_fresh_intent_is_not_noise(box):
    paths, fake = box
    data = realms.load(paths)
    data["realms"]["community"]["intent"] = {
        "op": "join", "project": "shop", "block_digest": "d" * 64,
        "started": (NOW - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        "release": "r1", "created_clients": []}
    realms.realms_path(paths).write_text(__import__("json").dumps(data))
    assert run(paths, fake).status == "ok"


# The daily gate probe, read through gate_probe's own record.

def test_a_failed_probe_is_an_error_naming_the_check_and_command(box):
    paths, fake = box
    gate_probe.record(paths, IMAGE, [Problem("cookie-strip", "cookie strip: a gate cookie reached the app")],
                      now=NOW - timedelta(hours=1))
    got = run(paths, fake)
    assert got.status == "error"
    assert "cookie-strip" in got.detail and gate_probe.probe_command(paths) in got.detail


def test_no_probe_record_warns(box):
    paths, fake = box
    gate_probe.state_path(paths).unlink()
    got = run(paths, fake)
    assert got.status == "warn" and "has not run yet" in got.detail


def test_a_stale_probe_warns(box):
    paths, fake = box
    gate_probe.record(paths, IMAGE, [], now=NOW - timedelta(hours=40))
    got = run(paths, fake)
    assert got.status == "warn" and "last passed" in got.detail


def test_a_probe_of_another_digest_warns(box):
    paths, fake = box
    gate_probe.record(paths, "caddy@sha256:" + "b" * 64, [], now=NOW - timedelta(hours=1))
    got = run(paths, fake)
    assert got.status == "warn" and "another Caddy" in got.detail


def test_a_malformed_probe_record_is_an_error(box):
    paths, fake = box
    gate_probe.state_path(paths).write_text("not json")
    assert run(paths, fake).status == "error"


def test_pending_during_a_fresh_join_is_not_a_mismatch(box):
    paths, fake = box
    data = realms.load(paths)
    entry = data["realms"]["community"]
    entry["intent"] = {"op": "join", "project": "shop", "block_digest": "d" * 64,
                       "started": (NOW - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                       "release": "r2", "created_clients": []}
    entry["members"]["shop"]["pending"] = {"different": True}
    realms.realms_path(paths).write_text(__import__("json").dumps(data))
    assert run(paths, fake).status == "ok"
    entry["members"]["forum"]["pending"] = {"different": True}   # another project: still a mismatch
    realms.realms_path(paths).write_text(__import__("json").dumps(data))
    assert "forum's identity settings" in run(paths, fake).detail


def test_missing_realms_file_with_the_service_present_is_an_error(tmp_path, monkeypatch):
    paths = BoxPaths(tmp_path)
    sock = tmp_path / "admin.sock"
    sock.write_text("")
    monkeypatch.setattr(check, "ADMIN_SOCKET", str(sock))
    got = check.check_identity(paths, client=None, now=NOW)
    assert got.status == "error" and "identity reconcile" in got.detail


def test_missing_realms_file_without_the_service_is_skip(tmp_path, monkeypatch):
    monkeypatch.setattr(check, "ADMIN_SOCKET", str(tmp_path / "none.sock"))
    assert check.check_identity(BoxPaths(tmp_path), client=None, now=NOW).status == "skip"


def test_a_probe_record_with_a_bad_time_is_an_error_not_a_crash(box):
    import json
    paths, fake = box
    path = gate_probe.state_path(paths)
    doc = json.loads(path.read_text())
    doc["at"] = "yesterday"
    path.write_text(json.dumps(doc))
    got = run(paths, fake)
    assert got.status == "error" and "malformed" in got.detail


@pytest.mark.parametrize("fault, words", [
    (lambda f: top(f, warnings=[{"code": "journal_space_low", "message": "x."}]), ("every realm", "free space")),
    (lambda f: corrupt_health(f, warnings=[{"code": "journal_near_quota", "message": "x."}]),
     ("close to its quota", "identity journal-quota community <MiB>")),
    (lambda f: corrupt_health(f, warnings=[{"code": "journal_over_quota", "message": "x."}]),
     ("over its quota", "identity journal-quota community <MiB>")),
])
def test_a_journal_limit_warns_and_never_errors(box, fault, words):
    """A new error in probation rolls the upgrade back, which gives no journal more room."""
    paths, fake = box
    fault(fake)
    got = run(paths, fake)
    assert got.status == "warn" and all(w in got.detail for w in words), got.detail
    assert "are refused" in got.detail and "removing access still works" in got.detail
    assert "move aside" not in got.detail


def test_journal_space_that_was_not_measured_is_not_called_low(box):
    """The service has one code for both; its message says which."""
    paths, fake = box
    said = "Free space for the journal could not be measured (EIO). Check that the directories are mounted."
    top(fake, warnings=[{"code": "journal_space_low", "message": said}])
    got = run(paths, fake)
    assert "is low on space, or its free space could not be measured, so" in got.detail and said in got.detail
    assert "do what the message in brackets says" in got.detail and "grow it" not in got.detail


def test_a_signing_log_reduced_to_totals_warns_and_says_sign_in_works(box):
    paths, fake = box
    top(fake, warnings=[{"code": "signer_audit_counts_only", "message": "x."}])
    got = run(paths, fake)
    assert got.status == "warn" and "Sign-in keeps working" in got.detail and "nothing to do" in got.detail
