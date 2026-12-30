# SPDX-License-Identifier: Apache-2.0
"""Identity health, review fixes: the release pin, guarded parts, journal margin, retired-only
boxes, one Caddy read per tick, the two-tick warning, staging gates and root wording."""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import timedelta
from types import SimpleNamespace

import pytest

from boxmunge import root_health
from boxmunge.caddy_site_guard import Unchecked
from boxmunge.health_checks import identity as check, identity_box, identity_journal
from boxmunge.identity import host_paths, realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.journal_ship import EXPORT_EVERY
from boxmunge.identity.membership import gate_route_id
from tests.identity.fake_idp import FakeIdp
from tests.identity.health_fakes import DIGEST, adapted, gated_everywhere, install, service, ship
from tests.identity.test_identity_root_check import NOW, corrupt_health, make_box, run, top

FRESH = "2026-12-20T09:58:00Z"
OLD = "sha256:" + "0" * 64


@pytest.fixture
def box(tmp_path):
    return make_box(tmp_path)


@pytest.fixture(autouse=True)
def probes(monkeypatch):
    install(monkeypatch, check, FRESH)
    return lambda **kw: install(monkeypatch, check, FRESH, **kw)


def stamp(delta: timedelta) -> str:
    return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _set_states(paths, state: str) -> None:
    data = realms.load(paths)
    for entry in data["realms"].values():
        entry["state"] = state
    realms.realms_path(paths).write_text(json.dumps(data))


# --- 1. the running service against THIS release's pin -------------------------------------------

class FakeDocker:
    def __init__(self, images: dict[str, str]):
        self.images, self.timeouts = images, []

    def run(self, *args, timeout):
        self.timeouts.append(timeout)
        ref = self.images.get(args[-1])
        return subprocess.CompletedProcess(args, 0 if ref else 1, stdout=ref or "",
                                           stderr="" if ref else f"Error: No such container: {args[-1]}")


def test_a_release_pin_other_than_the_verified_record_is_caught(box, monkeypatch, probes):
    """An upgrade shipped a new pin, but its switch never ran: containers still run the old digest."""
    paths, fake = box
    record = host_paths.service_state_file(paths)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps({"verified": [{"digest": OLD, "version": "0.0.9", "local_build": False,
                                                "verified_at": "2026-12-01T00:00:00Z"}]}))
    pin = SimpleNamespace(digest=DIGEST)
    monkeypatch.setattr("boxmunge.identity.service.box_pin", lambda: pin)
    monkeypatch.setattr("boxmunge.identity.image_check.box_pin", lambda: pin)
    docker = FakeDocker({n: f"ghcr.io/boxmunge/niobiumm@{OLD}" for n in host_paths.CONTAINERS})
    state = identity_box.health_state(paths, docker, lambda: "active", lambda: True, lambda p: 0)
    assert state["digest"] == DIGEST and state["version"] is None
    assert set(docker.timeouts) == {identity_box.PROBE_TIMEOUT}
    probes(service=state)
    got = run(paths, fake)
    assert got.status == "error" and "has not been checked on this box yet" in got.detail
    assert got.detail.count("runs another image than this release's") == len(host_paths.CONTAINERS)
    assert "reports version" not in got.detail   # nothing to compare a version with yet


def test_an_unchecked_release_pin_alone_is_a_warning(box, probes):
    probes(service=service(version=None))
    got = run(*box)
    assert got.status == "warn" and "has not been checked on this box yet" in got.detail


def test_docker_not_answering_is_not_a_missing_container(tmp_path):
    from boxmunge.identity.service import ServiceError

    class Dead:
        def run(self, *args, timeout):
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="Cannot connect to the Docker daemon")
    with pytest.raises(ServiceError, match="Cannot connect"):
        identity_box.container_image(Dead(), "boxmunge-idp-signer")


# --- 2. each part guarded --------------------------------------------------------------------------

def test_a_crash_in_the_journal_part_keeps_the_other_findings(box, monkeypatch):
    paths, fake = box
    monkeypatch.setattr(check, "_ship_state", lambda p: (_ for _ in ()).throw(KeyError("last_export_at")))
    gate_probe_record(paths, hours=40)
    got = run(paths, fake)
    assert got.status == "error"
    assert "Could not check the identity journal copies: KeyError" in got.detail
    # An upgrade report keeps only the start of the detail: the error, then the realms, then warnings.
    error, realm, warning = (got.detail.index(text) for text in (
        "Could not check the identity journal", "community (auth.example.com)", "The daily gate probe last passed"))
    assert error == 0 and error < realm < warning


def test_a_warning_stays_after_the_realms(box):
    paths, fake = box
    gate_probe_record(paths, hours=40)
    got = run(paths, fake)
    assert got.status == "warn" and got.detail.startswith("community (auth.example.com)")


def test_a_crash_in_the_service_part_still_runs_the_box_and_probe_parts(box, monkeypatch, probes):
    paths, fake = box
    probes(adapt=lambda paths, names: adapted())
    monkeypatch.setattr(check, "_service_state", lambda p: (_ for _ in ()).throw(OSError("disk gone")))
    gate_probe_record(paths, hours=40)
    got = run(paths, fake)
    assert "Could not check the identity service: OSError: disk gone" in got.detail
    assert "has no gate" in got.detail and "The daily gate probe last passed" in got.detail


def test_a_crash_reading_caddy_keeps_the_service_findings(box, probes):
    paths, fake = box
    probes(adapt=lambda paths, names: (_ for _ in ()).throw(ValueError("bad json")))
    top(fake, signer="throttled")
    got = run(paths, fake)
    assert "Could not check Caddy's gates: ValueError: bad json" in got.detail
    assert "signer is throttled" in got.detail


def test_a_realm_with_no_journal_entries_is_not_behind():
    from boxmunge.health_checks.identity_findings import Findings
    found = Findings()
    state = ship(FRESH, realms={"community": {"realm_id": "x", "exported_seq": 4, "exported_hash": None,
                                              "exported_at": FRESH, "snapshot_at": None}})
    identity_journal.shipping_findings(state, {"community": {"journal_last_seq": None, "journal_last_at": None}},
                                       NOW, found)
    assert found.items == []


def gate_probe_record(paths, hours: int) -> None:
    from boxmunge.identity import gate_probe
    from tests.identity.test_identity_root_check import IMAGE
    gate_probe.record(paths, IMAGE, [], now=NOW - timedelta(hours=hours))


# --- 3. the shipping margin -------------------------------------------------------------------------

def test_dead_after_is_the_export_interval_plus_a_margin(box, probes):
    assert identity_journal.DEAD_AFTER > EXPORT_EVERY
    probes(ship=ship(stamp(-(EXPORT_EVERY + timedelta(minutes=5)))))
    assert run(*box).status == "ok"
    probes(ship=ship(stamp(-identity_journal.DEAD_AFTER)))
    assert run(*box).status == "ok"   # exactly at the limit is not yet late
    probes(ship=ship(stamp(-(identity_journal.DEAD_AFTER + timedelta(minutes=1)))))
    got = run(*box)
    assert got.status == "error" and "No identity journal was copied" in got.detail


# --- 4. every realm retired --------------------------------------------------------------------------

def test_with_every_realm_retired_the_stopped_service_is_not_an_error(box, probes):
    paths, fake = box
    _set_states(paths, "retired")
    probes(service=service(active=False))
    got = run(paths, fake)
    assert (got.status, got.detail) == ("skip", "no identity in use")


def test_with_every_realm_retired_a_project_naming_one_is_still_reported(box, monkeypatch, probes):
    paths, fake = box
    _set_states(paths, "retired")
    probes(service=service(active=False))
    monkeypatch.setattr("boxmunge.project_inventory.project_dir_names", lambda p: ["blog"])
    monkeypatch.setattr("boxmunge.manifest.load_manifest", lambda path: {
        "schema_version": 5, "project": "blog", "hosts": ["blog.example.com"],
        "identity": {"auth_host": "BAD HOST", "realm": "community", "bogus": 1},   # other errors too
        "services": {"web": {"port": 3000, "routes": [{"path": "/"}]}}})
    got = run(paths, fake)
    assert got.status == "error" and "blog names realm community, which was retired" in got.detail
    assert "not running" not in got.detail


# --- 5. one Caddy read per tick ----------------------------------------------------------------------

def test_caddy_is_read_once_per_tick_and_a_failure_is_reported_once(box, probes):
    calls = []

    def down(paths, names):
        calls.append(names)
        raise Unchecked("there is no Caddy container, so no Caddy to read the site files with")
    probes(adapt=down)
    got = run(*box)
    assert len(calls) == 1 and calls[0] == ["forum.conf", "shop.conf"]
    assert got.detail.count("Caddy could not read the site files") == 1


def test_a_gate_present_on_another_projects_host_does_not_count(box, probes):
    rid = gate_route_id("web", "/admin*")
    probes(adapt=lambda paths, names: adapted((["shop.example.com"], [rid]), (["forum.example.com"], [])))
    got = run(*box)
    assert got.status == "error" and "forum's route /admin* should be behind the sign-in gate" in got.detail
    assert "shop's route" not in got.detail


def test_the_unit_probe_has_a_short_timeout(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen.update(kw)
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    monkeypatch.setattr(check.subprocess, "run", fake_run)
    from boxmunge.identity.service import ServiceError
    with pytest.raises(ServiceError, match="did not say within 10 s"):
        check._unit_state()
    assert seen["timeout"] == identity_box.PROBE_TIMEOUT == 10


# --- 6. the two-tick warning --------------------------------------------------------------------------

def test_pending_entries_compare_only_with_a_recent_record(box, monkeypatch):
    paths, fake = box
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    paths.state.mkdir(parents=True, exist_ok=True)
    corrupt_health(fake, journal_pending=3)
    first = run(paths, fake)   # no record at all
    assert first.status == "ok" and "could not compare with the last check" in first.detail
    root_health.write_record(paths, [first], now=NOW - timedelta(hours=30))
    corrupt_health(fake, journal_pending=3)
    stale = run(paths, fake)   # a days-old record never counts as the last tick
    assert stale.status == "ok" and "could not compare with the last check" in stale.detail
    root_health.write_record(paths, [stale], now=NOW - timedelta(minutes=10))
    corrupt_health(fake, journal_pending=3)
    assert run(paths, fake).status == "warn"   # the 'could not compare' line still carries the count


# --- 7. staging gates, an empty realms file, certificates ---------------------------------------------

def _stage(paths, monkeypatch, gated: bool) -> None:
    from boxmunge.staged_release import release_dir, slot_dir
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.project_staging_caddy_site("shop").write_text("staging.shop.example.com { }\n")
    staged = release_dir(slot_dir(paths, "shop")) / "manifest.yml"
    route = {"path": "/admin*", "gate": {"roles": ["admin"]}} if gated else {"path": "/admin*"}
    manifest = {"schema_version": 5, "project": "shop", "hosts": ["shop.example.com"],
                "identity": {"auth_host": "auth.example.com", "realm": "community", "roles": ["admin", "member"]},
                "services": {"web": {"port": 3000, "routes": [{"path": "/"}, route]}}}
    from boxmunge import manifest as manifest_mod
    real = manifest_mod.load_manifest
    monkeypatch.setattr(manifest_mod, "load_manifest", lambda path: manifest if path == staged else real(path))


def test_a_staging_site_missing_its_gate_is_an_error(box, monkeypatch, probes):
    paths, fake = box
    _stage(paths, monkeypatch, gated=True)
    probes(adapt=gated_everywhere)   # production only
    got = run(paths, fake)
    assert got.status == "error" and "shop (staging)'s route /admin*" in got.detail
    assert "stage shop again" in got.detail
    rid = gate_route_id("web", "/admin*")
    probes(adapt=lambda p, names: _with_staging(p, names, rid))
    assert run(paths, fake).status == "ok"


def _with_staging(paths, names, rid):
    doc = gated_everywhere(paths, names)
    doc["apps"]["http"]["servers"]["srv0"]["routes"] += \
        adapted((["staging.shop.example.com"], [rid]))["apps"]["http"]["servers"]["srv0"]["routes"]
    assert "shop-staging.conf" in names
    return doc


def test_an_ungated_staged_release_expects_no_staging_gate(box, monkeypatch, probes):
    paths, fake = box
    _stage(paths, monkeypatch, gated=False)
    assert run(paths, fake).status == "ok"


def test_an_empty_realms_file_with_the_service_up_is_ok_not_skip(box, monkeypatch, tmp_path):
    paths, _ = box
    realms.realms_path(paths).write_text(json.dumps(realms.empty()))
    sock = tmp_path / "admin.sock"
    sock.write_text("")
    monkeypatch.setattr(check, "ADMIN_SOCKET", str(sock))
    got = check.check_identity(paths, client=AdminClient(FakeIdp(clock=NOW)), now=NOW)
    assert got.status == "ok" and "no realm on this box yet" in got.detail, got.detail


# --- 8. root wording ----------------------------------------------------------------------------------

@pytest.mark.parametrize("fault", [
    lambda f: f.set_state("community", "store_too_new"),
    lambda f: f.set_state("community", "store_not_migrated"),
    lambda f: corrupt_health(f, keys_consistent=False, key_rotation_due_at="2026-12-01T00:00:00Z",
                             journal_head_ok=False),
    lambda f: top(f, signer="unreachable"),
])
def test_every_root_remedy_says_needs_root_once(box, fault):
    paths, fake = box
    fault(fake)
    detail = run(paths, fake).detail
    fixes = [part.split("Fix: ", 1)[1] for part in detail.split(" | ") if "Fix: " in part]
    assert fixes
    for fix in fixes:
        assert "operator" not in fix and "it needs root" not in fix
        assert fix.count("(needs root)") == len(re.findall(r"\bsudo ", fix)), fix


def test_root_remedy_constants_say_root_once():
    for text in (identity_box.ENABLE, identity_box.RESTART, identity_box.ROLLBACK):
        assert text.count("needs root") == 1, text
    assert "may need root" in identity_journal._LOGS


def test_an_unreadable_staged_release_keeps_the_production_gate_check(box, probes):
    paths, fake = box
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.project_staging_caddy_site("shop").write_text("staging.shop.example.com { }\n")   # no slot
    probes(adapt=lambda p, names: adapted((["shop.example.com"], [gate_route_id("web", "/admin*")])))
    got = run(paths, fake)
    assert "shop's staged release cannot be read" in got.detail
    assert "forum's route /admin* should be behind the sign-in gate" in got.detail
