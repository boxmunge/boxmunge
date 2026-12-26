# SPDX-License-Identifier: Apache-2.0
"""Identity health: containers and image, Caddy gates, auth hosts, retired realms, journals, purges."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import timedelta
from types import SimpleNamespace

import pytest

from boxmunge import root_health
from boxmunge.cert_probe import CertProbe, MISSING
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.dns_preflight import DnsReport
from boxmunge.health_checks import identity as check
from boxmunge.health_checks import identity_box
from boxmunge.health_checks.identity_findings import utc
from boxmunge.identity import host_paths
from boxmunge.caddy_site_guard import Unchecked
from tests.identity.health_fakes import install, service, ship
from tests.identity.test_identity_root_check import NOW, corrupt_health, make_box, run, top

FRESH = "2026-12-20T09:58:00Z"
DOWN = {n: ("exited" if n == host_paths.CONTAINERS[2] else "running") for n in host_paths.CONTAINERS}


@pytest.fixture
def box(tmp_path):
    return make_box(tmp_path)


def stamp(delta: timedelta) -> str:
    return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def probes(monkeypatch):
    install(monkeypatch, check, FRESH)
    return lambda **kw: install(monkeypatch, check, FRESH, **kw)


@pytest.mark.parametrize("state, words", [
    (service(active=False, states=DOWN), "is not running"),
    (service(active=False), "last start did not finish"),
    (service(containers={**service()["containers"], host_paths.CONTAINERS[1]: None}), "admin container is missing"),
    (service(containers={**service()["containers"], host_paths.CONTAINERS[2]: "x@sha256:" + "d" * 64}),
     "front container runs another image"),
])
def test_service_state_faults(box, probes, state, words):
    probes(service=state)
    got = run(*box)
    assert got.status == "error" and words in got.detail and "Fix:" in got.detail, got.detail


def test_a_stopped_service_is_reported_once_without_asking_it(box, probes):
    probes(service=service(active=False, states=DOWN))
    got = run(*box)
    assert got.detail.count("Fix:") == 1 and "restarts the identity service on its own" in got.detail
    assert "sudo" not in got.detail                       # root's heal is still trying (idp_heal)


def test_a_service_on_its_first_start_is_a_warning(box, probes):
    """A slow boot or image fetch must not count as a fault: two errors in a row roll an upgrade back."""
    probes(service=service(active=False, starting=True))
    got = run(*box)
    assert got.status == "warn" and "still starting" in got.detail and got.detail.count("Fix:") == 1


def test_a_service_restarting_after_a_failure_is_still_an_error(box, probes):
    probes(service=service(active=False, starting=True, heal_tries=1))
    got = run(*box)
    assert got.status == "error" and "is not running" in got.detail


@pytest.mark.parametrize("unit, active, starting, stopping", [
    ("active", True, False, False), ("activating", False, True, False), ("deactivating", False, False, True),
    ("failed", False, False, False), ("", False, False, False)])
def test_the_units_state_is_read_from_systemd(box, monkeypatch, unit, active, starting, stopping):
    paths, _ = box
    monkeypatch.setattr(check.subprocess, "run",
                        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0 if active else 3, unit + "\n", ""))
    pin = SimpleNamespace(digest="sha256:" + "a" * 64)
    monkeypatch.setattr("boxmunge.identity.service.box_pin", lambda: pin)
    monkeypatch.setattr("boxmunge.identity.image_check.box_pin", lambda: pin)
    monkeypatch.setattr(identity_box, "container_image", lambda docker, name: None)
    monkeypatch.setattr(identity_box, "container_status", lambda docker, name: None)
    state = identity_box.health_state(paths, None, check._unit_state, lambda: True, lambda p: 0)
    assert (state["active"], state["starting"], state["stopping"]) == (active, starting, stopping)


def test_a_stopped_service_that_is_not_enabled_names_the_enable(box, probes):
    probes(service=service(active=False, enabled=False, states=DOWN))
    got = run(*box)
    assert "run sudo systemctl enable --now boxmunge-idp.service (needs root)" in got.detail


def _one_row(box, probes, **over):
    probes(service=service(active=False, **over))
    got = run(*box)
    return got, next(r for r in got.detail.split(" | ") if "identity service" in r)   # the service row comes first


def test_a_failed_unit_with_running_containers_says_they_run_and_promises_no_restart(box, probes):
    got, row = _one_row(box, probes)
    assert got.status == "error" and "containers are running, but" in row and "people can sign in" not in got.detail
    assert "last start did not finish" in row and "image switch" in row
    assert "journalctl -u boxmunge-idp.service" in row and "fix what it names, then run sudo systemctl restart" in row
    assert "not running" not in got.detail and "nobody can sign in" not in got.detail
    assert "on its own" not in got.detail and "tries" not in got.detail


def test_a_failed_unit_with_running_containers_still_runs_the_later_checks(box, probes):
    got, _ = _one_row(box, probes, version="9.9.9")
    assert "reports version 0.1.0, not the 9.9.9" in got.detail          # the service was asked
    got, _ = _one_row(box, probes, containers={n: "x@sha256:" + "d" * 64 for n in host_paths.CONTAINERS})
    assert "runs another image than this release's" in got.detail


def test_a_failed_start_that_never_checked_the_image_says_it_once(box, probes):
    got, _ = _one_row(box, probes, version=None)
    assert "has not been checked on this box yet" not in got.detail
    assert got.detail.count("last start did not finish") == 1


def test_a_failed_unit_with_a_container_down_is_unchanged(box, probes):
    got, row = _one_row(box, probes, states=DOWN)
    assert "is not running, so nobody can sign in" in row and "restarts the identity service on its own" in row
    assert "last start did not finish" not in got.detail


def test_a_disabled_unit_with_running_containers_says_it_will_not_start_at_boot(box, probes):
    got, row = _one_row(box, probes, enabled=False)
    assert got.status == "error" and "containers are running" in row and "will not start when the box boots" in row
    assert "systemctl enable --now boxmunge-idp.service" in row and "not running" not in got.detail


def test_a_disabled_unit_keeps_the_warning_that_the_image_was_never_checked(box, probes):
    got, _ = _one_row(box, probes, enabled=False, version=None)
    assert "has not been checked on this box yet" in got.detail


def test_a_unit_that_is_stopping_is_a_warning_until_the_heal_has_tried(box, probes):
    got, row = _one_row(box, probes, stopping=True)
    assert got.status == "warn" and "stopping or restarting" in row and got.detail.count("Fix:") == 1
    got, row = _one_row(box, probes, stopping=True, heal_tries=1)
    assert got.status == "error" and "last start did not finish" in row


def test_maintenance_with_running_containers_does_not_say_sign_in_is_down(box, probes):
    got, row = _one_row(box, probes, maintenance=True)
    assert "containers are running" in row and "restore or an image switch holds" in row
    assert "nobody can sign in" not in got.detail and "sudo" not in got.detail
    assert got.detail.count("Fix:") == 1                                # the later checks did not run


def test_left_stopped_with_running_containers_keeps_its_own_recovery(box, probes):
    left = {"by": "restore", "why": "Placing failed.", "fix": "Run the restore again.", "at": "2026-12-22T10:00:00Z"}
    got, row = _one_row(box, probes, left_stopped=left)
    assert got.status == "warn" and "left stopped on purpose" in row and "containers are running" in row
    assert "Placing failed. Run the restore again." in got.detail and "nobody can sign in" not in got.detail


def _left(by):
    return {"by": by, "why": "It stopped half-way.", "fix": "Run the restore again.", "at": "2026-12-22T10:00:00Z"}


STOPPED = {n: "exited" for n in host_paths.CONTAINERS}


@pytest.mark.parametrize("state", [
    {"active": False, "states": STOPPED}, {"active": False, "starting": True, "states": STOPPED, "heal_tries": 1},
    {"active": False}, {"active": True, "states": STOPPED}])
def test_a_service_stopped_by_an_interrupted_restore_is_a_warning(box, probes, state):
    """The whole check: an error in probation would roll the upgrade back, which finishes no restore."""
    def never(*_a, **_k):
        raise AssertionError("a stopped service was asked")
    box[1].exchange = never
    probes(service=service(**state, left_stopped=_left("restore")))
    got = run(*box)
    assert got.status == "warn" and "Run the restore again." in got.detail, got.detail
    for other in ({"left_stopped": _left("switch")}, {"left_stopped": None},
                  {"left_stopped": _left("restore"), "maintenance": True}):
        probes(service=service(**state, **other))
        assert run(*box).status == "error", other


def test_a_missing_container_stays_an_error_beside_an_interrupted_restore(box, probes):
    first, *rest = host_paths.CONTAINERS
    probes(service=service(left_stopped=_left("restore"), states={first: None} | {n: "exited" for n in rest},
                           containers=service()["containers"] | {first: None}))
    got = run(*box)
    assert got.status == "error" and f"{first} container is missing" in got.detail


def test_a_version_other_than_the_pin_is_an_error(box, probes):
    probes(service=service(version="9.9.9"))
    got = run(*box)
    assert got.status == "error" and "reports version 0.1.0, not the 9.9.9" in got.detail


def test_a_gated_route_missing_from_caddys_config_is_an_error(box, probes):
    probes(adapt=lambda paths, names: {"routes": []})
    got = run(*box)
    assert got.status == "error" and "has no gate" in got.detail and "deploy shop again" in got.detail


def test_an_override_hiding_a_gate_is_named(box, probes):
    paths, fake = box
    paths.project_caddy_override("shop").write_text("shop.example.com { respond ok }\n")
    probes(adapt=lambda paths, names: {"routes": []})
    got = run(paths, fake)
    assert "caddy.override.conf replaces the generated site" in got.detail and got.status == "error"


def test_caddy_unable_to_read_a_site_is_an_error(box, probes):
    def broken(paths, names):
        raise Unchecked("Caddy could not read the site files: boom")
    probes(adapt=broken)
    got = run(*box)
    assert got.status == "error" and "the gated routes of forum, shop are not confirmed" in got.detail


def test_auth_host_certificate_and_dns_problems_warn(box, probes):
    probes(cert=lambda host: CertProbe(host, MISSING, "no certificate served"),
           dns=lambda paths, hosts: DnsReport((), "t", error="the resolvers are unknown"))
    got = run(*box)
    assert got.status == "warn"
    assert "no valid certificate" in got.detail and "boxmunge tls-log forum" in got.detail
    assert "nobody can sign in to realm community" in got.detail
    assert "resolvers are unknown" in got.detail


def test_a_project_naming_a_retired_realm_is_an_error(box, monkeypatch):
    from boxmunge.identity import realms
    paths, fake = box
    data = realms.load(paths)
    data["realms"]["old"] = realms.new_entry("r" * 26, "old.example.com", 1) | {"state": "retired"}
    realms.realms_path(paths).write_text(json.dumps(data))
    monkeypatch.setattr("boxmunge.project_inventory.project_dir_names", lambda p: ["blog"])
    monkeypatch.setattr("boxmunge.manifest.load_manifest", lambda path: {
        "schema_version": 5, "project": "blog", "hosts": ["blog.example.com"],
        "identity": {"auth_host": "old.example.com", "realm": "old", "roles": ["member"]},
        "services": {"web": {"port": 3000, "routes": [{"path": "/"}]}}})
    got = run(paths, fake)
    assert got.status == "error" and "blog names realm old, which was retired" in got.detail
    assert "remove identity: from blog's manifest" in got.detail


def test_pending_journal_entries_warn_only_when_pending_at_the_last_tick_too(box, monkeypatch):
    paths, fake = box
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    paths.state.mkdir(parents=True, exist_ok=True)
    corrupt_health(fake, journal_pending=3)
    first = run(paths, fake)
    assert first.status == "ok" and "3 journal entries not yet written" in first.detail
    root_health.write_record(paths, [first], now=NOW - timedelta(minutes=5))
    corrupt_health(fake, journal_pending=3)   # a fault applies to one call
    second = run(paths, fake)
    assert second.status == "warn" and "pending at the last check too" in second.detail
    root_health.write_record(paths, [HealthCheck("identity", "ok", "community (a): ok")], now=NOW - timedelta(minutes=5))
    corrupt_health(fake, journal_pending=3)
    assert run(paths, fake).status == "ok"


def test_shipping_late_warns_and_nothing_for_a_day_is_an_error(box, probes):
    paths, fake = box
    corrupt_health(fake, journal_last_seq=7, journal_last_at=stamp(-timedelta(minutes=20)))
    probes(ship=ship(FRESH, realms={"community": {"realm_id": "x", "exported_seq": 4, "exported_hash": None,
                                                  "exported_at": FRESH, "snapshot_at": None}}))
    got = run(paths, fake)
    assert got.status == "warn" and "more than 15 minutes from being copied" in got.detail
    probes(ship=ship(stamp(-timedelta(hours=26))))
    got = run(paths, fake)
    assert got.status == "error" and "No identity journal was copied for more than 25 hours" in got.detail


def test_journal_copy_errors_failures_and_sync_problems(box, probes):
    probes(ship=ship(FRESH, errors=[{"realm": "community", "seq": 12, "message": "it was truncated."},
                                    {"realm": "shop", "seq": None, "message": "Realm shop: no copy. Fix: Restore it."}],
                     failures=[{"realm": None, "message": "journal.export failed: no."}],
                     sync_error="remote said no", sync_warnings=["The pruned backup x could not be deleted off-box."],
                     offbox_extra={"community/journal": ["a"]}))
    got = run(*box)
    assert got.status == "error"
    for words in ("community at entry 12: it was truncated.", "journal.export failed: no.",
                  "Realm shop: no copy.", "Restore it.", "remote said no", "could not be deleted off-box", "Extra off-box copies of community"):
        assert words in got.detail
    assert "Fix:" in got.detail and "entry None" not in got.detail


def test_an_off_box_head_beyond_the_local_journal_is_an_error(box, probes):
    paths, fake = box
    corrupt_health(fake, journal_last_seq=3)
    probes(ship=ship(FRESH, offbox_head={"community": {"seq": 9, "hash": "h"}}))
    got = run(paths, fake)
    assert got.status == "error" and "entries were lost on this box" in got.detail
    assert "identity restore community" in got.detail


def test_shipping_paused_by_a_long_held_lock_warns(box, probes):
    probes(ship=ship(FRESH, skipped_since=stamp(-timedelta(minutes=40))))
    got = run(*box)
    assert got.status == "warn" and "paused since" in got.detail


def test_disabled_roles_due_for_purge_within_a_week_warn(box):
    paths, fake = box
    fake.realms["community"].roles["moderator"] = {"state": "disabled", "disabled_at": stamp(-timedelta(days=25))}
    fake.realms["community"].roles["old"] = {"state": "disabled", "disabled_at": stamp(-timedelta(days=5))}
    got = run(paths, fake)
    assert got.status == "warn" and "moderator on 2026-12-25" in got.detail and "old on" not in got.detail
    assert "identity prune community" in got.detail


def test_a_clock_behind_the_journal_warns(box):
    paths, fake = box
    corrupt_health(fake, journal_last_at=stamp(timedelta(hours=3)))
    got = run(paths, fake)
    assert "clock is behind the newest entry" in got.detail


def test_an_empty_realms_file_with_the_service_up_reports_its_realms(box, monkeypatch, tmp_path):
    from boxmunge.identity import realms
    paths, fake = box
    realms.realms_path(paths).write_text(json.dumps(realms.empty()))
    sock = tmp_path / "admin.sock"
    sock.write_text("")
    monkeypatch.setattr(check, "ADMIN_SOCKET", str(sock))
    got = run(paths, fake)
    assert got.status == "error" and "boxmunge's records do not list" in got.detail


def test_a_timestamp_without_a_time_zone_is_refused():
    with pytest.raises(ValueError, match="no time zone"):
        utc("2026-12-20T10:00:00")
    assert utc("2026-12-20T10:00:00Z").tzinfo is not None


def test_every_realm_state_the_contract_names_has_a_line(box):
    paths, fake = box
    for state in ("store_too_new", "store_not_migrated", "journal_too_new", "awaiting_finalise"):
        fake.set_state("community", state)
        got = run(paths, fake)
        assert got.status == "error" and "Fix:" in got.detail, state


# --- doctor -------------------------------------------------------------------------------------

def _doctor(paths, capsys):
    from boxmunge.commands.doctor import run_doctor
    run_doctor(paths, as_json=True)
    return {r["name"]: r for r in json.loads(capsys.readouterr().out)}


@pytest.mark.usefixtures("docker_down")
def test_doctor_has_no_identity_line_without_identity(tmp_path, capsys):
    from boxmunge.paths import BoxPaths
    assert "Identity sign-in service" not in _doctor(BoxPaths(tmp_path), capsys)


@pytest.mark.usefixtures("docker_down")
def test_doctor_as_deploy_shows_roots_identity_answer(tmp_path, monkeypatch, capsys):
    from boxmunge.identity import auth_host_list, realms
    from boxmunge.paths import BoxPaths
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    paths.state.mkdir(parents=True)
    data = realms.empty()
    data["realms"]["community"] = realms.new_entry("r" * 26, "auth.example.com", 1)
    auth_host_list.write(paths, data)
    root_health.write_record(paths, [HealthCheck("identity", "error", "Realm community is paused. Fix: x")],
                             now=NOW)
    monkeypatch.setattr(root_health, "datetime", type("D", (__import__("datetime").datetime,),
                                                      {"now": classmethod(lambda cls, tz=None: NOW)}))
    monkeypatch.setattr("boxmunge.commands.doctor.os.geteuid", lambda: 1000)
    line = _doctor(paths, capsys)["Identity sign-in service"]
    assert line["status"] == "FAIL" and "Realm community is paused" in line["detail"]


def test_a_refused_pin_record_is_an_error_row_not_a_traceback(box, monkeypatch):
    from boxmunge.identity.image_check import ImageRefused

    def refuse(paths):
        raise ImageRefused("service.json is not the record this release writes.")
    monkeypatch.setattr(check, "_service_state", refuse)
    got = run(*box)
    assert got.status == "error" and "image cannot be checked" in got.detail
    assert "service.json is not the record" in got.detail and "needs root" in got.detail


def test_restart_hints_say_root_is_needed_and_the_rollback_is_the_owner_command_first(box):
    paths, fake = box
    fake.set_state("community", "store_not_migrated")
    detail = run(paths, fake).detail
    assert detail.index("`upgrade --target <previous version>`") < detail.index("force-target")
    top(fake, signer="throttled")
    assert "(needs root)" in run(paths, fake).detail
