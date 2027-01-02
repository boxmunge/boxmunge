"""The forward engine around an upgrade: build workers, the off-site
acknowledgement, and the report the upgrade shim carries into its alert."""
from __future__ import annotations

import pytest

from boxmunge.userns import engine as en
from boxmunge.userns.inventory import Inventory
from boxmunge.userns.journal import FORWARD, Journal, load_journal, save_journal
from boxmunge.userns.preflight import Report
from tests import test_userns_engine as engine_tests
from tests.integration.userns.dockerd import FakeTimers

S, _Daemon, _migrate = engine_tests.S, engine_tests._Daemon, engine_tests._migrate
box = engine_tests.box  # the fixtures, shared with the engine's own tests
flushes = engine_tests.flushes


def test_preflight_refusal_preserves_build_workers_and_caches(paths, box, monkeypatch, capsys):
    monkeypatch.setattr(en, "preflight", lambda *a, **kw: Report(refusals=["disk remedy"]))
    monkeypatch.setattr(en.project_builder, "remove_all_workers",
                        lambda: pytest.fail("removed workers before refusal"))
    with pytest.raises(en.PreflightRefused):
        _migrate(paths)
    assert "Removed " not in capsys.readouterr().out
    assert load_journal(paths) is None


def test_prepare_removes_workers_once_after_checks_and_before_backups(paths, monkeypatch):
    events = []
    monkeypatch.setattr(en, "consume_ack", lambda *a, **kw: events.append("ack"))
    monkeypatch.setattr(en.project_builder, "remove_all_workers",
                        lambda: events.append("workers") or ["worker"])
    monkeypatch.setattr(en, "archive_orphans", lambda *a: events.append("orphans"))
    monkeypatch.setattr(en, "create_identity", lambda *a: events.append("identity"))
    monkeypatch.setattr(en, "_backups", lambda *a: events.append("backups"))
    j = Journal(FORWARD, "started", S)
    inv = Inventory("overlay2", "", "/var/lib/docker", "29.9.0")
    en._prepare(paths, j, inv, lambda: events.append("save"))
    en._prepare(paths, j, inv, lambda: events.append("save"))
    assert events.count("workers") == 1
    assert events.index("ack") < events.index("workers") < events.index("backups")
    assert j.items["workers-removed"] == "1"


def test_upgrade_target_is_recorded_without_new_journal_fields(paths, box):
    j = en.migrate(paths, daemon=_Daemon(), timers=FakeTimers(), upgrade_target="0.13.0")
    assert j.items["upgrade-step"] == "0.13.0"
    assert load_journal(paths).items["upgrade-step"] == "0.13.0"


@pytest.mark.parametrize("remote", [None, "remote:box"])
def test_offsite_sync_only_runs_when_configured(paths, monkeypatch, remote):
    from boxmunge.userns import steps
    paths.config_file.write_text("hostname: h\n" + (f"backup_remote: {remote}\n" if remote else ""))
    synced = []
    monkeypatch.setattr("boxmunge.commands.backup_sync_cmd.run_backup_sync",
                        lambda p: synced.append(p) or 0)
    steps._backups(paths, Inventory("overlay2", "", "/var/lib/docker", "29.9.0"))
    assert bool(synced) == bool(remote)


def test_upgrade_migration_failure_leaves_the_single_alert_to_the_shim(paths, box,
                                                                     monkeypatch):
    _, crash = box
    alerts = []
    monkeypatch.setattr(en, "notify", lambda *a, **kw: alerts.append(a))
    crash["quiesce"] = True
    with pytest.raises(RuntimeError, match="power cut"):
        en.migrate(paths, daemon=_Daemon(), timers=FakeTimers(), upgrade_target="0.13.0")
    assert alerts == []


@pytest.mark.parametrize("phase", ["started", "prepared", "switched"])
@pytest.mark.parametrize("upgrade_target, earlier_target", [("0.13.0", None),
                                                          (None, "0.13.0")])
def test_resume_consumes_new_offsite_ack_before_further_daemon_work(
        paths, box, monkeypatch, phase, upgrade_target, earlier_target):
    from boxmunge.userns import offsite_ack
    calls, _ = box
    inv = en.take_inventory(paths)
    # Preparation originally used a remote; it disappeared before the retry.
    initial_items = {"upgrade-step": earlier_target} if earlier_target else {}
    save_journal(paths, Journal(FORWARD, phase, S, inventory=inv.to_json(), items=initial_items))
    paths.config_file.write_text("hostname: h\n")
    paths.audit_log.touch()
    monkeypatch.setattr(offsite_ack, "_require_supervisor", lambda how: None)
    monkeypatch.setattr(offsite_ack, "log_operation", lambda *a, **kw: None)
    doc = offsite_ack.record_ack(paths, how="flag", by="root", target=upgrade_target or "manual")
    monkeypatch.setattr(en.project_builder, "remove_all_workers",
                        lambda: pytest.fail("removed workers on a prepared resume"))
    if phase == "started":
        # The fixture stands in for preparation's daemon/backups work. Keep
        # its acknowledgement consumption real, including the command target.
        fixture_prepare = en._prepare
        def prepare(paths, j, inv, save, **kw):
            offsite_ack.consume_ack(paths, j, save, target=kw["ack_target"])
            return fixture_prepare(paths, j, inv, save, **kw)
        monkeypatch.setattr(en, "_prepare", prepare)
    checked = []
    original_preflight = en.preflight
    monkeypatch.setattr(en, "preflight", lambda *a, **kw: (
        checked.append("preflight"), original_preflight(*a, **kw))[1])
    hook = "quiesce" if phase != "switched" else "_ensure_remapped"
    original_step = getattr(en, hook)

    def daemon_work(*args):
        journal = load_journal(paths)
        assert journal.items["upgrade-step"] == "0.13.0"
        assert journal.items["offsite-ack"] == f"{doc['accepted_at']} by=root how=flag"
        assert not (paths.upgrade_root / offsite_ack.ACK_FILE).exists()
        assert bool(checked) == (phase != "switched")
        return original_step(*args)
    monkeypatch.setattr(en, hook, daemon_work)
    j = en.migrate(paths, daemon=_Daemon(), timers=FakeTimers(), upgrade_target=upgrade_target)
    assert j.phase == "applied" and "offsite-ack" in j.items
    assert ("_prepare" in calls) == (phase == "started")


def test_upgrade_final_checks_are_printed_for_the_upgrade_alert(paths, monkeypatch, capsys):
    from boxmunge.userns import steps
    monkeypatch.setattr("boxmunge.commands.check_all.run_check_all", lambda p, **kw: 2)
    monkeypatch.setattr("boxmunge.commands.security_actions.cmd_security_scan", lambda a, p: 0)
    monkeypatch.setattr("boxmunge.commands.self_test_cmd.run_self_test", lambda p, **_: 1)
    monkeypatch.setattr(steps, "crowdsec_tails_caddy", lambda: "CrowdSec is not reading caddy")
    monkeypatch.setattr(steps, "notify", lambda *a, **kw: pytest.fail("the shim alerts"))
    j = Journal(FORWARD, "applied", S)
    steps._final(paths, j, {"shop": "running"}, notify_result=False)
    notes = [line for line in capsys.readouterr().out.splitlines()
             if line.startswith(steps.UPGRADE_NOTE)]
    assert notes == [
        "UPGRADE-NOTE: migration final checks: cve-scan: exit 0, check-all: exit 2, "
        "self-test: exit 1",
        "UPGRADE-NOTE: ERROR: CrowdSec is not reading caddy. Nothing bans attackers on the "
        "sites until it does: systemctl restart crowdsec, then read /var/log/crowdsec.log"]


def test_upgrade_final_checks_failing_is_printed_for_the_upgrade_alert(paths, box, monkeypatch,
                                                                      capsys):
    alerts = []
    monkeypatch.setattr(en, "notify", lambda *a, **kw: alerts.append(a))
    def broken(*a, **kw):
        raise RuntimeError("scan\ncrashed")
    monkeypatch.setattr(en, "_final", broken)
    en.migrate(paths, daemon=_Daemon(), timers=FakeTimers(), upgrade_target="0.13.0")
    out = capsys.readouterr().out
    assert ("UPGRADE-NOTE: ERROR: the migration is applied, but its final checks failed: "
            "scan crashed. Run check-all, security scan and self-test yourself.") in out
    assert alerts == []


def test_a_resumed_preflight_says_what_the_migration_already_did(paths, box, monkeypatch):
    _, crash = box
    crash["quiesce"] = True
    with pytest.raises(RuntimeError):
        _migrate(paths)
    j = load_journal(paths)
    j.phase, j.items["workers-removed"] = "started", "3"
    save_journal(paths, j)
    seen = []
    monkeypatch.setattr(en, "preflight", lambda *a, **kw: seen.append(kw["done"]) or Report())
    _migrate(paths)
    # The crash in the quiesce left the timers and projects stopped.
    assert seen and seen[0].startswith("An earlier run stopped the boxmunge timers and the "
                                       "projects")
    assert "also 3 project build worker(s)" in seen[0] and "Nothing was stopped" not in seen[0]
