# SPDX-License-Identifier: Apache-2.0
"""`supply-chain caddy-revert`: Caddy back on its previous approved digest,
through the ledger, the render (and its gate probe), a recreate and an audit line."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from boxmunge.commands import supply_chain_cmd
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest, caddy_revert
from boxmunge.supply_chain.ledger import approve, observe, read_ledger, update_ledger

REF = "caddy:2-alpine"
REPO = "docker.io/library/caddy"
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


@pytest.fixture
def box(tmp_path, monkeypatch):
    paths = BoxPaths(root=tmp_path / "bm")
    for d in (paths.config, paths.caddy, paths.logs):
        d.mkdir(parents=True, exist_ok=True)
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.write_text("")
    (paths.caddy / "compose.yml").write_text(f"services:\n  caddy:\n    image: {REF}\n")
    floor = tmp_path / "floor.yml"
    floor.write_text(f"services:\n  caddy:\n    image: {REF}@{D1}\n")
    monkeypatch.setattr(caddy_digest, "running_as_root", lambda: True)   # the switch record is root's
    monkeypatch.setattr(caddy_digest, "_owner", lambda: None)
    caddy_digest.seed(paths, floor, datetime(2026, 12, 1, tzinfo=timezone.utc))
    _approve(paths, D2)
    caddy_digest.render(paths, probe_first=False)                         # Caddy moved D1 -> D2
    return paths


def _approve(paths, digest):
    now = datetime.now(timezone.utc)

    def change(ledger):
        entry = ledger.services["caddy"]
        return replace(ledger, services={"caddy": approve(observe(entry, digest, now), digest, "cooldown", now,
                                                          image_id=None)})
    update_ledger(paths, "caddy", change)


def _entry(paths):
    return read_ledger(paths, "caddy").services["caddy"]


def test_render_records_the_digest_caddy_leaves(box):
    doc = caddy_revert.read_history(box)
    assert [p["image"] for p in doc["previous"]] == [f"{REPO}@{D1}"] and doc["reverted"] == []
    assert caddy_revert.previous_image(box, f"{REPO}@{D2}") == f"{REPO}@{D1}"


def test_revert_goes_through_the_ledger_render_recreate_probe_and_audit(box):
    events = []
    lines = caddy_revert.revert(box, recreate=lambda p: events.append("recreate"),
                                probe=lambda p, _: events.append("probe") or [])
    assert events == ["recreate", "probe"]
    entry = _entry(box)
    assert (entry.approved.digest, entry.approved.how, entry.last_failed) == (D1, "approve", D2)
    assert f"{REPO}@{D1}" in (box.caddy / "compose.override.yml").read_text()
    assert lines[0].startswith(f"Caddy runs {REPO}@{D1} again (reverted from {REPO}@{D2}")
    assert "gate probe passed" in lines[1]
    (audit,) = [json.loads(line) for line in box.audit_log.read_text().splitlines()]
    assert audit["action"] == caddy_revert.ACTION and audit["params"]["to"] == f"{REPO}@{D1}"
    # The digest reverted from is never offered again: a second revert has nothing to go back to.
    with pytest.raises(StateError, match="no earlier approved Caddy digest"):
        caddy_revert.revert(box, recreate=lambda p: None, probe=lambda p, _: [])


def test_a_probe_that_still_fails_is_said_and_audited(box):
    lines = caddy_revert.revert(box, recreate=lambda p: None, probe=lambda p, _: ["cookie check failed."])
    assert "still fails on it: cookie check failed." in lines[1]
    (audit,) = [json.loads(line) for line in box.audit_log.read_text().splitlines()]
    assert audit["params"]["probe_passed"] is False


def _audited(box):
    (audit,) = [json.loads(line) for line in box.audit_log.read_text().splitlines()]
    return audit


@pytest.mark.parametrize("image_checked", [True, False])
def test_the_live_probe_waits_for_an_unfinished_restore(box, image_checked):
    """No gate can answer: a failure recorded for that would outlast the restore."""
    from boxmunge.identity import gate_probe, host_paths, maintenance
    host_paths.identity_root(box).mkdir(mode=0o700)
    maintenance.mark_left_stopped(box, "restore", "It stopped.", "Run it again.", realm="shop", store_schema=1)
    if image_checked:                                    # what render records before it moves Caddy
        gate_probe.record(box, f"{REPO}@{D1}", [])
    events = []
    lines = caddy_revert.revert(box, recreate=lambda p: events.append("recreate"),
                                probe=lambda *_: pytest.fail("probed"))
    assert events == ["recreate"] and _entry(box).approved.digest == D1
    assert "did not run on it: a restore of realm shop is not finished" in lines[1] and " probe." in lines[1]
    assert ("may go ahead on the check of that Caddy image alone" in lines[1]) is image_checked
    audit = _audited(box)
    assert audit["outcome"] == "succeeded" and audit["params"]["probe_passed"] is None
    assert "gate probe not run (a restore of realm shop is not finished)" in audit["message"]


@pytest.mark.parametrize("problems, passed", [([], None), (["cookie check failed."], False)])
def test_only_the_realm_that_waits_is_left_out(box, monkeypatch, problems, passed):
    from boxmunge import log
    warned = []
    monkeypatch.setattr(log, "log_warning", lambda component, message, paths: warned.append(message))
    from boxmunge.identity import gate_probe_cmd
    waiting = gate_probe_cmd.Waiting(["shop"], ["shop"], False)
    monkeypatch.setattr(gate_probe_cmd, "waiting_restores", lambda paths: waiting)
    lines = caddy_revert.revert(box, recreate=lambda p: None,
                                probe=lambda p, leave_out: problems if leave_out == ["shop"] else pytest.fail("all"))
    assert _audited(box)["params"]["probe_passed"] is passed
    assert warned == ([] if problems else [_audited(box)["message"]])
    if problems:
        assert "still fails on it: cookie check failed." in lines[1] and "Not asked: the gates of shop" in lines[1]
    else:
        assert "is not complete on it" in lines[1] and "the gates of shop were left out" in lines[1]
        assert "gate probe not complete (a restore of realm shop" in _audited(box)["message"]


def test_a_damaged_realms_file_is_said_and_audited(box):
    """Damaged once Caddy has moved: before that, the check of the image refuses the revert."""
    from boxmunge.identity import realms

    def damaged(paths):
        file = realms.realms_path(paths)
        file.parent.mkdir(mode=0o700)
        file.write_text("{")
        file.chmod(0o600)
    with pytest.raises(StateError, match=f"Caddy runs {REPO}@{D1} again, but the gate probe could not run") as no:
        caddy_revert.revert(box, recreate=damaged, probe=lambda *_: pytest.fail("probed"))
    assert "realms.json" in str(no.value) and " probe" in str(no.value)
    audit = _audited(box)
    assert audit["outcome"] == "failed" and "could not run" in audit["message"]
    assert audit["params"]["probe_passed"] is None


def test_a_render_the_gate_probe_refuses_puts_the_ledger_back(box, monkeypatch):
    def refuse(paths):
        raise StateError("Caddy failed the identity gate probe")
    monkeypatch.setattr(caddy_digest, "render", refuse)
    with pytest.raises(StateError, match="gate probe"):
        caddy_revert.revert(box, recreate=lambda p: pytest.fail("recreated"), probe=lambda p, _: [])
    entry = _entry(box)
    assert (entry.approved.digest, entry.last_failed) == (D2, None)
    assert caddy_revert.read_history(box)["reverted"] == []


def test_no_record_means_nothing_changes(box):
    caddy_revert.history_path(box).unlink()
    with pytest.raises(StateError, match="no earlier approved Caddy digest"):
        caddy_revert.revert(box, recreate=lambda p: pytest.fail("recreated"), probe=lambda p, _: [])
    assert _entry(box).approved.digest == D2


def test_a_malformed_record_is_refused(box):
    caddy_revert.history_path(box).write_text('{"previous": "x"}')
    with pytest.raises(StateError, match="not in the shape this release writes"):
        caddy_revert.previous_image(box, f"{REPO}@{D2}")


def test_the_verb_is_root_only_and_named_exactly(monkeypatch, capsys):
    monkeypatch.setattr("boxmunge.fs_walk.running_as_root", lambda: False)
    with pytest.raises(SystemExit) as exc:
        supply_chain_cmd.cmd_supply_chain(["caddy-revert"])
    assert exc.value.code == 1
    assert "sudo boxmunge-server supply-chain caddy-revert" in capsys.readouterr().err
    assert caddy_revert.COMMAND == "sudo boxmunge-server supply-chain caddy-revert"


def test_the_probe_failure_hint_names_the_revert(box, monkeypatch):
    from boxmunge.identity import gate_probe, gate_probe_cmd
    from boxmunge.identity.helper_args import HelperError
    monkeypatch.setattr(gate_probe, "running_image", lambda paths: f"{REPO}@{D2}")
    monkeypatch.setattr(gate_probe, "run_live", lambda paths, _: ["cookie check failed."])
    with pytest.raises(HelperError) as exc:
        gate_probe_cmd.run(box)
    assert caddy_revert.COMMAND in exc.value.line()
    gate_probe.record(box, f"{REPO}@{D2}", [gate_probe.Problem("cookie", "cookie check failed.")])
    monkeypatch.setattr(gate_probe, "running_image", lambda paths: f"{REPO}@{D2}")
    assert caddy_revert.COMMAND in gate_probe.deploy_blocked(box)


def test_a_recreate_that_fails_after_the_ledger_moved_is_audited_as_failed(box):
    def broken(paths):
        raise StateError("Caddy was not recreated on the reverted digest (pull failed)")
    with pytest.raises(StateError, match="not recreated"):
        caddy_revert.revert(box, recreate=broken, probe=lambda p, _: pytest.fail("probed"))
    (audit,) = [json.loads(line) for line in box.audit_log.read_text().splitlines()]
    assert audit["outcome"] == "failed" and "did not finish" in audit["message"]
    assert _entry(box).approved.digest == D1          # the ledger names the reverted digest, as the line says
