# SPDX-License-Identifier: Apache-2.0
"""Registry identities survive the containerd to classic-store migration."""
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from boxmunge.commands import deploy_images as di
from boxmunge.commands import promote_cmd
from boxmunge import staged_release
from boxmunge.docker_containers import LocalImage
from boxmunge.docker_run import DockerError
from boxmunge.release_target import production_target
from boxmunge.state import StateError
from boxmunge.supply_chain import grandfather as gf
from boxmunge.supply_chain import release_digests as rd
from boxmunge.supply_chain.gate import Running, StepKind, plan_target
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, Seen, read_ledger, update_ledger,
)
from boxmunge.supply_chain.release_record import (
    as_running, digests_doc, history_digests, parse_digests, was_running,
)

P = "pgapp"
REPO = "docker.io/library/postgres"
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
T1 = T0 + timedelta(days=1)
# The VM's abbreviated values, expanded into valid SHA256 fixtures.
DIGEST = "sha256:0115267a" + "0" * 52 + "7e71"
CONFIG = "sha256:4ea77c70" + "0" * 56
OTHER = "sha256:" + "b" * 64


def _entry(how="compose", digest=DIGEST, ref="postgres:16"):
    return Entry(ref, REPO, Approval(digest, how, T0), DIGEST,
                 (Seen(digest, T0, T0),), None, None)


def _refreshes(paths):
    if not paths.log_file.exists():
        return []
    return [record for line in paths.log_file.read_text().splitlines()
            if "refreshed local image_id" in (record := json.loads(line))["msg"]]


def _assert_refresh(paths, old_id=DIGEST, new_id=CONFIG):
    (record,) = _refreshes(paths)
    assert record["level"] == "info"
    assert record["component"] == "supply-chain" and record["project"] == P
    assert record["detail"] == {"service": "db", "digest": DIGEST,
                                "old_image_id": old_id, "new_image_id": new_id}
    assert f"{P}/db" in record["msg"] and DIGEST in record["msg"]
    assert f"from {old_id} to {new_id}" in record["msg"]


@pytest.fixture
def project(paths):
    (paths.projects / P).mkdir()
    (paths.projects / P / "manifest.yml").write_text(f"project: {P}\n")
    return paths


@pytest.mark.parametrize("store", ["classic", "containerd"])
@pytest.mark.parametrize("how", ["compose", "deploy", "cooldown", "grandfather", "floor"])
def test_matching_digest_refreshes_only_image_id(project, paths, fake_containers, monkeypatch,
                                                store, how):
    monkeypatch.setattr("boxmunge.supply_chain.identity.store_kind", lambda: store)
    entry = _entry(how)
    update_ledger(paths, P, lambda _: Ledger(P, {"db": entry}, {}))
    fake_containers.run(P, "db", CONFIG, repo_digests=(f"postgres@{DIGEST}",),
                        created_from=entry.ref)
    result = gf.grandfather(paths, T1)
    assert result.changed == [P]
    assert result.targets[P].warnings == []
    refreshed = read_ledger(paths, P).services["db"]
    assert refreshed == replace(entry, image_id=CONFIG)
    # History captures the current ID without changing its approved digest.
    historical = rd.ReleaseDigests({"db": (REPO, DIGEST)}, {}, {"db": entry.ref},
                                  {"db": DIGEST})
    ledger = read_ledger(paths, P)
    assert as_running(historical, ledger).image_ids == {"db": CONFIG}
    running, warnings = was_running(historical, ledger)
    assert warnings == [] and running.image_ids == {"db": CONFIG}
    assert gf.grandfather(paths, T1).changed == []
    _assert_refresh(paths)  # The repeat, with the same ID, emits no second line.


def test_pgapp_identical_digest_warning_regression(project, paths, fake_containers):
    """The reported 'runs 0115267a…7e71, approves 0115267a…7e71' case."""
    entry = _entry(ref=f"postgres:16@{DIGEST}")
    update_ledger(paths, P, lambda _: Ledger(P, {"db": entry}, {}))
    fake_containers.run(P, "db", CONFIG, repo_digests=(f"postgres@{DIGEST}",),
                        created_from=entry.ref)
    result = gf.grandfather(paths, T1)
    assert result.targets[P].warnings == []
    assert read_ledger(paths, P).services["db"] == replace(entry, image_id=CONFIG)
    _assert_refresh(paths)


@pytest.mark.parametrize("running_id", [DIGEST, CONFIG])
def test_different_digest_warns_with_every_difference(project, paths, fake_containers, running_id):
    entry = _entry()
    update_ledger(paths, P, lambda _: Ledger(P, {"db": entry}, {}))
    fake_containers.run(P, "db", running_id, repo_digests=(f"postgres@{OTHER}",),
                        created_from=entry.ref)
    (warning,) = gf.grandfather(paths, T1).targets[P].warnings
    assert OTHER in warning and DIGEST in warning
    if running_id != DIGEST:
        assert f"image ID {running_id}" in warning and f"image ID {entry.image_id}" in warning
    else:
        assert "image ID" not in warning
    assert read_ledger(paths, P).services["db"] == entry
    assert _refreshes(paths) == []


def test_unknown_digest_warns_with_both_image_ids(project, paths, fake_containers):
    entry = _entry()
    update_ledger(paths, P, lambda _: Ledger(P, {"db": entry}, {}))
    fake_containers.run(P, "db", CONFIG, created_from=entry.ref)
    (warning,) = gf.grandfather(paths, T1).targets[P].warnings
    assert f"runs image ID {CONFIG}, but its ledger records image ID {DIGEST}" in warning
    assert read_ledger(paths, P).services["db"] == entry


@pytest.mark.parametrize("how", ["deploy", "compose"])
@pytest.mark.parametrize("local_id", [CONFIG, OTHER, None])
@pytest.mark.parametrize("old_id", [DIGEST, CONFIG, None])
def test_nightly_refreshes_stale_id_only_for_the_approved_local_image(
        paths, how, local_id, old_id):
    entry = replace(_entry(how), image_id=old_id)
    ledger, _ = plan_target(
        Ledger(P, {"db": entry}, {}), {"db": Running(entry.ref, CONFIG)}, now=T1,
        hours=24, held=lambda _: None, verified=lambda *a: None,
        probe=lambda _: DIGEST, pull=None, local=lambda _: local_id, paths=paths)
    expected = CONFIG if local_id == CONFIG else old_id
    assert ledger.services["db"].image_id == expected
    assert ledger.services["db"].approved == entry.approved
    if old_id is not None and expected != old_id:
        _assert_refresh(paths, old_id=old_id)
    else:  # unchanged, or a first recording: not a refresh, so no line
        assert _refreshes(paths) == []


def test_nightly_does_not_confuse_a_new_tag_digest_with_the_approved_image(paths):
    entry = _entry("deploy")
    ledger, (step,) = plan_target(
        Ledger(P, {"db": entry}, {}), {"db": Running(entry.ref, CONFIG)}, now=T1,
        hours=24, held=lambda _: None, verified=lambda *a: None,
        probe=lambda _: OTHER, pull=None, local=lambda _: OTHER, paths=paths)
    assert step.kind is StepKind.SOAKING
    assert ledger.services["db"].image_id == DIGEST
    assert _refreshes(paths) == []


@pytest.mark.parametrize("store", ["classic", "containerd"])
@pytest.mark.parametrize("tag_matches", [True, False])
def test_release_keeps_approved_digest_after_id_change(tmp_path, paths, monkeypatch,
                                                       store, tag_matches):
    monkeypatch.setattr("boxmunge.supply_chain.identity.store_kind", lambda: store)
    entry = _entry("deploy")
    local = LocalImage(CONFIG, (f"postgres@{DIGEST}",))
    tagged = local if tag_matches else LocalImage(OTHER, (f"postgres@{OTHER}",))
    monkeypatch.setattr(rd.docker_containers, "local_image", {
        entry.ref: tagged, f"{REPO}@{DIGEST}": local}.get)
    target = production_target(paths, P)
    resolved = rd.resolve_release_digests(
        target, {"db": {"image": entry.ref}}, pull=False,
        ledger=Ledger(P, {"db": entry}, {}), rerun="prod-deploy pgapp",
        probe=lambda _: pytest.fail("probed an already approved digest"), paths=paths)
    assert resolved.images == {"db": (REPO, DIGEST)}
    assert resolved.image_ids == {"db": CONFIG}
    assert resolved.notes[0].kept and not resolved.notes[0].warning
    _assert_refresh(paths)
    rd.record_release(paths, P, resolved, "deploy", T1)
    assert read_ledger(paths, P).services["db"].image_id == CONFIG


@pytest.mark.parametrize("old_id", [DIGEST, CONFIG])
@pytest.mark.parametrize("digest", [DIGEST, OTHER])
@pytest.mark.parametrize("source", ["compose", "refetch"])
def test_release_logs_only_an_id_change_under_the_same_digest(
        paths, monkeypatch, old_id, digest, source):
    entry = replace(_entry("deploy"), image_id=old_id)
    image = f"postgres:16@{digest}" if source == "compose" else entry.ref
    monkeypatch.setattr(rd.docker_containers, "local_image",
                        lambda _: LocalImage(CONFIG, (f"postgres@{digest}",)))
    resolved = rd.resolve_release_digests(
        production_target(paths, P), {"db": {"image": image}}, pull=False,
        ledger=Ledger(P, {"db": entry}, {}), rerun="prod-deploy pgapp",
        decided={"db": "candidate"} if source == "refetch" else None,
        probe=lambda ref: digest, paths=paths)
    assert resolved.image_ids == {"db": CONFIG}
    if digest == DIGEST and old_id != CONFIG:
        _assert_refresh(paths, old_id=old_id)
    else:
        assert _refreshes(paths) == []


@pytest.mark.parametrize("local", [None, LocalImage(CONFIG, (f"postgres@{OTHER}",)),
                                   LocalImage(CONFIG, ("postgres@sha256:short",)),
                                   LocalImage(CONFIG, (f"postgres@{DIGEST}",))])
@pytest.mark.parametrize("component", ["promote", "rollback"])
@pytest.mark.parametrize("old_id", [DIGEST, CONFIG])
def test_recorded_deploy_refreshes_id_or_fails_loudly(
        paths, monkeypatch, local, component, old_id):
    recorded = rd.ReleaseDigests({"db": (REPO, DIGEST)}, {}, {"db": "postgres:16"},
                                {"db": old_id})
    events = []
    monkeypatch.setattr(di, "_run", lambda *a, **kw: events.append("pull"))
    monkeypatch.setattr(di.docker_containers, "local_image", lambda _: local)
    monkeypatch.setattr(di, "resolve_release_digests",
                        lambda *a, **kw: pytest.fail("resolved recorded digests again"))

    def run():
        return di.build_and_pull(
            production_target(paths, P), {"db": {"image": "postgres:16"}}, pull=True,
            ledger=Ledger(P, {}, {}), rerun="rollback pgapp", render=lambda _: events.append("render"),
            recorded=di._recorded(paths, production_target(paths, P), component, recorded),
            paths=paths)

    if local is None or local.repo_digests != (f"postgres@{DIGEST}",):
        with pytest.raises((DockerError, ValueError)):
            run()
        assert _refreshes(paths) == []
        return
    _, refreshed = run()
    assert events == ["render", "pull"]
    assert refreshed.images == recorded.images and refreshed.image_ids == {"db": CONFIG}
    if old_id != CONFIG:
        _assert_refresh(paths, old_id=old_id)
    else:
        assert _refreshes(paths) == []
    rd.record_release(paths, P, refreshed, "deploy", T1)
    state = {"history": [{"ref": "old-release", "digests": digests_doc(refreshed)}]}
    assert history_digests(state, "old-release").image_ids == {"db": CONFIG}
    assert read_ledger(paths, P).services["db"].image_id == CONFIG


def test_release_identity_ignores_store_ids_but_records_validate_them():
    before = rd.ReleaseDigests({"db": (REPO, DIGEST)}, {}, {"db": "postgres:16"},
                              {"db": DIGEST})
    after = replace(before, image_ids={"db": CONFIG})
    assert before == after
    assert digests_doc(before) != digests_doc(after)
    assert replace(after, images={"db": (REPO, OTHER)}) != before
    doc = digests_doc(after)
    del doc["images"]["db"]["image_id"]
    with pytest.raises(ValueError, match="image_id"):
        parse_digests(doc)


def test_slot_write_still_checks_image_ids_exactly(tmp_path, monkeypatch):
    before = rd.ReleaseDigests({"db": (REPO, DIGEST)}, {}, {"db": "postgres:16"},
                              {"db": DIGEST})
    changed = replace(before, image_ids={"db": CONFIG})
    monkeypatch.setattr(staged_release, "load_slot_digests",
                        lambda _: staged_release.SlotDigests(changed, True))
    with pytest.raises(StateError, match="after it was written"):
        staged_release.write_slot_digests(tmp_path, staged_release.SlotDigests(before, True))


@pytest.mark.parametrize("digest", [DIGEST, OTHER])
def test_promote_compares_registry_identity_and_refreshes_store_metadata(
        paths, monkeypatch, capsys, digest):
    approved = rd.ReleaseDigests({"db": (REPO, DIGEST)}, {}, {"db": "postgres:16"},
                                {"db": DIGEST})
    staged = replace(approved, image_ids={"db": CONFIG}, images={"db": (REPO, digest)})
    found = SimpleNamespace(meta=SimpleNamespace(id="slot", ref="release", state="ready"),
                            resuming=False)
    monkeypatch.setattr(promote_cmd, "_eligibility", lambda *a: found)
    monkeypatch.setattr(promote_cmd, "_verify_slot",
                        lambda *a: ({}, staged_release.SlotDigests(staged, True)))
    monkeypatch.setattr(promote_cmd, "release_ready", lambda *a, **kw: True)
    deployed = []
    monkeypatch.setattr(promote_cmd, "_deploy", lambda *a: deployed.append(a[4]) or 0)
    monkeypatch.setattr(promote_cmd, "_teardown_after", lambda *a: 0)
    rc = promote_cmd.promote_locked(
        P, paths, expected={"slot": "slot", "ref": "release", "digests": digests_doc(approved)})
    if digest == DIGEST:
        assert rc == 0 and len(deployed) == 1
    else:
        assert rc == 1 and deployed == []
        assert "Approved staged release changed" in capsys.readouterr().err
