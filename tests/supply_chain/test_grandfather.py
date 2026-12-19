# SPDX-License-Identifier: Apache-2.0
"""Grandfather at install: what a box runs becomes what it approved, with
nothing pulled, probed or restarted. Existing approvals are preserved,
and their local image IDs follow the store when the digests match."""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import docker_containers
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import project_lock
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain import grandfather as gf
from boxmunge.supply_chain import identity
from boxmunge.supply_chain.caddy_digest import seed
from boxmunge.supply_chain.grandfather import (
    BUILD_NAME, REPLICAS, UNPARSABLE, GrandfatherFailed, grandfather,
)
from boxmunge.supply_chain.registry_probe import ProbeError
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger

REPO = Path(__file__).resolve().parents[2]
FLOOR = REPO / "caddy" / "floor" / "compose.yml"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
T1 = T0 + timedelta(days=1)
D1, D2, D3 = ("sha256:" + c * 64 for c in "123")
ID1, ID2 = ("sha256:" + c * 64 for c in "ab")
# Bound at import: conftest's fake_containers replaces the module attribute.
_PROJECT_CONTAINERS = docker_containers.project_containers
# Bound at import, uncached: conftest stands a classic store in for it.
_STORE_KIND = identity.store_kind.__wrapped__


@pytest.fixture
def box(paths: BoxPaths, fake_containers) -> BoxPaths:
    shutil.copy(REPO / "caddy" / "compose.yml", paths.caddy / "compose.yml")
    (paths.projects / "myapp").mkdir()
    (paths.projects / "myapp" / "manifest.yml").write_text("project: myapp\n")
    fake_containers.by_project.setdefault("caddy", [])
    fake_containers.by_project.setdefault("myapp", [])
    return paths


@pytest.fixture
def containerd(monkeypatch) -> None:
    monkeypatch.setattr(identity, "store_kind", lambda: "containerd")


def _run(fake, target, service, ref, image_id, *digests, **kw):
    return fake.run(target, service, image_id, repo_digests=digests, created_from=ref, **kw)


def _caddy(fake, digest=D1, image_id=ID1):
    fake.by_project["caddy"] = []
    _run(fake, "caddy", "caddy", "caddy:2-alpine", image_id, f"caddy@{digest}")


def test_records_running_digests_as_grandfather(box, fake_containers) -> None:
    _caddy(fake_containers)
    _run(fake_containers, "myapp", "db", "postgres:16-alpine", ID2,
         f"docker.io/library/postgres@{D2}")
    result = grandfather(box, T0)
    assert result.changed == ["caddy", "myapp"] and result.unidentified == {}
    db = read_ledger(box, "myapp").services["db"]
    assert db == Entry(ref="postgres:16-alpine", repository="docker.io/library/postgres",
                       approved=Approval(D2, "grandfather", T0), image_id=ID2,
                       seen=(Seen(D2, T0, T0),), last_failed=None, verified=None)
    caddy = read_ledger(box, "caddy").services["caddy"]
    assert caddy.approved == Approval(D1, "grandfather", T0) and caddy.ref == "caddy:2-alpine"


def test_the_caddy_seed_then_keeps_the_grandfathered_digest(box, fake_containers) -> None:
    """The release gate: an upgraded box keeps the Caddy it runs, not the floor."""
    _caddy(fake_containers)
    grandfather(box, T0)
    seed(box, FLOOR, T0 + timedelta(minutes=1))
    assert read_ledger(box, "caddy").services["caddy"].approved == Approval(
        D1, "grandfather", T0)
    assert f"docker.io/library/caddy@{D1}" in (box.caddy / "compose.override.yml").read_text()


def test_rollback_then_retry_keeps_the_digest_caddy_runs(box, fake_containers) -> None:
    """Upgraded (grandfathered D1), rolled back to a release whose nightly
    moved Caddy to D2, upgraded again: the grandfathered entry follows what
    runs, and the seed keeps it."""
    _caddy(fake_containers)
    grandfather(box, T0)
    seed(box, FLOOR, T0)
    _caddy(fake_containers, digest=D2, image_id=ID2)
    assert grandfather(box, T1).changed == ["caddy"]
    seed(box, FLOOR, T1)
    entry = read_ledger(box, "caddy").services["caddy"]
    assert entry.approved == Approval(D2, "grandfather", T1) and entry.image_id == ID2
    assert [s.digest for s in entry.seen] == [D1, D2]
    assert f"docker.io/library/caddy@{D2}" in (box.caddy / "compose.override.yml").read_text()


def test_no_repo_digest_left_unidentified(box, fake_containers) -> None:
    _run(fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D1}",
         f"postgres@{D2}")  # two digests and nothing to choose: not guessed
    assert grandfather(box, T0).unidentified == {"myapp": ["db", "web"]}
    services = read_ledger(box, "myapp").services
    for service, image_id in (("web", ID1), ("db", ID2)):
        assert services[service].approved is None
        assert services[service].image_id == image_id and services[service].seen == ()


def test_containerd_repo_digests_are_not_identification(box, fake_containers,
                                                         containerd, monkeypatch) -> None:
    """On the containerd store a built or loaded image carries a local index
    digest under its registry name: only the nightly's probe can tell."""
    _caddy(fake_containers)
    monkeypatch.setattr(gf, "probe_digest", _probe_fails)
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(fake_containers, "myapp", "pinned", f"redis:7@{D3}", ID1, f"redis@{D3}")
    result = grandfather(box, T0)
    assert result.unidentified == {"caddy": ["caddy"], "myapp": ["db"]}
    services = read_ledger(box, "myapp").services
    assert services["db"].approved is None and services["db"].image_id == ID2
    assert services["pinned"].approved == Approval(D3, "compose", T0)
    assert read_ledger(box, "caddy").services["caddy"].approved is None


def _probe_fails(ref: str) -> str:
    raise ProbeError(f"registry probe of {ref} failed (exit 1): toomanyrequests")


def test_containerd_caddy_confirmed_by_docker_hub_is_kept(box, fake_containers, containerd,
                                                          monkeypatch) -> None:
    """The one network read at install: Caddy's, so the gate holds there too."""
    probed: list[str] = []
    monkeypatch.setattr(gf, "probe_digest", lambda ref: probed.append(ref) or D1)
    _caddy(fake_containers)
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    result = grandfather(box, T0)
    assert probed == [f"docker.io/library/caddy@{D1}"]  # the project's db is not probed
    assert result.unconfirmed == {} and result.unidentified == {"myapp": ["db"]}
    seed(box, FLOOR, T0)
    assert read_ledger(box, "caddy").services["caddy"].approved == Approval(
        D1, "grandfather", T0)
    assert grandfather(box, T1).changed == [] and len(probed) == 1  # same image: no probe


def test_caddy_is_probed_before_the_ledger_lock_and_set_only_if_unchanged(
        box, fake_containers, containerd, monkeypatch) -> None:
    """The probe is network: it runs before the ledger lock. An entry that
    changed meanwhile (a seed, a nightly) is left as it is."""
    from boxmunge.supply_chain import locks
    held: list[bool] = []

    def probe(ref: str) -> str:
        held.append(box.supply_chain_ledger_lock("caddy") in locks._held.__dict__.get(
            "paths", set()))
        # Another writer approves Caddy while the probe runs (it could not,
        # were the lock held: update_ledger would raise RuntimeError).
        floor = Entry("caddy:2-alpine", "docker.io/library/caddy",
                      Approval(D3, "floor", T0), None, (Seen(D3, T0, T0),), None, None)
        update_ledger(box, "caddy", lambda _: Ledger("caddy", {"caddy": floor}, {}))
        return D1

    monkeypatch.setattr(gf, "probe_digest", probe)
    _caddy(fake_containers)
    result = grandfather(box, T0)
    assert held == [False]
    assert read_ledger(box, "caddy").services["caddy"].approved.how == "floor"
    assert result.targets["caddy"].warnings == [
        "caddy/caddy: its ledger entry changed while grandfathering ran; left as it is"]


@pytest.mark.parametrize("probe", ["fails", "other"])
def test_containerd_caddy_unconfirmed_goes_to_the_floor(box, fake_containers, containerd,
                                                        monkeypatch, probe) -> None:
    monkeypatch.setattr(gf, "probe_digest",
                        _probe_fails if probe == "fails" else lambda ref: D2)
    _caddy(fake_containers)
    result = grandfather(box, T0)
    (why,) = result.unconfirmed["caddy"].values()
    assert ("toomanyrequests" if probe == "fails" else f"serves {D2}") in why
    assert result.unidentified == {"caddy": ["caddy"]}
    seed(box, FLOOR, T0)
    assert read_ledger(box, "caddy").services["caddy"].approved.how == "floor"


def test_second_run_changes_nothing(box, fake_containers) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    grandfather(box, T0)
    path = box.supply_chain_ledger("myapp")
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    again = grandfather(box, T1)
    assert again.changed == [] and again.unidentified == {"myapp": ["web"]}
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


def test_an_entry_grandfathering_did_not_write_is_never_touched(box, fake_containers) -> None:
    deployed = Entry("postgres:16", "docker.io/library/postgres",
                     Approval(D3, "deploy", T0), ID1, (Seen(D3, T0, T0),), None, None)
    update_ledger(box, "myapp", lambda _: Ledger("myapp", {"db": deployed}, {}))
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(fake_containers, "myapp", "cache", "redis:7", ID2, f"redis@{D1}")
    result = grandfather(box, T1)
    services = read_ledger(box, "myapp").services
    assert services["db"] == deployed
    assert services["cache"].approved == Approval(D1, "grandfather", T1)
    (warning,) = result.targets["myapp"].warnings
    assert warning.startswith(f"myapp/db runs {D2} (image ID {ID2}), but its ledger approves "
                              f"{D3} (image ID {ID1}) (how=deploy)")
    assert warning.endswith("left as it is: the next start runs the approved digest")


def test_a_disagreeing_plugin_entry_says_the_plugin_keeps_its_release(box, fake_containers,
                                                                      monkeypatch) -> None:
    """A plugin's compose.yml pins its release (heal and a reboot keep it),
    so the next start does not run the ledger's digest."""
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"myapp": object()})
    deployed = Entry("ghcr.io/x/dash@" + D3, "ghcr.io/x/dash",
                     Approval(D3, "compose", T0), ID1, (Seen(D3, T0, T0),), None, None)
    update_ledger(box, "myapp", lambda _: Ledger("myapp", {"web": deployed}, {}))
    _run(fake_containers, "myapp", "web", "ghcr.io/x/dash:1", ID2, f"ghcr.io/x/dash@{D2}")
    (warning,) = grandfather(box, T1).targets["myapp"].warnings
    assert "next start runs the approved digest" not in warning
    assert warning.endswith("left as it is: the plugin keeps running its pinned release, and "
                            "tonight's container-update brings its approval to that release")


def test_platform_stopped_and_oneoff_containers_take_no_lock(box, fake_containers) -> None:
    _run(fake_containers, "myapp", "web", "boxmunge.invalid/myapp/web", ID1)
    _run(fake_containers, "myapp", "patched",
         "boxmunge.invalid/myapp/patched:autofix-aaaaaaaaaaaa", ID1)
    _run(fake_containers, "myapp", "old", "postgres:16", ID2, f"postgres@{D2}", running=False)
    _run(fake_containers, "myapp", "migrate", "postgres:16", ID2, f"postgres@{D2}",
         oneoff=True)
    result = grandfather(box, T0)
    assert result.changed == [] and result.targets["myapp"].skipped == {}
    assert not box.supply_chain_ledger("myapp").exists()
    assert not box.supply_chain_ledger_lock("myapp").exists()


def test_a_docker_paused_container_is_recorded_as_running(box, monkeypatch) -> None:
    """`docker pause` freezes the processes; the container still runs its
    image (State.Running), so it is grandfathered like any other. Through
    the real container discovery, Docker answering as for a paused one."""
    doc = {"Name": "/myapp-db-1", "Image": ID2,
           "Config": {"Image": "postgres:16", "Labels": {
               "com.docker.compose.project": "myapp", "com.docker.compose.service": "db",
               "com.docker.compose.oneoff": "False", "com.docker.compose.config-hash": "abc",
               "com.docker.compose.container-number": "1",
               "com.docker.compose.project.working_dir": str(box.project_dir("myapp"))}},
           "State": {"Running": True, "Paused": True, "Status": "paused", "ExitCode": 0},
           "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}}

    def run(cmd, capture=False, check=True, **kw):
        if cmd[:2] == ["docker", "ps"]:
            out = "myapp-db-1" if "label=com.docker.compose.project=myapp" in cmd else ""
        elif cmd[:3] == ["docker", "container", "inspect"]:
            out = json.dumps([doc])
        else:
            out = json.dumps([{"Id": ID2, "RepoDigests": [f"postgres@{D2}"]}])
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
    monkeypatch.setattr(docker_containers, "project_containers", _PROJECT_CONTAINERS)
    monkeypatch.setattr(docker_containers, "_run", run)
    grandfather(box, T0)
    assert read_ledger(box, "myapp").services["db"].approved == Approval(D2, "grandfather", T0)


def test_a_caddy_created_from_a_digest_is_left_to_the_seed(box, fake_containers) -> None:
    """A fresh install's Caddy runs the floor from the override, not its tag."""
    _run(fake_containers, "caddy", "caddy", f"docker.io/library/caddy@{D1}", ID1,
         f"caddy@{D1}")
    assert grandfather(box, T0).changed == []
    assert not box.supply_chain_ledger("caddy").exists()


def test_each_service_not_recorded_names_its_own_reason(box, fake_containers) -> None:
    _run(fake_containers, "myapp", "worker", "ghcr.io/org/w:1", ID1, f"ghcr.io/org/w@{D1}")
    _run(fake_containers, "myapp", "worker", "ghcr.io/org/w:1", ID2, f"ghcr.io/org/w@{D2}")
    _run(fake_containers, "myapp", "api", "myapp-api", ID1)
    _run(fake_containers, "myapp", "odd", "Not/A:Valid:Ref", ID1)
    result = grandfather(box, T0)
    assert result.targets["myapp"].skipped == {
        "worker": REPLICAS, "api": BUILD_NAME, "odd": UNPARSABLE}
    assert not box.supply_chain_ledger("myapp").exists()


def test_a_container_with_no_reference_is_a_failure(box, fake_containers) -> None:
    fake_containers.run("myapp", "db", ID1)
    with pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert "did not say which image reference" in e.value.failures["myapp"]


def test_a_failing_target_fails_alone_and_is_named(box, fake_containers, monkeypatch) -> None:
    (box.projects / "broken").mkdir()
    (box.projects / "broken" / "manifest.yml").write_text("project: broken\n")
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    real = fake_containers.__call__

    def containers(project: str):
        if project == "broken":
            raise DockerError("docker ps failed: daemon gone")
        return real(project)
    monkeypatch.setattr("boxmunge.docker_containers.project_containers", containers)
    with pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert e.value.failures == {"broken": "docker ps failed: daemon gone"}
    assert e.value.result.changed == ["myapp"]
    assert read_ledger(box, "myapp").services["db"].approved.how == "grandfather"


@pytest.fixture
def quick_wait(monkeypatch) -> None:
    from boxmunge import fileutil, upgrade_exclusions
    monkeypatch.setattr(upgrade_exclusions, "BUSY_WAIT_SECONDS", 0.3)
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.02)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 4242: boxmunge backup")


def test_a_project_busy_only_briefly_is_waited_for_and_recorded(
        box, fake_containers, quick_wait) -> None:
    import threading
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with project_lock("myapp", box):
            held.set()
            release.wait(5)
    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    threading.Timer(0.1, release.set).start()
    try:
        result = grandfather(box, T0)
    finally:
        release.set()
        t.join()
    assert result.busy == {} and result.changed == ["myapp"]
    assert read_ledger(box, "myapp").services["db"].approved.how == "grandfather"


def test_a_project_still_busy_after_the_wait_is_reported_not_failed(
        box, fake_containers, quick_wait) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _caddy(fake_containers)
    with project_lock("myapp", box):
        result = grandfather(box, T0)
    assert list(result.busy) == ["myapp"]
    assert "'myapp' stayed locked" in result.busy["myapp"]
    assert result.changed == ["caddy"]
    assert not box.supply_chain_ledger("myapp").exists()


def test_a_corrupt_ledger_fails_its_target(box, fake_containers) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    path = box.supply_chain_ledger("myapp")
    path.parent.mkdir(parents=True)
    path.write_text("{}\n")
    with pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert str(path) in e.value.failures["myapp"]
    assert path.read_text() == "{}\n"


# --- identity.store_kind ---------------------------------------------------------

def _info(monkeypatch, stdout: str | None, *, fail: bool = False) -> None:
    def run(cmd, capture=False, **kw):
        assert cmd[:2] == ["docker", "info"]
        if fail:
            raise DockerError("docker info failed: Cannot connect to the Docker daemon")
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
    monkeypatch.setattr(identity.docker_run, "run", run)


@pytest.mark.parametrize(("status", "kind"), [
    ([["Backing Filesystem", "extfs"], ["Supports d_type", "true"]], "classic"),
    ([], "classic"),
    (None, "classic"),  # a graph driver may report none
    ([["driver-type", "io.containerd.snapshotter.v1"]], "containerd"),
])
def test_store_kind_reads_docker_info(monkeypatch, status, kind) -> None:
    _info(monkeypatch, json.dumps({"Driver": "overlayfs", "DriverStatus": status}) + "\n")
    assert _STORE_KIND() == kind


@pytest.mark.parametrize("out", ["not json", "[]", '{"DriverStatus": [["one"]]}'])
def test_store_kind_refuses_an_answer_it_cannot_read(monkeypatch, out) -> None:
    _info(monkeypatch, out)
    with pytest.raises(DockerError, match="storage driver's type"):
        _STORE_KIND()


def test_store_kind_fails_when_docker_cannot_be_asked(monkeypatch) -> None:
    _info(monkeypatch, None, fail=True)
    with pytest.raises(DockerError, match="Cannot connect"):
        _STORE_KIND()


# --- _supply-chain-grandfather --------------------------------------------------

def _cmd(monkeypatch, box, *args, root=True, rendered=None, refusal=None):
    from boxmunge.commands import grandfather_cmd as cmd
    monkeypatch.setattr(cmd, "running_as_root", lambda: root)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: box)
    monkeypatch.setattr(cmd, "compose_refusal", lambda p, n, m: refusal)
    monkeypatch.setattr(cmd, "override_refusal", lambda p, n: None)
    monkeypatch.setattr(cmd, "prepare_compose_override",
                        lambda p, m, component: rendered.append((m["project"], component)))
    with pytest.raises(SystemExit) as e:
        cmd.cmd_supply_chain_grandfather(list(args))
    return e.value.code


def test_the_command_renders_what_it_changed_and_reports(box, fake_containers, monkeypatch,
                                                         capsys) -> None:
    _caddy(fake_containers)
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    _run(fake_containers, "myapp", "api", "myapp-api", ID1)
    rendered: list = []
    assert _cmd(monkeypatch, box, rendered=rendered) == 0
    out = capsys.readouterr().out
    assert "running images were recorded as approved; nothing was frozen" in out
    assert f"  myapp/api: not recorded, {BUILD_NAME}; redeploy to identify" in out
    assert "  myapp: web" in out and "tonight's update records them" in out
    assert rendered == [("myapp", "supply-chain")]
    assert f"docker.io/library/caddy@{D1}" in (box.caddy / "compose.override.yml").read_text()


def test_the_command_skips_a_project_the_upgrade_would_refuse(box, fake_containers,
                                                              monkeypatch, capsys) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    rendered: list = []
    assert _cmd(monkeypatch, box, rendered=rendered, refusal="compose.yml is refused") == 0
    assert rendered == []
    out = capsys.readouterr().out
    assert "myapp: not rendered again (compose.yml is refused); redeploy to identify" in out


def test_no_render_records_and_renders_nothing(box, fake_containers, monkeypatch) -> None:
    _caddy(fake_containers)
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    rendered: list = []
    assert _cmd(monkeypatch, box, "--no-render", rendered=rendered) == 0
    assert rendered == [] and not (box.caddy / "compose.override.yml").exists()
    assert read_ledger(box, "myapp").services["db"].approved.how == "grandfather"


def test_a_busy_project_warns_and_exits_4_without_an_error(
        box, fake_containers, quick_wait, monkeypatch, capsys) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    with project_lock("myapp", box):
        assert _cmd(monkeypatch, box, rendered=[]) == 4
    err = capsys.readouterr().err
    assert "ERROR" not in err
    assert "WARNING: myapp was busy" in err
    assert "keeps running on its image tags" in err
    assert "nothing is quarantined or blocked" in err
    assert "container updates are disabled" in err and "--redeploy" in err


def test_a_genuine_failure_is_still_an_error_and_wins_over_busy(
        box, fake_containers, quick_wait, monkeypatch, capsys) -> None:
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    (box.projects / "other").mkdir()
    (box.projects / "other" / "manifest.yml").write_text("project: other\n")
    fake_containers.by_project["other"] = []
    box.supply_chain_ledger("other").parent.mkdir(parents=True, exist_ok=True)
    box.supply_chain_ledger("other").write_text("{not json")
    _run(fake_containers, "other", "db", "postgres:16", ID2, f"postgres@{D2}")
    with project_lock("myapp", box):
        assert _cmd(monkeypatch, box, rendered=[]) == 1
    err = capsys.readouterr().err
    assert "ERROR: boxmunge could not record the running images of other" in err
    assert "WARNING: myapp was busy" in err


def test_the_command_is_root_only(box, monkeypatch, capsys) -> None:
    assert _cmd(monkeypatch, box, root=False, rendered=[]) == 1
    assert "sudo boxmunge-server _supply-chain-grandfather" in capsys.readouterr().err
    assert not box.supply_chain_ledger("caddy").exists()


def test_an_unconfirmed_caddy_exits_3_with_a_warning(box, fake_containers, containerd,
                                                     monkeypatch, capsys) -> None:
    monkeypatch.setattr(gf, "probe_digest", _probe_fails)
    _caddy(fake_containers)
    assert _cmd(monkeypatch, box, "--no-render", rendered=[]) == 3
    err = capsys.readouterr().err
    assert "WARNING: caddy/caddy: its running digest was not confirmed" in err
    assert "the Caddy seed approves the release floor" in err


def test_a_failed_render_names_the_redeploy(box, fake_containers, monkeypatch, capsys) -> None:
    from boxmunge.commands import grandfather_cmd as cmd
    from boxmunge.state import StateError
    _run(fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")

    def fail(p, m, component):
        raise StateError("compose.boxmunge.yml is a link")
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: box)
    monkeypatch.setattr(cmd, "compose_refusal", lambda p, n, m: None)
    monkeypatch.setattr(cmd, "override_refusal", lambda p, n: None)
    monkeypatch.setattr(cmd, "prepare_compose_override", fail)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_supply_chain_grandfather([])
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "myapp: its overlay was not rendered again" in err
    assert "then run: prod-deploy myapp --redeploy" in err
