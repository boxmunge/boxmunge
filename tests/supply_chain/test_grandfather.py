# SPDX-License-Identifier: Apache-2.0
"""Grandfather at install: what a box runs becomes what it approved, with
nothing pulled, probed or restarted, and an existing entry never touched."""
from __future__ import annotations

import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge.docker_run import DockerError
from boxmunge.fileutil import project_lock
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain import grandfather as gf
from boxmunge.supply_chain.caddy_digest import seed
from boxmunge.supply_chain.grandfather import GrandfatherFailed, created_from, grandfather
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger

REPO = Path(__file__).resolve().parents[2]
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
D1, D2, D3 = ("sha256:" + c * 64 for c in "123")
ID1, ID2 = ("sha256:" + c * 64 for c in "ab")


@pytest.fixture
def box(paths: BoxPaths, fake_containers, monkeypatch) -> BoxPaths:
    shutil.copy(REPO / "caddy" / "compose.yml", paths.caddy / "compose.yml")
    (paths.projects / "myapp").mkdir()
    (paths.projects / "myapp" / "manifest.yml").write_text("project: myapp\n")
    refs: dict[str, str] = {}
    monkeypatch.setattr(gf, "created_from", lambda names: {n: refs[n] for n in names})
    paths.refs = refs  # type: ignore[attr-defined]
    fake_containers.by_project.setdefault("caddy", [])
    fake_containers.by_project.setdefault("myapp", [])
    return paths


def _run(box, fake, target, service, ref, image_id, *digests, **kw):
    c = fake.run(target, service, image_id, repo_digests=digests, **kw)
    box.refs[c.name] = ref
    return c


def test_records_running_digests_as_grandfather(box, fake_containers) -> None:
    _run(box, fake_containers, "caddy", "caddy", "caddy:2-alpine", ID1,
         f"caddy@{D1}")
    _run(box, fake_containers, "myapp", "db", "postgres:16-alpine", ID2,
         f"docker.io/library/postgres@{D2}")
    assert grandfather(box, T0) == {}
    db = read_ledger(box, "myapp").services["db"]
    assert db == Entry(ref="postgres:16-alpine", repository="docker.io/library/postgres",
                       approved=Approval(D2, "grandfather", T0), image_id=ID2,
                       seen=(Seen(D2, T0),), last_failed=None, verified=None)
    caddy = read_ledger(box, "caddy").services["caddy"]
    assert caddy.approved == Approval(D1, "grandfather", T0) and caddy.ref == "caddy:2-alpine"


def test_the_caddy_seed_then_keeps_the_grandfathered_digest(box, fake_containers) -> None:
    """The release gate: an upgraded box keeps the Caddy it runs, not the floor."""
    _run(box, fake_containers, "caddy", "caddy", "caddy:2-alpine", ID1, f"caddy@{D1}")
    grandfather(box, T0)
    seed(box, REPO / "caddy" / "floor" / "compose.yml", T0 + timedelta(minutes=1))
    assert read_ledger(box, "caddy").services["caddy"].approved == Approval(
        D1, "grandfather", T0)
    assert f"docker.io/library/caddy@{D1}" in (box.caddy / "compose.override.yml").read_text()


def test_no_repo_digest_left_unidentified(box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D1}",
         f"postgres@{D2}")  # two digests and nothing to choose: not guessed
    assert grandfather(box, T0) == {"myapp": ["db", "web"]}
    services = read_ledger(box, "myapp").services
    for service, image_id in (("web", ID1), ("db", ID2)):
        assert services[service].approved is None
        assert services[service].image_id == image_id and services[service].seen == ()


def test_second_run_changes_nothing(box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(box, fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    first = grandfather(box, T0)
    path = box.supply_chain_ledger("myapp")
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    assert grandfather(box, T0 + timedelta(hours=1)) == first == {"myapp": ["web"]}
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


def test_an_existing_entry_is_never_overwritten(box, fake_containers) -> None:
    deployed = Entry("postgres:16", "docker.io/library/postgres",
                     Approval(D3, "deploy", T0), ID1, (Seen(D3, T0),), None, None)
    update_ledger(box, "myapp", lambda _: Ledger("myapp", {"db": deployed}, {}))
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    _run(box, fake_containers, "myapp", "cache", "redis:7", ID2, f"redis@{D1}")
    grandfather(box, T0 + timedelta(days=1))
    services = read_ledger(box, "myapp").services
    assert services["db"] == deployed
    assert services["cache"].approved == Approval(D1, "grandfather", T0 + timedelta(days=1))


def test_platform_images_stopped_and_oneoff_containers_are_not_recorded(
        box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "web", "boxmunge.invalid/myapp/web", ID1)
    _run(box, fake_containers, "myapp", "patched",
         "boxmunge.invalid/myapp/patched:autofix-aaaaaaaaaaaa", ID1)
    _run(box, fake_containers, "myapp", "old", "postgres:16", ID2, f"postgres@{D2}",
         running=False)
    _run(box, fake_containers, "myapp", "migrate", "postgres:16", ID2, f"postgres@{D2}",
         oneoff=True)
    assert grandfather(box, T0) == {}
    assert not box.supply_chain_ledger("myapp").exists()


def test_a_compose_written_digest_is_recorded_as_compose(box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "db", f"postgres:16@{D3}", ID2, f"postgres@{D3}")
    grandfather(box, T0)
    db = read_ledger(box, "myapp").services["db"]
    assert db.approved == Approval(D3, "compose", T0) and db.ref == f"postgres:16@{D3}"


def test_a_caddy_created_from_a_digest_is_left_to_the_seed(box, fake_containers) -> None:
    """A fresh install's Caddy runs the floor from the override, not its tag."""
    _run(box, fake_containers, "caddy", "caddy", f"docker.io/library/caddy@{D1}", ID1,
         f"caddy@{D1}")
    assert grandfather(box, T0) == {}
    assert not box.supply_chain_ledger("caddy").exists()


def test_differing_replicas_and_compose_build_names_are_reported_not_recorded(
        box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "worker", "ghcr.io/org/w:1", ID1, f"ghcr.io/org/w@{D1}")
    _run(box, fake_containers, "myapp", "worker", "ghcr.io/org/w:1", ID2, f"ghcr.io/org/w@{D2}")
    _run(box, fake_containers, "myapp", "api", "myapp-api", ID1)
    assert grandfather(box, T0) == {"myapp": ["api", "worker"]}
    assert not box.supply_chain_ledger("myapp").exists()


def test_a_failing_target_fails_alone_and_is_named(box, fake_containers, monkeypatch) -> None:
    (box.projects / "broken").mkdir()
    (box.projects / "broken" / "manifest.yml").write_text("project: broken\n")
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    real = fake_containers.__call__

    def containers(project: str):
        if project == "broken":
            raise DockerError("docker ps failed: daemon gone")
        return real(project)
    monkeypatch.setattr("boxmunge.docker_containers.project_containers", containers)
    with pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert e.value.failures == {"broken": "docker ps failed: daemon gone"}
    assert read_ledger(box, "myapp").services["db"].approved.how == "grandfather"


def test_a_project_another_operation_holds_is_a_failure_not_a_wait(
        box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    with project_lock("myapp", box), pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert "Another operation is in progress for 'myapp'" in e.value.failures["myapp"]
    assert not box.supply_chain_ledger("myapp").exists()


def test_a_corrupt_ledger_fails_its_target(box, fake_containers) -> None:
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    path = box.supply_chain_ledger("myapp")
    path.parent.mkdir(parents=True)
    path.write_text("{}\n")
    with pytest.raises(GrandfatherFailed) as e:
        grandfather(box, T0)
    assert str(path) in e.value.failures["myapp"]
    assert path.read_text() == "{}\n"


# --- created_from: the reference each container was created from -------------

def _docker(monkeypatch, stdout: str) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(cmd, capture=False, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
    monkeypatch.setattr(gf, "docker_run", run)
    return calls


def test_created_from_reads_config_image(monkeypatch) -> None:
    calls = _docker(monkeypatch, "/myapp-db-1\tpostgres:16\n/boxmunge-caddy\tcaddy:2-alpine\n")
    assert created_from(["myapp-db-1", "boxmunge-caddy"]) == {
        "myapp-db-1": "postgres:16", "boxmunge-caddy": "caddy:2-alpine"}
    assert calls[0][:5] == ["docker", "container", "inspect", "--format",
                            "{{.Name}}\t{{.Config.Image}}"]


@pytest.mark.parametrize("stdout", ["/myapp-db-1\n", "/other\tpostgres:16\n"])
def test_created_from_refuses_output_it_cannot_use(monkeypatch, stdout) -> None:
    _docker(monkeypatch, stdout)
    with pytest.raises(DockerError):
        created_from(["myapp-db-1"])


# --- _supply-chain-grandfather --------------------------------------------------

def _cmd(monkeypatch, box, root=True):
    from boxmunge.commands import grandfather_cmd
    monkeypatch.setattr(grandfather_cmd, "running_as_root", lambda: root)
    monkeypatch.setattr(grandfather_cmd, "BoxPaths", lambda: box)
    grandfather_cmd.cmd_supply_chain_grandfather([])


def test_the_command_reports_what_stays_unidentified(box, fake_containers, monkeypatch,
                                                     capsys) -> None:
    _run(box, fake_containers, "myapp", "web", "ghcr.io/org/web:1", ID1)
    _cmd(monkeypatch, box)
    out = capsys.readouterr().out
    assert "running images were recorded as approved; nothing was frozen" in out
    assert "  myapp: web" in out and "container-update identifies them" in out


def test_the_command_fails_loudly_naming_the_target(box, fake_containers, monkeypatch,
                                                    capsys) -> None:
    _run(box, fake_containers, "myapp", "db", "postgres:16", ID2, f"postgres@{D2}")
    with project_lock("myapp", box), pytest.raises(SystemExit) as e:
        _cmd(monkeypatch, box)
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "ERROR: the running digests of myapp were not recorded" in err
    assert "sudo boxmunge-server _supply-chain-grandfather" in err


def test_the_command_is_root_only(box, monkeypatch, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _cmd(monkeypatch, box, root=False)
    assert e.value.code == 1
    assert "sudo boxmunge-server _supply-chain-grandfather" in capsys.readouterr().err
    assert not box.supply_chain_ledger("caddy").exists()
