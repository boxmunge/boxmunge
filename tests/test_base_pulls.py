# SPDX-License-Identifier: Apache-2.0
"""The record of the bases boxmunge pulled, and their removal (base_pulls)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from boxmunge import base_pulls, build_local_images
from boxmunge.docker_containers import LocalImage
from boxmunge.docker_run import DockerError
from boxmunge.state import read_state, write_state

HEX = "a" * 64
DIGEST = f"sha256:{HEX}"
WRITTEN = f"node:22@{DIGEST}"
EXACT = f"docker.io/library/node@{DIGEST}"
IMAGE_ID = "sha256:" + "1" * 64
LATER = datetime.now(timezone.utc) + timedelta(days=8)


@pytest.fixture
def docker(monkeypatch):
    """A local image store holding the base, digest-named as docker pull
    leaves it, and the containers of the box."""
    box = SimpleNamespace(images={EXACT: LocalImage(IMAGE_ID, (f"node@{DIGEST}",))}, tags=[],
                          containers=[], removed=[], pulled=[], refuse=None, before_rm=None)

    def run(cmd, **_kw):
        done = SimpleNamespace(returncode=0, stdout="", stderr="")
        match cmd[1:3]:
            case ["ps", "-a"]:
                done.stdout = "".join(f"c{i}\n" for i, _ in enumerate(box.containers))
            case ["container", "inspect"]:
                done.stdout = "".join(f"{i}\t{n}\n" for i, n in box.containers)
            case ["image", "inspect"]:
                done.stdout = f"{json.dumps(box.tags)}\t1200000000\n"
            case ["image", "rm"]:
                assert len(cmd) == 4, cmd   # no --force, one exact name
                if box.refuse:
                    raise DockerError(box.refuse)
                box.removed.append(cmd[3])
                del box.images[cmd[3]]
            case ["pull", "--"]:
                box.pulled.append(cmd[3])
                box.images[base_pulls._exact(cmd[3])[0]] = LocalImage(IMAGE_ID, (f"node@{DIGEST}",))
            case _:
                raise AssertionError(cmd)
        return done

    def local_image(ref):
        return box.images.get(base_pulls._exact(ref)[0])
    for module in (base_pulls, build_local_images):
        monkeypatch.setattr(module, "run", run)
        monkeypatch.setattr(module, "local_image", local_image)
    return box


def _record(paths):
    return paths.base_pulls / f"{HEX}.json"


# --- the record -----------------------------------------------------------


def test_only_a_base_this_box_did_not_have_is_recorded(paths, docker):
    assert build_local_images._hand_over(paths, WRITTEN, False)
    assert not docker.pulled and not _record(paths).exists()
    docker.images.clear()
    assert build_local_images._hand_over(paths, WRITTEN, False)
    assert docker.pulled == [WRITTEN]
    assert read_state(_record(paths))["ref"] == EXACT


def test_a_failed_pull_is_not_recorded(paths, docker, monkeypatch):
    docker.images.clear()

    def fail(*_a, **_kw):
        raise DockerError("registry is down")
    monkeypatch.setattr(build_local_images, "run", fail)
    with pytest.raises(DockerError):
        build_local_images._hand_over(paths, WRITTEN, False)
    assert not _record(paths).exists()


def test_a_later_build_stamps_its_use(paths, docker):
    base_pulls.note_pull(paths, WRITTEN)
    old = "2026-01-01T00:00:00+00:00"
    write_state(_record(paths), {"ref": EXACT, "pulled_at": old, "used_at": old})
    build_local_images._hand_over(paths, WRITTEN, False)
    record = read_state(_record(paths))
    assert record["pulled_at"] == old and record["used_at"] > old


def test_a_record_that_cannot_be_written_never_stops_a_build(paths, docker, monkeypatch):
    warned = []
    monkeypatch.setattr(base_pulls, "log_warning", lambda _c, text, _p: warned.append(text))
    docker.images.clear()
    paths.base_pulls.parent.mkdir(parents=True, exist_ok=True)
    paths.base_pulls.write_text("a file, not a directory")
    assert build_local_images._hand_over(paths, WRITTEN, False)
    assert warned and EXACT in warned[-1]


# --- the cleanup ----------------------------------------------------------


@pytest.fixture
def pulled(paths, docker):
    base_pulls.note_pull(paths, WRITTEN)
    return docker


def test_an_unused_recorded_base_goes_by_its_digest(paths, pulled):
    assert base_pulls.remove_unused(paths) is None   # used today
    said = base_pulls.remove_unused(paths, now=LATER)
    assert pulled.removed == [EXACT] and f"{EXACT} (image size 1.2 GB; layers other images share stay)" in said
    assert not _record(paths).exists()


def test_an_image_without_a_record_is_never_touched(paths, docker):
    assert base_pulls.remove_unused(paths, now=LATER) is None
    paths.base_pulls.mkdir(parents=True)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert docker.removed == []


@pytest.mark.parametrize("where", [
    "state/deploy/shop.json", "state/supply-chain/ledger/shop.json",
    "state/supply-chain/inflight/shop.json", "state/autofix/shop.json",
    "state/autofix/shop.journal", "state/autofix/queue/shop.json", "state/image_pins/shop.json",
    "state/container-updates/shop.json", "state/plugin-runtime-bases.json",
    "projects/shop/.releases/staged/image-digests.json", "projects/shop/compose.yml",
    "projects/shop/.releases/staged/compose.boxmunge-staging.yml",
    "projects/shop/Dockerfile", "config/plugins.yml", "caddy/compose.override.yml",
    "upgrade-root/plugin-swap.json"])
def test_a_base_something_names_stays(paths, pulled, where):
    path = paths.root / where
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"history": [{"digest": DIGEST}]}))
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == [] and _record(paths).exists()


@pytest.mark.parametrize("make", [
    lambda p: p.write_text("{"), lambda p: p.symlink_to("/etc/hosts"),
    lambda p: p.write_bytes(b"\xff\xfe")])
def test_a_source_that_cannot_be_read_stops_the_cleanup(paths, pulled, make):
    paths.deploy_state.mkdir(parents=True, exist_ok=True)
    make(paths.deploy_state / "shop.json")
    with pytest.raises((OSError, ValueError)):
        base_pulls.remove_unused(paths, now=LATER)
    assert pulled.removed == []


@pytest.mark.parametrize("container", [(IMAGE_ID, "shop/web"), ("sha256:other", WRITTEN)])
def test_a_base_any_container_uses_stays(paths, pulled, container):
    pulled.containers.append(container)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == [] and _record(paths).exists()


@pytest.mark.parametrize("tags, digests", [
    (["node:22"], (f"node@{DIGEST}",)),
    ([], (f"node@{DIGEST}", f"ghcr.io/me/node@{DIGEST}"))])
def test_a_base_somebody_else_named_is_left_for_good(paths, pulled, tags, digests):
    pulled.tags = tags
    pulled.images[EXACT] = LocalImage(IMAGE_ID, digests)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == [] and not _record(paths).exists()


def test_a_base_a_build_takes_meanwhile_stays(paths, pulled, monkeypatch):
    real = base_pulls._tags_and_size

    def and_a_build_starts(ref):
        write_state(_record(paths), {"ref": EXACT, "used_at": LATER.isoformat()})
        return real(ref)
    monkeypatch.setattr(base_pulls, "_tags_and_size", and_a_build_starts)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == []


def test_a_base_a_release_names_meanwhile_stays(paths, pulled, monkeypatch):
    real = base_pulls._tags_and_size

    def and_a_source_names_it(ref):
        pin = paths.deploy_state / "shop.json"
        pin.parent.mkdir(parents=True, exist_ok=True)
        pin.write_text(json.dumps({"digest": DIGEST}))
        return real(ref)
    monkeypatch.setattr(base_pulls, "_tags_and_size", and_a_source_names_it)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == [] and _record(paths).exists()


def test_a_source_unreadable_at_the_last_check_stops_that_removal(paths, pulled, monkeypatch):
    real = base_pulls._tags_and_size

    def and_a_source_breaks(ref):
        pin = paths.deploy_state / "shop.json"
        pin.parent.mkdir(parents=True, exist_ok=True)
        pin.write_text("{")
        return real(ref)
    monkeypatch.setattr(base_pulls, "_tags_and_size", and_a_source_breaks)
    with pytest.raises(DockerError, match="not JSON"):
        base_pulls.remove_unused(paths, now=LATER)
    assert pulled.removed == [] and _record(paths).exists()


@pytest.mark.parametrize("where, stays", [
    ("projects/shop/app/Dockerfile", True), ("projects/shop/a/b/svc/Dockerfile.prod", True),
    ("projects/shop/node_modules/x/Dockerfile", False), ("projects/shop/a/b/c/d/e/Dockerfile", False)])
def test_a_dockerfile_below_the_project_root_is_read_within_bounds(paths, pulled, where, stays):
    path = paths.root / where
    path.parent.mkdir(parents=True)
    path.write_text(f"FROM node@{DIGEST}\n")
    said = base_pulls.remove_unused(paths, now=LATER)
    assert (said is None) == stays and (pulled.removed == []) == stays


def test_the_walk_never_follows_a_link_out_of_a_project(paths, pulled, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Dockerfile").write_text(f"FROM node@{DIGEST}\n")
    (paths.root / "projects/shop").mkdir(parents=True)
    (paths.root / "projects/shop/app").symlink_to(outside)
    assert base_pulls.remove_unused(paths, now=LATER) is not None   # not seen, so removed


def test_a_record_a_promote_moves_is_found_where_it_lands(paths, pulled, monkeypatch):
    slot = paths.root / "projects/shop/.releases/s/image-digests.json"
    early = paths.root / "projects/shop/.releases/a/other.json"
    for f in (slot, early):
        f.parent.mkdir(parents=True)
    slot.write_text(json.dumps({"digest": DIGEST}))
    early.write_text("{}")
    real = base_pulls.read_text_nofollow_or_none

    def promote_after_the_first_read(path):
        text = real(path)
        if path == early:   # the slot is listed, not yet read
            (paths.deploy_state).mkdir(parents=True, exist_ok=True)
            slot.rename(paths.deploy_state / "shop.json")
        return text
    monkeypatch.setattr(base_pulls, "read_text_nofollow_or_none", promote_after_the_first_read)
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert pulled.removed == [] and _record(paths).exists()


def test_docker_refusing_is_reported_and_kept_for_the_next_night(paths, pulled):
    pulled.refuse = "conflict: container abc is using it"
    with pytest.raises(DockerError, match="conflict"):
        base_pulls.remove_unused(paths, now=LATER)
    assert _record(paths).exists()


@pytest.mark.parametrize("record", [
    {"ref": f"docker.io/library/node@sha256:{'b' * 64}", "used_at": "2026-01-01T00:00:00+00:00"},
    {"ref": "--force", "used_at": "2026-01-01T00:00:00+00:00"},
    {"ref": EXACT, "used_at": "2026-01-01"}, {"ref": EXACT}, {"ref": 3}])
def test_a_record_out_of_shape_removes_nothing(paths, docker, record):
    write_state(_record(paths), record)
    with pytest.raises(DockerError, match="not a pulled base's record"):
        base_pulls.remove_unused(paths, now=LATER)
    assert docker.removed == []


def test_a_base_already_gone_drops_its_record(paths, pulled):
    pulled.images.clear()
    assert base_pulls.remove_unused(paths, now=LATER) is None
    assert not _record(paths).exists()
