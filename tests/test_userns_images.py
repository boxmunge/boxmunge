"""One tar per image; resumable; every tag must resolve after the load."""
from __future__ import annotations

import pytest

from boxmunge.userns import images as im
from boxmunge.userns.inventory import ImageEntry
from boxmunge.userns.journal import FORWARD, Journal

S = 1048576
IMAGES = [ImageEntry("sha256:" + "a" * 64, ["postgres:16", "postgres:latest"], 10, True),
          ImageEntry("sha256:" + "b" * 64, [], 5, True)]


def test_save_one_tar_per_tagged_image_and_resume(tmp_path, monkeypatch) -> None:
    calls = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd)
        if cmd[:2] == ["docker", "save"]:
            open(cmd[3], "w").write("tar")
    monkeypatch.setattr(im, "_run", run)
    j = Journal(FORWARD, "started", S)
    saves = []
    im.save_all(IMAGES, j, tmp_path / "base" / "img", lambda: saves.append(dict(j.items)))
    assert [c[4:] for c in calls] == [["postgres:16", "postgres:latest"]]  # one save, both tags
    assert im.tar_path(tmp_path / "base" / "img", IMAGES[0].id).read_text() == "tar"
    assert not list((tmp_path / "base" / "img").glob("*.partial"))
    assert saves == [{f"image:{IMAGES[0].id}": "saved"}]
    assert oct((tmp_path / "base").stat().st_mode & 0o777) == "0o700"
    im.save_all(IMAGES, j, tmp_path / "base" / "img", lambda: None)
    assert len(calls) == 1  # journalled: not saved again


def test_a_partial_tar_from_a_crash_is_written_again(tmp_path, monkeypatch) -> None:
    def run(cmd, capture=False, timeout=None):
        open(cmd[3], "w").write("whole")
    monkeypatch.setattr(im, "_run", run)
    directory = tmp_path / "b" / "img"
    im.ensure_dir(directory)
    im.tar_path(directory, IMAGES[0].id).with_suffix(".partial").write_text("half")
    im.save_all(IMAGES, Journal(FORWARD, "started", S), directory, lambda: None)
    assert im.tar_path(directory, IMAGES[0].id).read_text() == "whole"


def test_load_maps_old_to_new_and_needs_every_tag(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda cmd, capture=False, timeout=None:
                        type("R", (), {"stdout": ""})())
    monkeypatch.setattr(im, "image_id", lambda tag: "sha256:new")
    saved = {f"image:{IMAGES[0].id}": "saved"}
    j = Journal(FORWARD, "switched", S, items=dict(saved))
    im.load_all(IMAGES, j, tmp_path, lambda: None)
    assert j.image_map == {IMAGES[0].id: "sha256:new"}
    monkeypatch.setattr(im, "image_id", lambda tag: f"sha256:{tag}")
    with pytest.raises(im.ImageError, match="name different images"):
        im.load_all(IMAGES, Journal(FORWARD, "switched", S, items=dict(saved)), tmp_path,
                    lambda: None)


def test_an_image_never_saved_is_not_loaded(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda *a, **kw: pytest.fail("loaded"))
    with pytest.raises(im.ImageError, match="never saved"):
        im.load_all(IMAGES, Journal(FORWARD, "switched", S), tmp_path, lambda: None)


def test_a_shared_tar_directory_is_refused(tmp_path) -> None:
    (tmp_path / "b").mkdir(mode=0o755)
    with pytest.raises(im.ImageError, match="mode 0700"):
        im.ensure_dir(tmp_path / "b" / "img")


DIGEST_ONLY = ImageEntry("sha256:" + "c" * 64, [], 7, True,
                         refs=["busybox:1.36@sha256:" + "d" * 64])


def test_a_digest_only_image_is_saved_by_id_and_pulled_by_its_digest(tmp_path, monkeypatch) -> None:
    calls = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd[:3])
        if cmd[:2] == ["docker", "save"]:
            open(cmd[3], "w").write("tar")
        out = "Loaded image ID: sha256:new\n" if cmd[:2] == ["docker", "load"] else ""
        return type("R", (), {"stdout": out})()
    monkeypatch.setattr(im, "_run", run)
    pulled = set()
    monkeypatch.setattr(im, "_resolves", lambda ref: ref in pulled)
    j = Journal(FORWARD, "started", S)
    im.save_all([DIGEST_ONLY], j, tmp_path / "b" / "img", lambda: None)
    assert calls == [["docker", "save", "-o"]]

    def pull(cmd, capture=False, timeout=None):
        r = run(cmd)
        if cmd[:2] == ["docker", "pull"]:
            pulled.add(cmd[3])
        return r
    monkeypatch.setattr(im, "_run", pull)
    im.load_all([DIGEST_ONLY], j, tmp_path / "b" / "img", lambda: None)
    assert j.image_map == {DIGEST_ONLY.id: "sha256:new"}
    assert j.items[f"image-ref:{DIGEST_ONLY.refs[0]}"] == "pulled"
    calls.clear()
    im.load_all([DIGEST_ONLY], j, tmp_path / "b" / "img", lambda: None)
    assert calls == []  # loaded and pulled: nothing again


def test_a_failed_digest_pull_says_what_to_do(tmp_path, monkeypatch) -> None:
    def run(cmd, capture=False, timeout=None):
        if cmd[:2] == ["docker", "pull"]:
            raise im.DockerError("registry unreachable")
        return type("R", (), {"stdout": "Loaded image ID: sha256:new\n"})()
    monkeypatch.setattr(im, "_run", run)
    monkeypatch.setattr(im, "_resolves", lambda ref: False)
    j = Journal(FORWARD, "switched", S, items={f"image:{DIGEST_ONLY.id}": "saved"})
    with pytest.raises(im.ImageError, match="once the registry answers, run the same command"):
        im.load_all([DIGEST_ONLY], j, tmp_path, lambda: None)
    assert j.items[f"image:{DIGEST_ONLY.id}"] == "loaded"  # the load is not redone


def test_an_untagged_unreferenced_image_is_not_carried(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda *a, **kw: pytest.fail("ran"))
    loose = ImageEntry("sha256:" + "e" * 64, [], 1, False)
    im.save_all([loose], Journal(FORWARD, "started", S), tmp_path / "b" / "img", lambda: None)
    im.load_all([loose], Journal(FORWARD, "switched", S), tmp_path, lambda: None)


# The ledgers' approved digests, pulled again by digest (Review Focus 3).

def _approve(paths, target: str, service: str, ref: str, repository: str, digest: str) -> None:
    from datetime import datetime, timezone

    from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
    at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entry = Entry(ref=ref, repository=repository, approved=Approval(digest, "deploy", at),
                  image_id=None, seen=(), last_failed=None, verified=None)
    update_ledger(paths, target, lambda old: Ledger(target, {**old.services, service: entry},
                                                    {}))


APPROVED = "sha256:" + "1" * 64
CADDY_APPROVED = "sha256:" + "2" * 64


def test_userns_reload_pulls_the_approved_digest_not_the_tag(paths, tmp_path,
                                                             monkeypatch) -> None:
    _approve(paths, "myapp", "db", "postgres:16", "docker.io/library/postgres", APPROVED)
    _approve(paths, "myapp", "cache", "redis:7", "docker.io/library/redis",
             "sha256:" + "3" * 64)
    _approve(paths, "caddy", "caddy", "caddy:2-alpine", "docker.io/library/caddy",
             CADDY_APPROVED)
    calls = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd)
        out = "Loaded image ID: sha256:new\n" if cmd[:2] == ["docker", "load"] else ""
        return type("R", (), {"stdout": out})()
    monkeypatch.setattr(im, "_run", run)
    # The containerd store resolves a loaded image's local repo digest:
    # never taken as the approved digest, which is pulled regardless.
    monkeypatch.setattr(im, "_resolves", lambda ref: True)
    monkeypatch.setattr(im, "image_id", lambda tag: "sha256:new")
    tagged = ImageEntry("sha256:" + "a" * 64, ["postgres:16"], 10, True)
    j = Journal(FORWARD, "switched", S, items={f"image:{tagged.id}": "saved"})
    im.load_all([tagged], j, tmp_path, lambda: None)
    im.pull_approved(paths, ["myapp"], j, lambda: None)
    pulls = [c[3] for c in calls if c[:2] == ["docker", "pull"]]
    assert pulls == ["docker.io/library/caddy@" + CADDY_APPROVED,
                     "docker.io/library/postgres@" + APPROVED,
                     "docker.io/library/redis@sha256:" + "3" * 64]
    assert all("@sha256:" in ref for ref in pulls)
    assert j.items["image-ref:docker.io/library/postgres@" + APPROVED] == "pulled"
    calls.clear()
    im.pull_approved(paths, ["myapp"], j, lambda: None)
    assert calls == []  # journalled: not pulled again on a resume


def test_a_ledger_that_cannot_be_read_stops_the_reload(paths, monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda *a, **kw: pytest.fail("pulled"))
    ledger = paths.supply_chain_ledger("myapp")
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text("{not json")
    with pytest.raises(im.ImageError, match="approved digests to pull again are unknown"):
        im.pull_approved(paths, ["myapp"], Journal(FORWARD, "switched", S), lambda: None)


def test_a_failed_approved_pull_says_what_to_do(paths, monkeypatch) -> None:
    _approve(paths, "myapp", "db", "postgres:16", "docker.io/library/postgres", APPROVED)

    def run(cmd, capture=False, timeout=None):
        raise im.DockerError("registry unreachable")
    monkeypatch.setattr(im, "_run", run)
    with pytest.raises(im.ImageError, match="once the registry answers"):
        im.pull_approved(paths, ["myapp"], Journal(FORWARD, "switched", S), lambda: None)
