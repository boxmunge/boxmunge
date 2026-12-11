"""One tar per image; resumable; every tag must resolve after the load."""
from __future__ import annotations

from pathlib import Path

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


CLASSIC = {"driver": "overlay2", "driver_type": ""}
CONTAINERD = {"driver": "overlayfs", "driver_type": "io.containerd.snapshotter.v1"}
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
    j = Journal(FORWARD, "started", S, prior_store=CLASSIC)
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
    j = Journal(FORWARD, "switched", S, items={f"image:{DIGEST_ONLY.id}": "saved"},
                prior_store=CLASSIC)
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
CACHE = "sha256:" + "3" * 64
CADDY_APPROVED = "sha256:" + "2" * 64
PG = "docker.io/library/postgres@" + APPROVED
REDIS = "docker.io/library/redis@" + CACHE
CADDY = "docker.io/library/caddy@" + CADDY_APPROVED


@pytest.fixture
def approved(paths):
    _approve(paths, "myapp", "db", "postgres:16", "docker.io/library/postgres", APPROVED)
    _approve(paths, "myapp", "cache", "redis:7", "docker.io/library/redis", CACHE)
    _approve(paths, "held", "db", "postgres:16", "docker.io/library/postgres",
             "sha256:" + "4" * 64)
    _approve(paths, "caddy", "caddy", "caddy:2-alpine", "docker.io/library/caddy",
             CADDY_APPROVED)
    return paths


def _recording(monkeypatch, *, fail: str | None = None) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(cmd, capture=False, timeout=None):
        calls.append(cmd)
        if fail and cmd[:2] == ["docker", "pull"]:
            raise im.DockerError(fail)
        out = "Loaded image ID: sha256:new\n" if cmd[:2] == ["docker", "load"] else ""
        return type("R", (), {"stdout": out})()
    monkeypatch.setattr(im, "_run", run)
    return calls


def _pulls(calls) -> list[str]:
    return [c[3] for c in calls if c[:2] == ["docker", "pull"]]


def test_userns_reload_pulls_the_approved_digest_not_the_tag(approved, tmp_path,
                                                             monkeypatch) -> None:
    """On the containerd store a loaded image resolves by a local repo
    digest: never taken as the approved digest, which is pulled regardless.
    Only the services the bring-up starts (here db of myapp), and Caddy."""
    calls = _recording(monkeypatch)
    monkeypatch.setattr(im, "_resolves", lambda ref: True)
    monkeypatch.setattr(im, "image_id", lambda tag: "sha256:new")
    tagged = ImageEntry("sha256:" + "a" * 64, ["postgres:16"], 10, True)
    j = Journal(FORWARD, "switched", S, items={f"image:{tagged.id}": "saved"},
                prior_store=CONTAINERD)
    im.load_all([tagged], j, tmp_path, lambda: None)
    im.pull_approved(approved, {"myapp": ["db"]}, j, lambda: None)
    assert _pulls(calls) == [CADDY, PG]   # not the cache (not started), not "held"
    assert all("@sha256:" in ref for ref in _pulls(calls))
    assert not any("postgres:16" in arg for c in calls if c[:2] == ["docker", "pull"]
                   for arg in c)
    assert j.items["image-ref:" + PG] == "pulled"
    calls.clear()
    im.pull_approved(approved, {"myapp": ["db"]}, j, lambda: None)
    assert calls == []  # journalled: not pulled again on a resume


def test_on_a_graph_driver_store_a_resolving_ref_is_not_pulled(approved, monkeypatch) -> None:
    """The rollback onto the kept old store finds every digest still there,
    and completes offline."""
    calls = _recording(monkeypatch, fail="dial tcp: lookup registry-1.docker.io: no such host")
    monkeypatch.setattr(im, "_resolves", lambda ref: True)
    j = Journal(FORWARD, "rb-switched", S, items={f"rb-image:{DIGEST_ONLY.id}": "loaded"},
                prior_store=CLASSIC)
    im.load_all([DIGEST_ONLY], j, Path("/nonexistent"), lambda: None, prefix="rb-image")
    im.pull_approved(approved, {"myapp": ["db", "cache"]}, j, lambda: None, prefix="rb-image")
    assert _pulls(calls) == []


def test_on_a_graph_driver_store_a_ref_that_does_not_resolve_is_pulled(approved,
                                                                       monkeypatch) -> None:
    calls = _recording(monkeypatch)
    pulled: set[str] = set()
    monkeypatch.setattr(im, "_resolves", lambda ref: ref in pulled or ref == CADDY)
    real_run = im._run
    monkeypatch.setattr(im, "_run", lambda cmd, capture=False, timeout=None: (
        pulled.add(cmd[3]) if cmd[:2] == ["docker", "pull"] else None, real_run(cmd))[1])
    im.pull_approved(approved, {"myapp": ["db"]},
                     Journal(FORWARD, "switched", S, prior_store=CLASSIC), lambda: None)
    assert _pulls(calls) == [PG]


def test_a_journal_with_no_store_type_is_refused(approved, monkeypatch) -> None:
    _recording(monkeypatch)
    with pytest.raises(im.ImageError, match="records no store type"):
        im.pull_approved(approved, {"myapp": ["db"]}, Journal(FORWARD, "switched", S),
                         lambda: None)


def test_a_ledger_that_cannot_be_read_stops_the_reload(paths, monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda *a, **kw: pytest.fail("pulled"))
    ledger = paths.supply_chain_ledger("myapp")
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text("{not json")
    with pytest.raises(im.ImageError, match="approved digests to pull again are unknown"):
        im.pull_approved(paths, {"myapp": ["db"]},
                         Journal(FORWARD, "switched", S, prior_store=CONTAINERD), lambda: None)


def test_a_failed_approved_pull_says_what_to_do(approved, monkeypatch) -> None:
    _recording(monkeypatch, fail="registry unreachable")
    with pytest.raises(im.ImageError, match="The start runs it and pulls nothing; once the "
                                            "registry answers, run the same command again"):
        im.pull_approved(approved, {"myapp": ["db"]},
                         Journal(FORWARD, "switched", S, prior_store=CONTAINERD), lambda: None)


def test_a_rate_limited_pull_names_the_registry(approved, monkeypatch) -> None:
    _recording(monkeypatch, fail="toomanyrequests: You have reached your pull rate limit")
    with pytest.raises(im.ImageError, match="rate limited by docker.io; wait and run the same "
                                            "command again"):
        im.pull_approved(approved, {"myapp": ["db"]},
                         Journal(FORWARD, "switched", S, prior_store=CONTAINERD), lambda: None)


def test_a_reference_by_tag_is_never_pulled(monkeypatch) -> None:
    monkeypatch.setattr(im, "_run", lambda *a, **kw: pytest.fail("pulled"))
    with pytest.raises(im.ImageError, match="not a reference by digest"):
        im._pull_by_digest("postgres:16", Journal(FORWARD, "switched", S,
                                                  prior_store=CONTAINERD), lambda: None,
                           "image", missing="")


def _call_order(fn) -> list[str]:
    import ast
    import inspect
    calls = sorted((n for n in ast.walk(ast.parse(inspect.getsource(fn)))
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)),
                   key=lambda n: (n.lineno, n.col_offset))
    names = [n.func.id for n in calls]
    wanted = ("load_all", "pull_approved", "remap_image_pins", "remap_patch_records")
    return [n for n in names if n in wanted]


def test_the_rebuild_pulls_approved_digests_after_the_load_before_the_remaps() -> None:
    from boxmunge.userns import engine
    assert _call_order(engine._rebuild) == ["load_all", "pull_approved", "remap_image_pins",
                                            "remap_patch_records"]


def test_the_rollback_pulls_approved_digests_after_the_load_before_the_remaps() -> None:
    from boxmunge.userns import rollback
    assert _call_order(rollback._reverse) == ["load_all", "pull_approved",
                                              "remap_image_pins", "remap_patch_records"]


def test_projects_left_down_are_pulled_after_the_bring_up_and_fail_alone(approved,
                                                                        monkeypatch,
                                                                        capsys) -> None:
    """A quarantined or monitor-stopped project starts later with no pull
    (`security resume`, `recover`), so its digests are pulled after the
    bring-up; a paused one is left to `resume`. A failure is reported for
    that project and stops nothing."""
    calls = _recording(monkeypatch, fail="toomanyrequests")
    j = Journal(FORWARD, "rebuilt", S, prior_store=CONTAINERD,
                items={"project:held": "left quarantined"})
    results = im.pull_left_down(approved, {"held": "quarantined", "myapp": "paused"},
                                {"held": "left quarantined", "myapp": "left paused"}, j,
                                lambda: None, project_prefix="project")
    assert _pulls(calls) == ["docker.io/library/postgres@sha256:" + "4" * 64]
    assert results["myapp"] == "left paused"
    assert results["held"].startswith("left quarantined; its approved images are not all")
    assert "rate limited by docker.io" in results["held"]
    assert j.items["project:held"] == results["held"]
    assert "ERROR: held: left quarantined" in capsys.readouterr().err


def _order(fn, wanted: tuple[str, ...]) -> list[str]:
    import ast
    import inspect
    calls = sorted((n for n in ast.walk(ast.parse(inspect.getsource(fn)))
                    if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
    names = [n.func.id if isinstance(n.func, ast.Name) else
             n.func.attr if isinstance(n.func, ast.Attribute) else "" for n in calls]
    return [n for n in names if n in wanted]


def test_held_projects_are_pulled_after_the_timers_and_the_marker_under_the_locks() -> None:
    """A slow registry must not keep backups and timers off, nor refuse
    every project command: pull_left_down runs after the bring-up, the
    timers' restore and the marker's clear, inside the project locks."""
    import ast
    import inspect
    import textwrap

    from boxmunge.userns import engine, rollback
    wanted = ("project_locks", "bring_up", "_reverse", "restore", "clear_marker",
              "pull_left_down")
    assert _order(engine.migrate, wanted) == ["project_locks", "bring_up", "restore",
                                              "clear_marker", "pull_left_down"]
    assert _order(rollback.rollback, wanted) == ["project_locks", "_reverse", "restore",
                                                 "clear_marker", "pull_left_down"]
    assert _order(rollback._reverse, wanted + ("_bring_up",))[-1] == "_bring_up"  # wraps bring_up (platform failures carry a remedy)
    for fn in (engine.migrate, rollback.rollback):
        locks = [w for w in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(fn))))
                 if isinstance(w, ast.With) and any(
                     isinstance(i.context_expr, ast.Call)
                     and getattr(i.context_expr.func, "id", "") == "project_locks"
                     for i in w.items)]
        assert [n for w in locks for n in ast.walk(w) if isinstance(n, ast.Call)
                and getattr(n.func, "id", "") == "pull_left_down"]
