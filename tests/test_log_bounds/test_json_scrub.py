# SPDX-License-Identifier: Apache-2.0
"""The json-file sources in a retention run: what is removed whole, what is
blanked in place, what is refused, and what a hold keeps."""
from __future__ import annotations

import gzip
import os
from datetime import datetime, timezone

from boxmunge.holds import store
from boxmunge.holds.model import Hold
from boxmunge.log_bounds import apply as bounds
from boxmunge.log_bounds.docker_json import CADDY_SOURCE, CONTAINERS_SOURCE
from tests.test_log_bounds.conftest import NOW, ago, set_age, snapshot
from tests.test_log_bounds.jsonlog import (
    CADDY_ID, CID, OTHER, blanked, caddy_line, container, jline, log_dir, seg,
)

WHO = {"sudo_user": "alice", "sudo_uid": 1001, "uid": 0}


def _run(paths, layout, host, **kw):
    set_age(paths, "30d")
    return bounds.run(paths, layout=layout, host=host, now=NOW, **kw)


def _source(outcome, name):
    return next(r for r in outcome.sources if r.plan.source == name)


def _hold(paths, hid: str, sources: tuple[str, ...], project: str | None = None) -> Hold:
    return Hold(hid, "abuse report 42", project, sources, WHO,
                datetime(2026, 12, 1, tzinfo=timezone.utc))


def test_rotated_expired_goes_whole_spanning_and_active_are_blanked(paths, layout, host,
                                                                     root) -> None:
    old, young = jline(ago(40)) + jline(ago(31)), jline(ago(10)) + jline(ago(1))
    host.containers = [container(root, {".3": old, ".2": old + young, ".1": young,
                                        "": old + young[:len(young) // 2 + 3]})]
    active = os.stat(seg(root))
    out = _run(paths, layout, host)
    r = _source(out, CONTAINERS_SOURCE)
    assert r.problems == [] and r.removed == 1 and r.blanked == 4
    assert not seg(root, ".3").exists()
    assert seg(root, ".2").read_bytes() == blanked(old) + young
    assert seg(root, ".1").read_bytes() == young
    after = os.stat(seg(root))
    assert (after.st_ino, after.st_size) == (active.st_ino, active.st_size)
    assert seg(root).read_bytes() == (blanked(old) + young[:len(young) // 2 + 3])
    assert len(host.canaries) == 1                          # the active segment only
    assert out.ok


def test_the_canary_reads_the_first_kept_line_of_the_active_segment(paths, layout, host,
                                                                    root) -> None:
    host.containers = [container(root, {"": jline(ago(40)) + jline(ago(2))})]
    _run(paths, layout, host)
    (cid, since, until), = host.canaries
    assert cid == CID and abs(since - ago(2)) < 1 and until == since + 1.0
    host.docker_lines = 0
    (log_dir(root) / f"{CID}-json.log").write_bytes(jline(ago(40)) + jline(ago(2)))
    out = _run(paths, layout, host)
    assert any("docker logs may no longer read this log" in p
               for p in _source(out, CONTAINERS_SOURCE).problems)
    assert not out.ok


def test_a_dry_run_touches_nothing(paths, layout, host, root) -> None:
    host.containers = [container(root, {".1": jline(ago(40)), "": jline(ago(40)) + jline(1)})]
    before = snapshot(root)
    set_age(paths, "30d")
    out = bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW)
    assert snapshot(root) == before and host.canaries == []
    assert len(_source(out, CONTAINERS_SOURCE).plan.actions) == 2


def test_unset_plans_nothing_and_never_asks_docker(paths, layout, host, root) -> None:
    host.containers = [container(root, {"": jline(ago(40))})]
    set_age(paths, None)
    out = bounds.run(paths, dry_run=True, layout=layout, host=host, now=NOW)
    assert all(not r.plan.actions for r in out.sources)


def test_refusals_leave_files_alone(paths, layout, host, root) -> None:
    old = jline(ago(40)) + jline(ago(1))
    host.containers = [
        container(root, {"": old}, options={"max-size": "10m", "max-file": "1"}),
        container(root, {"": old}, cid=OTHER, name="db-1", driver="local"),
    ]
    before = snapshot(root)
    out = _run(paths, layout, host)
    r = _source(out, CONTAINERS_SOURCE)
    # A project's own choices: standing warnings, kept for health, not a failed run.
    warnings = " | ".join(r.plan.warnings)
    assert "truncates its active log in place" in warnings
    assert "log driver 'local'" in warnings
    assert r.problems == [] and out.ok and len(out.warnings) == 2
    assert bounds.read_record(paths)["warnings"] == out.warnings
    from boxmunge.health_checks.retention_bounds import _problems
    record = bounds.read_record(paths)
    assert any("not bounded by age" in p for p in _problems("30d", record, True, NOW))
    host.containers.append(host.containers[0].__class__(
        "x-1", "json-file", f"/var/lib/docker/containers/{CID}/{CID}-json.log", "d" * 64,
        None, {}))
    out = _run(paths, layout, host)
    assert "is not where dockerd keeps it" in " ".join(_source(out, CONTAINERS_SOURCE).problems)
    assert not out.ok
    assert {k: v for k, v in snapshot(root).items() if "docker" in k} == \
           {k: v for k, v in before.items() if "docker" in k}


def test_a_line_dated_ahead_of_the_clock_is_a_warning(paths, layout, host, root) -> None:
    host.containers = [container(root, {"": jline(ago(40)) + jline(ago(-3)) + jline(ago(40))})]
    out = _run(paths, layout, host)
    assert any("ahead of the clock" in w for w in out.warnings) and out.ok


def test_links_and_foreign_owners_are_never_touched(paths, layout, host, root) -> None:
    old = jline(ago(40))
    host.containers = [container(root, {".2": old, "": old + jline(ago(1))})]
    os.link(seg(root), root / "elsewhere")                  # a second hard link
    (root / "target").write_bytes(old)
    os.symlink(root / "target", seg(root, ".1"))
    out = _run(paths, layout, host)
    problems = " | ".join(_source(out, CONTAINERS_SOURCE).problems)
    assert problems.count("never touched") == 2
    assert seg(root).read_bytes() == old + jline(ago(1))
    assert (root / "target").read_bytes() == old
    assert not seg(root, ".2").exists()                     # the plain one still goes


def test_a_vanished_or_never_started_log_is_quietly_skipped(paths, layout, host, root) -> None:
    gone = container(root, {"": jline(ago(40))}, cid=OTHER)
    os.unlink(seg(root, cid=OTHER))
    os.rmdir(log_dir(root, OTHER))
    fresh = container(root, {}, name="new-1")
    fresh = fresh.__class__(fresh.name, "json-file", "", CID, None, {})
    host.containers = [gone, fresh]
    out = _run(paths, layout, host)
    r = _source(out, CONTAINERS_SOURCE)
    assert r.problems == [] and not r.plan.actions


def test_compressed_segments_go_whole_or_are_kept(paths, layout, host, root) -> None:
    old, young = jline(ago(40)), jline(ago(1))
    host.containers = [container(root, {".3.gz": gzip.compress(old),
                                        ".2.gz": gzip.compress(old + young),
                                        ".1": old, "": old + young},
                                 options={"max-size": "1m", "max-file": "4",
                                          "compress": "true"})]
    out = _run(paths, layout, host)
    r = _source(out, CONTAINERS_SOURCE)
    assert not seg(root, ".3.gz").exists() and seg(root, ".2.gz").exists()
    assert seg(root, ".1").read_bytes() == old              # dockerd's to compress
    assert seg(root).read_bytes() == blanked(old) + young
    notes = " | ".join(r.plan.notes)
    assert "compressed, so its lines are not blanked" in notes and "compresses it" in notes
    seg(root, ".2.gz").write_bytes(b"not gzip")
    out = _run(paths, layout, host)
    assert any("not readable gzip" in p for p in _source(out, CONTAINERS_SOURCE).problems)


def test_a_box_hold_keeps_every_container_log(paths, layout, host, root) -> None:
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("containers",)),))
    host.containers = [container(root, {".1": jline(ago(40)), "": jline(ago(40))})]
    before = snapshot(root)
    out = _run(paths, layout, host)
    r = _source(out, CONTAINERS_SOURCE)
    assert sorted(h.name for h in r.plan.held) == [f"{CID}-json.log", f"{CID}-json.log.1"]
    assert {k: v for k, v in snapshot(root).items() if "docker" in k} == \
           {k: v for k, v in before.items() if "docker" in k}


def test_a_project_hold_keeps_its_containers_and_staging_copy_only(paths, layout, host,
                                                                   root) -> None:
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("containers",), "myapp"),))
    old = jline(ago(40)) + jline(ago(1))
    host.containers = [container(root, {"": old}, project="myapp"),
                       container(root, {"": old}, cid=OTHER, project="myapp-staging"),
                       container(root, {"": old}, cid="e" * 64, project="other")]
    out = _run(paths, layout, host)
    assert seg(root).read_bytes() == old and seg(root, cid=OTHER).read_bytes() == old
    assert seg(root, cid="e" * 64).read_bytes() == blanked(jline(ago(40))) + jline(ago(1))
    assert len(_source(out, CONTAINERS_SOURCE).plan.held) == 2


def test_a_caddy_project_hold_keeps_that_projects_lines(paths, layout, host, root,
                                                        monkeypatch) -> None:
    from boxmunge import domain_index as di
    index = [di.ProjectDomains("myapp", di.DEPLOYED, None,
                               (di.Domain("myapp.example", "myapp", di.PRODUCTION),)),
             di.ProjectDomains("other", di.DEPLOYED, None,
                               (di.Domain("other.example", "other", di.PRODUCTION),))]
    monkeypatch.setattr(di, "collect", lambda paths: index)
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("caddy",), "myapp"),))
    mine, theirs = caddy_line(ago(40), "MyApp.example:443"), caddy_line(ago(40), "other.example")
    unknown = caddy_line(ago(40), "gone.example")        # perhaps the held project's, once
    runtime = jline(ago(40), "tls handshake error from 192.0.2.10", "stderr")
    data = mine + theirs + unknown + runtime + jline(ago(39), "not json") + caddy_line(ago(1), "x")
    host.containers = [container(root, {"": data}, cid=CADDY_ID, name="boxmunge-caddy",
                                 project="caddy")]
    out = _run(paths, layout, host)
    assert seg(root, cid=CADDY_ID).read_bytes() == \
        mine + blanked(theirs) + unknown + runtime + jline(ago(39), "not json") + \
        caddy_line(ago(1), "x")
    assert any("4 line(s) older than the limit kept" in n
               for n in _source(out, CADDY_SOURCE).plan.notes)
    index[0] = di.ProjectDomains("myapp", di.UNREADABLE, "manifest broken", ())
    seg(root, cid=CADDY_ID).write_bytes(theirs + jline(ago(1)))
    out = _run(paths, layout, host)
    assert seg(root, cid=CADDY_ID).read_bytes() == theirs + jline(ago(1))
    assert any("every Caddy line is kept" in n for n in _source(out, CADDY_SOURCE).plan.notes)


def test_caddy_is_its_own_source_and_containers_skip_it(paths, layout, host, root) -> None:
    host.containers = [container(root, {"": jline(ago(40)) + jline(ago(1))}, cid=CADDY_ID,
                                 name="boxmunge-caddy", project="caddy")]
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("containers",)),))
    out = _run(paths, layout, host)
    assert _source(out, CADDY_SOURCE).blanked == 1
    assert not _source(out, CONTAINERS_SOURCE).plan.held
    host.containers = []
    out = _run(paths, layout, host)
    assert "not found" in " ".join(_source(out, CADDY_SOURCE).plan.notes)


def test_purge_now_removes_nothing_more_from_json_file_logs(paths, layout, host, root) -> None:
    old, young = jline(ago(40)), jline(ago(1))
    host.containers = [container(root, {".1": old + young, "": old + young})]
    set_age(paths, "30d")
    preview = bounds.run(paths, dry_run=True, purge=True, layout=layout, host=host, now=NOW)
    assert not [a for a in _source(preview, CONTAINERS_SOURCE).plan.actions
                if a.__class__.__name__ == "Remove"]
    out = bounds.run(paths, purge=True, only=preview.removal_idents, layout=layout, host=host,
                     now=NOW)
    assert seg(root, ".1").read_bytes() == blanked(old) + young and out.blanked == 2


def test_a_torn_line_after_kept_lines_waits_for_the_hold(paths, layout, host, root,
                                                         monkeypatch) -> None:
    from boxmunge import domain_index as di
    monkeypatch.setattr(di, "collect", lambda paths: [di.ProjectDomains(
        p, di.DEPLOYED, None, (di.Domain(f"{p}.example", p, di.PRODUCTION),))
        for p in ("myapp", "other")])
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("caddy",), "myapp"),))
    kept = jline(ago(40), "tls error", "stderr")
    torn = jline(ago(40))[:40] + b" " * (len(jline(ago(40))) - 41) + b"\n"   # back blanked
    other = caddy_line(ago(39), "other.example")
    host.containers = [container(root, {"": kept + torn + other + jline(ago(1))}, cid=CADDY_ID,
                                 name="boxmunge-caddy", project="caddy")]
    out = _run(paths, layout, host)
    assert seg(root, cid=CADDY_ID).read_bytes() == kept + torn + blanked(other) + jline(ago(1))
    assert _source(out, CADDY_SOURCE).problems == []
    store.save(paths, ())
    _run(paths, layout, host)
    assert seg(root, cid=CADDY_ID).read_bytes() == blanked(kept + torn + other) + jline(ago(1))


def test_a_held_torn_line_keeps_its_rotated_segment(paths, layout, host, root,
                                                    monkeypatch) -> None:
    from boxmunge import domain_index as di
    monkeypatch.setattr(di, "collect", lambda paths: [di.ProjectDomains(
        p, di.DEPLOYED, None, (di.Domain(f"{p}.example", p, di.PRODUCTION),))
        for p in ("myapp", "other")])
    store.save(paths, (_hold(paths, "01JF3Z8V4QK7W2M5N6P8R9S0TA", ("caddy",), "myapp"),))
    torn = b" " * 20 + jline(ago(40))[20:]
    other = caddy_line(ago(39), "other.example")
    host.containers = [container(root, {".2.gz": gzip.compress(torn + other),
                                        ".1": torn + other, "": jline(ago(1))},
                                 cid=CADDY_ID, name="boxmunge-caddy", project="caddy")]
    _run(paths, layout, host)
    assert seg(root, ".2.gz", CADDY_ID).exists()
    assert seg(root, ".1", CADDY_ID).read_bytes() == torn + blanked(other)


def test_caddys_own_driver_drift_is_a_problem(paths, layout, host, root) -> None:
    host.containers = [container(root, {"": jline(ago(40))}, cid=CADDY_ID,
                                 name="boxmunge-caddy", project="caddy",
                                 options={"max-size": "50m", "max-file": "1"})]
    out = _run(paths, layout, host)
    assert any("truncates its active log" in p for p in _source(out, CADDY_SOURCE).problems)
    assert not out.ok
