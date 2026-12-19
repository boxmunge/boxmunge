# SPDX-License-Identifier: Apache-2.0
"""After any platform action, the live status matches a live read within ~3 s.

Each case makes the file change the action makes (atomically, as the real
writers do) on a fixture box: through the CLI there is no job record, so the
status token alone must catch it; restore changes nothing status reads, so
its finished job record must force the reload."""
import json
import os
import shutil
from pathlib import Path

import pytest

from boxmunge.api.actions.status import status_rows
from boxmunge.api.dev.fixture import make_fixture
from boxmunge.api.dev.fixture_host import FixtureHost
from boxmunge.api.live_state import collector
from boxmunge.api.live_state.collector import LiveState
from boxmunge.paths import BoxPaths


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def replace(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text)
    os.replace(temporary, path)


def slot(paths):
    return paths.project_releases("shop") / "staged"


def deploy(paths, ref):
    state = json.loads(paths.project_deploy_state("shop").read_text())
    replace(paths.project_deploy_state("shop"), json.dumps({**state, "current_ref": ref}))


ACTIONS = {
    "stage": lambda p: replace(slot(p) / "meta.json", "{}"),
    "unstage": lambda p: shutil.rmtree(slot(p)),
    "promote": lambda p: (deploy(p, "staged-release"), shutil.rmtree(slot(p))),
    "deploy": lambda p: deploy(p, "v2"),
    "pause": lambda p: replace(p.project_paused_state("shop"), json.dumps(
        {"paused_at": "2026-12-19T00:00:00Z", "reason": "test"})),
    "resume": lambda p: p.project_paused_state("blog").unlink(),
    "rollback": lambda p: deploy(p, "v0"),
    "quarantine-lift": lambda p: p.project_quarantine_state("billing").unlink(),
    "manifest-edit": lambda p: replace(p.project_dir("shop") / "manifest.yml",
                                       (p.project_dir("shop") / "manifest.yml").read_text() + "\n# edited\n"),
    "open-install": lambda p: replace(p.project_releases("shop") / "install.json", "{}"),
}


@pytest.fixture
def box(tmp_path):
    root = tmp_path / "box"
    make_fixture(root)
    paths = BoxPaths(root.resolve())
    paths.jobs_queue.mkdir(parents=True, exist_ok=True)
    clock = Clock()
    state = LiveState(paths, FixtureHost(paths), None, clock=clock, log=lambda message: None)
    state._demand = lambda: None   # stepped by the test
    yield paths, clock, state
    state.stop()


def tick(state, clock, seconds):
    clock.now += seconds
    state.step()
    if state._slow is not None:
        state._slow.join(5)


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_status_follows_each_action_without_a_job_record(box, action):
    paths, clock, state = box
    if action in ("unstage", "promote"):
        replace(slot(paths) / "meta.json", "{}")
    tick(state, clock, 0)
    loads = state.loads["status"]
    ACTIONS[action](paths)
    for _ in range(2):                       # within about 3 s of the change
        tick(state, clock, collector.STATUS_EVERY)
    assert state.loads["status"] > loads
    cached = state.read("status")
    assert cached["projects"] == status_rows(paths) and cached["stale"] is None


def test_a_finished_job_reloads_status_on_the_same_tick(box):
    paths, clock, state = box
    tick(state, clock, 0)
    loads = state.loads["status"]
    replace(paths.jobs_dir / "01J00000000000000000000000.json", "{}")   # restore finished
    tick(state, clock, 0.5)                  # before the status token is next due
    assert state.loads["status"] == loads + 1
