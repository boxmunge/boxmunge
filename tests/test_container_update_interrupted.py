# SPDX-License-Identifier: Apache-2.0
"""An interrupted container update is undone by the next run, and digest
drift is pushed once per episode (review round 1, P2-2, P3-1, P3-3, P3-5)."""
from __future__ import annotations

import pytest

import boxmunge.container_update as cu
import boxmunge.container_update_apply as cua
from tests.container_update_fakes import digest, image_id
from tests.test_container_update import (  # noqa: F401 (myapp_fixture: the fixture)
    WEB_REF, _ledger, _project_target, myapp_fixture,
)


class TestInterrupted:
    def test_sigterm_during_the_health_wait_is_undone_by_the_next_run(
            self, paths, myapp, monkeypatch):
        from boxmunge.supply_chain.inflight import read_inflight
        real_wait = cua.wait_healthy

        def interrupt(*a, **k):
            raise KeyboardInterrupt
        monkeypatch.setattr(cua, "wait_healthy", interrupt)
        myapp.publish(WEB_REF, 2)
        with pytest.raises(KeyboardInterrupt) as raised:
            cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert "puts the previous approvals back" in "".join(raised.value.__notes__)
        assert myapp.running() == {"web": image_id(2)}
        record = read_inflight(paths, "myapp")
        assert record.services["web"].approved.digest == digest(1)
        # Not reported as digest drift: the next run undoes the update first.
        monkeypatch.setattr(cua, "wait_healthy", real_wait)
        pushes = []
        monkeypatch.setattr(cu, "notify", lambda *a, **k: pushes.append(a) or True)
        result = cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert result["reason"].startswith("interrupted: an update of myapp was interrupted")
        assert digest(1) in result["reason"] and pushes == []
        assert _ledger(paths).approved.digest == digest(1)
        assert myapp.running() == {"web": image_id(1)}
        assert read_inflight(paths, "myapp") is None

    def test_killed_between_approval_and_recreate_is_undone_by_the_next_run(
            self, paths, myapp, monkeypatch):
        from boxmunge.supply_chain.inflight import read_inflight
        real_render = cua.render

        def killed(*a, **k):
            raise SystemExit("killed")
        monkeypatch.setattr(cua, "render", killed)
        myapp.publish(WEB_REF, 2)
        with pytest.raises(SystemExit):
            cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert _ledger(paths).approved.digest == digest(2)   # approved, never recreated
        assert read_inflight(paths, "myapp") is not None
        monkeypatch.setattr(cua, "render", real_render)
        result = cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert result["reason"].startswith("interrupted: ")
        assert _ledger(paths).approved.digest == digest(1)
        assert myapp.running() == {"web": image_id(1)}

    def test_interrupt_during_the_rollback_keeps_the_failure(self, paths, myapp, monkeypatch):
        calls = []
        real_recreate = cua.recreate

        def second_recreate_interrupted(*a, **k):
            calls.append(1)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real_recreate(*a, **k)
        monkeypatch.setattr(cua, "recreate", second_recreate_interrupted)
        myapp.publish(WEB_REF, 2)
        myapp.health[image_id(2)] = "unhealthy"
        target = _project_target(paths, strategy="rollback_to_previous", hours=0)
        with pytest.raises(KeyboardInterrupt):
            cu.update_target_locked(paths, target)
        monkeypatch.setattr(cua, "recreate", real_recreate)
        result = cu.update_target_locked(paths, target)
        assert result["reason"].startswith("interrupted: ")
        entry = _ledger(paths)
        assert entry.approved.digest == digest(1) and entry.last_failed == digest(2)
        assert myapp.running() == {"web": image_id(1)}
        assert cu.update_target_locked(paths, target)["status"] == "no_change"

    def test_drift_is_pushed_once_per_episode_and_even_when_a_probe_fails(
            self, paths, myapp, monkeypatch, fake_containers):
        pushes = []
        monkeypatch.setattr(cu, "notify", lambda *a, **k: pushes.append(a) or True)
        myapp.store["rogue:1"] = image_id(4)
        fake_containers.remove("myapp")
        fake_containers.run("myapp", "web", image_id(4))
        myapp.probe_error = "registry unreachable"
        result = cu.update_target_locked(paths, _project_target(paths))
        assert result["reason"].startswith("digest_drift: ")   # drift needs no registry
        assert len(pushes) == 1
        cu.update_target_locked(paths, _project_target(paths))
        assert len(pushes) == 1          # the same drift: no second push
        fake_containers.remove("myapp")
        fake_containers.run("myapp", "web", image_id(1))
        cu.update_target_locked(paths, _project_target(paths))   # drift over
        fake_containers.remove("myapp")
        fake_containers.run("myapp", "web", image_id(4))
        cu.update_target_locked(paths, _project_target(paths))
        assert len(pushes) == 2          # a new episode
