# SPDX-License-Identifier: Apache-2.0
"""project.rehearse (api.actions.recovery): a job that succeeds only when the
backup restored."""
from __future__ import annotations

import pytest

from boxmunge.api.actions import build_registry
from boxmunge.api.actions.recovery import NAME, _rehearse
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.commands.smoke_result import SmokeResult
from boxmunge.recovery import evidence
from tests.recovery_helpers import World, world  # noqa: F401


class Ctx:
    def __init__(self, paths) -> None:
        self.paths = paths


def test_a_pass_answers_with_what_was_and_was_not_shown(world: World) -> None:  # noqa: F811
    name = world.add()
    done = _rehearse({"project": "shop"}, Ctx(world.paths))
    assert done["snapshot"] == name and done["coverage"] == "restore_and_checks"
    assert done["not_shown"]
    assert not validate(build_registry().get(NAME).result, done)


def test_anything_else_fails_the_job_by_name(world: World) -> None:  # noqa: F811
    world.add()
    world.smoke = SmokeResult("critical", "no orders table")
    with pytest.raises(ActionError, match="Rehearsal failed: .*no orders table"):
        _rehearse({"project": "shop"}, Ctx(world.paths))
    world.memory(1)
    with pytest.raises(ActionError, match="Rehearsal deferred"):
        _rehearse({"project": "shop"}, Ctx(world.paths))
    with evidence.run_lock(world.paths), pytest.raises(ActionError, match="another rehearsal"):
        _rehearse({"project": "shop"}, Ctx(world.paths))
    with pytest.raises(ActionError):
        _rehearse({"project": "nosuch"}, Ctx(world.paths))


def test_a_snapshot_that_is_not_there_is_a_refused_parameter(world: World) -> None:  # noqa: F811
    world.add()
    with pytest.raises(ActionError, match="nosuch is not on the off-site remote") as e:
        _rehearse({"project": "shop", "snapshot": "nosuch"}, Ctx(world.paths))
    assert e.value.code == ErrorCode.INVALID_PARAMS
    assert evidence.load(world.paths, "shop") == {}
