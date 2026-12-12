"""A release candidate of the first remap-requiring release gets the bridge notice too."""
from __future__ import annotations

import pytest

from boxmunge.userns import upgrade_notice


@pytest.mark.parametrize("target", ["0.13.0-rc.1", "0.13.0-rc.2+abc1234", "0.13.0", "0.13.1"])
def test_candidates_of_the_remap_release_are_not_below_the_threshold(monkeypatch, target):
    monkeypatch.setattr(upgrade_notice, "migration_in_progress", lambda paths: None)
    monkeypatch.setattr(upgrade_notice, "recorded_offset", lambda paths: 1048576)
    notice = upgrade_notice.bridge_notice(object(), target)
    assert notice is not None and "already remapped" in notice.message


@pytest.mark.parametrize("target", ["0.12.9", "0.12.9-rc.1", "0.12.8+abc1234"])
def test_targets_below_the_remap_release_get_no_notice(target):
    assert upgrade_notice.bridge_notice(object(), target) is None
