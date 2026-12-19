# SPDX-License-Identifier: Apache-2.0
"""A box that never installed a plugin has no registrations file; a damaged one stays an error."""
import os

import pytest

from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError


def grants(tmp_path):
    paths = BoxPaths(root=tmp_path)
    paths.config.mkdir(parents=True)
    return paths, PluginGrants(paths, owner=os.getuid())


def test_missing_registrations_mean_no_plugins(tmp_path):
    _, plugin_grants = grants(tmp_path)
    assert plugin_grants.read() == {}


@pytest.mark.parametrize('content', ['not: [valid', 'version: 2\nplugins: {}\n', ''])
def test_damaged_registrations_stay_an_error(tmp_path, content):
    paths, plugin_grants = grants(tmp_path)
    (paths.config / 'plugins.yml').write_text(content)
    (paths.config / 'plugins.yml').chmod(0o600)
    with pytest.raises(StateError, match='Cannot read plugin registrations'):
        plugin_grants.read()


def test_dangling_link_is_not_treated_as_absent(tmp_path):
    paths, plugin_grants = grants(tmp_path)
    (paths.config / 'plugins.yml').symlink_to(tmp_path / 'nowhere')
    with pytest.raises(StateError, match='Cannot read plugin registrations'):
        plugin_grants.read()
