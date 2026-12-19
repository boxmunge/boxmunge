# SPDX-License-Identifier: Apache-2.0
"""Each memoized access loader opens only the paths its token covers, and no
caller can change what the next caller reads."""
import copy
import dataclasses
import fcntl
import json
import os
import sys

import pytest
import yaml

from boxmunge.api import file_token
from boxmunge.api.plugin_consent_source import _consent_for, consent_inputs
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.plugin_permissions import configuration, configuration_inputs
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_policy import BoxPolicy
from boxmunge.plugin_root_flags import RootFlags
from tests.api.test_plugin_access_enforcement import installed  # noqa: F401


def fd_path(fd):
    if sys.platform == "darwin":
        return os.fsdecode(fcntl.fcntl(fd, 50, bytes(1024)).rstrip(b"\0"))  # F_GETPATH
    return os.readlink(f"/proc/self/fd/{fd}")


@pytest.fixture
def box(installed, paths):  # noqa: F811
    for name, doc in (("plugin-policy.yml", {"version": 1, "app_data": True}),
                      ("plugin-root-flags.yml", {"version": 1, "sensitive": {"shop": {"dashboard": ["project.logs"]}},
                                                 "security": ["dashboard"]})):
        (paths.config / name).write_text(yaml.safe_dump(doc))
        (paths.config / name).chmod(0o644)
    paths.deploy_state.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state("shop").write_text(json.dumps({"current_ref": "r1", "deployed_at": "s1"}))
    consent = paths.config / "plugin-consent"
    consent.mkdir(mode=0o755)
    (consent / "shop.json").write_text(json.dumps({"release_id": "r1", "switch_id": "s1",
                                                   "consent": {"allow": {"dashboard": "observe"}}}))
    (consent / "shop.json").chmod(0o644)
    return paths


@pytest.fixture
def opened(monkeypatch):
    seen = []
    real = os.open

    def recording(path, flags, mode=0o777, *, dir_fd=None):
        fd = real(path, flags, mode, dir_fd=dir_fd)
        # Reads only: the missing-snapshot warning appends to the operational log.
        if flags & os.O_ACCMODE == os.O_RDONLY:
            seen.append(os.path.realpath(fd_path(fd)))
        return fd
    monkeypatch.setattr(os, "open", recording)
    return seen


def covered(paths, inputs, seen):
    """Every opened path is an input, or an ancestor of the box root (whose
    identity the root's own token pins: a swapped ancestor changes it)."""
    allowed = {os.path.realpath(p) for p in inputs}
    root = os.path.realpath(paths.root)
    ancestors = {root}
    while os.path.dirname(root) != root:
        root = os.path.dirname(root)
        ancestors.add(root)
    # The missing-snapshot warning writes the operational log: an output, not an input.
    logs = os.path.realpath(paths.root / "logs")
    stray = [path for path in seen if path not in allowed and path not in ancestors
             and path != logs and not path.startswith(logs + os.sep)]
    assert seen and not stray, stray


LOADERS = {
    "BoxPolicy": lambda p: BoxPolicy.load(p, owner=os.getuid()),
    "BoxConsent": lambda p: BoxConsent.load(p, owner=os.getuid()),
    "RootFlags": lambda p: RootFlags.load(p, owner=os.getuid()),
}


@pytest.mark.parametrize("loader", sorted(LOADERS))
def test_configuration_loaders_open_only_their_inputs(box, opened, loader):
    LOADERS[loader](box)
    covered(box, configuration_inputs(box), opened)


def test_the_grants_loader_opens_only_its_inputs(box, opened):
    grants = PluginGrants(box, owner=os.getuid())
    grants._read()
    covered(box, grants.inputs(), opened)


@pytest.mark.parametrize("project", ["shop", "wiki"])   # with a snapshot, and without one
def test_the_consent_loader_opens_only_its_inputs(box, opened, project):
    _consent_for(box, project)
    covered(box, consent_inputs(box, project), opened)


@pytest.fixture
def settled(monkeypatch):
    real = file_token._now_ns
    monkeypatch.setattr(file_token, "_now_ns", lambda: real() + 10 * file_token.RACY_NS)


def test_no_caller_can_change_the_next_callers_grants(box, settled):
    grants = PluginGrants(box, owner=os.getuid())
    first = grants.read()
    first["dashboard"].release["role"] = "forged"
    first["intruder"] = first["dashboard"]
    second = grants.read()
    assert second["dashboard"].release == {"role": "ui"} and "intruder" not in second


def test_memoized_access_documents_cannot_be_changed(box, settled):
    policy, consent, flags = configuration(box, owner=os.getuid())
    before = copy.copy((policy, flags))
    for value, field in ((policy, "app_data"), (consent, "entries"), (flags, "security")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, field, None)
    with pytest.raises(AttributeError):
        policy.platform_reads.add("x")
    with pytest.raises(TypeError):
        flags.sensitive["shop"] = {}
    with pytest.raises(TypeError):
        consent.entries["shop"] = {}
    with pytest.raises(AttributeError):
        flags.sensitive["shop"]["dashboard"].add("security.project")
    project = _consent_for(box, "shop")
    with pytest.raises(TypeError):
        project.allow["dashboard"] = "manage"
    assert configuration(box, owner=os.getuid())[::2] == before
